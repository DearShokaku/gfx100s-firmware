"""Separate the sensor command, event split and RAW slot heights in GFX100S 2.13.

Run two IRQ-driven slots with a warm driver. The two A1 lookups, movie type,
flags, plane rectangles and six-slot layout are host controls. Changes to
a preset or rectangle affect data only in one emulator instance. Status,
key replies, callbacks and IRQ ordering are supplied, with no pixel DMA.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from order_checks import TARGETS
from replay_apply_bus import BUFFER, setup
from replay_latch_slots import two_slots
from replay_latch_window import Trace
from replay_movie_events import read_segments_and_profile
from replay_order_raw import EVENT, MODE_ROWS
from replay_transition_start import PC
from transition_checks import preset, timing, window

STAGE = 0x02FEDED0
STRIDE = 0x7FE0


def lookup(m, mode):
    selector = 0x0283EE98 + mode * 4
    tg, flags = m.get(selector, "BxH")
    assert tg == m.call(0x025097A0, mode) < 0x4A
    assert m.call(0x02509FEC, mode) == ((flags >> 11) & 1) == 0
    pointer = 0x0283E7A8 + 24 * tg
    (words,) = m.get(pointer, "H")
    assert words == m.call(0x025097C0, mode) and words % 510 == 0
    base = 0x028DFC4C + 4 * words
    assert (tg, base) == ((35, 0x028E2424) if mode == 0x5E else (40, 0x028E3C0C))
    (label,) = m.get(0x0283FD18 + 4 * (words // 510))
    name = bytes(m.cpu.mem_read(label, 40)).split(b"\0", 1)[0].decode("ascii")
    (index,) = m.get(MODE_ROWS + 12 * mode + 1, "B")
    rect = 0x0275B60C + 58 * index + 0x14
    assert m.get(rect + 6, "H")[0] == TARGETS[mode][1]
    keys = m.get(base + 0x28, "8I")
    assert keys[::2] == (6, 7, 8, 9)
    assert struct.unpack("<HH", bytes(keys[1::2])) == TARGETS[mode]
    return dict(
        tg=tg,
        rewrite_bit=(flags >> 11) & 1,
        offset_cell=hex(pointer),
        preset=hex(base),
        label=name,
        values_06_09=list(keys[1::2]),
        middle_rect=hex(rect),
        xywh=m.get(rect, "4H"),
    )


def case(firmware, mode, control):
    m, old = setup(firmware, mode, True, 0, "PAB")
    assert old == [(83, 972)] * 2
    tables = lookup(m, mode)
    base, rect = int(tables["preset"], 16), int(tables["middle_rect"], 16)
    start, height = TARGETS[mode]
    if control == "middle_minus_4":
        m.put(rect + 6, "H", height - 4)
    elif control != "baseline":
        height = {"preset_minus_4": height - 4, "preset_972": 972}[control]
        m.put(base + 0x3C, "I", height & 255)
        m.put(base + 0x44, "I", height >> 8)

    # Keys 6,7,8,9 are the 6th through 9th records. Log reads AND writes
    # of their four value words from selection through the second receipt.
    source = []
    staged = []
    readers = {k: [] for k in range(6, 10)}
    commits = []

    def watch(cpu, access, addr, size, value, data):
        pc = cpu.reg_read(PC)
        if addr == 0xFFF6C204:
            if m.get(0xFFF6C210) == (BUFFER,) and m.get(0xFFF6C208) == (0x104FF,):
                assert value == 1 and pc == 0x0005AF98
                commits.append(preset(cpu.mem_read(BUFFER, 255 * 8)))
            return
        if addr == rect + 6:
            assert access == uc.UC_MEM_READ
            rect_reads.add(hex(pc))
            return
        table = STAGE if addr >= STAGE else base
        if (addr - table) % 8 == 0:
            return
        assert (addr - table) % 8 == 4 and size == 4
        k = (addr - table) // 8 + 1
        if table == base:
            assert access == uc.UC_MEM_READ and pc == 0x024FCDB4
            source.append((k, m.get(addr)[0]))
        elif access == uc.UC_MEM_WRITE:
            assert pc == 0x024FCDB8
            staged.append((k, value))
        else:
            readers[k].append(hex(pc))

    rect_reads = set()
    for lo, hi in [
        (base + 0x2C, base + 0x44),
        (STAGE + 0x2C, STAGE + 0x44),
        (rect + 6, rect + 6),
    ]:
        m.cpu.hook_add(
            uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, watch, begin=lo, end=hi
        )
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, watch, begin=0xFFF6C204, end=0xFFF6C204)
    m.cpu.ctl_flush_tb()

    # Dispatch the same startup messages as Switch.start but compare with
    # the controlled window rather than the baseline firmware constants.
    m.clear()
    assert m.select(True, m.model) == (mode, 1786, 0)
    assert m.deliver(0x156E, m.packet(0x156E), 0x4A) == 1
    assert m.deliver(0x154F, src=0x52) == 3
    assert 0x024DA910 in m.trace and not m.writes
    assert [b for b in m.batches if len(b) == 255] == commits
    assert window(commits) == (start, height)
    assert source == staged == [(k, v) for k, v in commits[0] if 6 <= k <= 9]
    assert timing(m.bus)[1] == 3003000
    t = Trace(m, "native")
    slots = two_slots(m, t.sample, irq=t.irq)
    assert window(m.batches) == (start, height)
    assert len(commits) == 1 and readers[8] == readers[9] == ["0x24fed94"]
    assert rect_reads and all(f["primary_match"] for f in slots)
    events = []
    for slot in slots:
        event = int(slot["event"], 16)
        assert event == EVENT + STRIDE * slot["slot"]
        a, b = m.get(event + 0x10, "HH")
        assert a == TARGETS[mode][1] // 2 and a + b == m.get(rect + 6, "H")[0]
        events.append(bytes(m.cpu.mem_read(event, STRIDE)))
        slot["event_split"] = [a, b]
        slot["rows_from_span"] = slot["event_span"] // slot["pitch"]
    data = dict(
        mode=hex(mode),
        control=control,
        original_tables=tables,
        middle_height=m.get(rect + 6, "H")[0],
        middle_height_readers=sorted(rect_reads),
        submitted_window=window(commits),
        staged_readers=readers,
        slots=slots,
    )
    return data, events, (m.writes, m.bus, m.reads)


def replay(firmware):
    cases = []
    for mode in (0x5E, 0xA1):
        baseline, events, trace = case(firmware, mode, "baseline")
        cases.append(baseline)
        for name in ("preset_minus_4", "preset_972", "middle_minus_4"):
            row, actual, other = case(firmware, mode, name)
            assert trace == other
            changed = []
            for original, observed in zip(events, actual):
                halfwords = [
                    hex(off)
                    for off in range(0, STRIDE, 2)
                    if original[off : off + 2] != observed[off : off + 2]
                ]
                assert halfwords == (["0x12"] if name == "middle_minus_4" else [])
                changed.append(halfwords)
            row["changed_event_halfwords"] = changed
            for a, b in zip(baseline["slots"], row["slots"]):
                assert all(a[k] == b[k] for k in a if k != "event_split")
            cases.append(row)
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
