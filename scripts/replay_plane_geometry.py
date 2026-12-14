"""Separate the movie rectangle pair, sensor request and RAW event on GFX100S 2.13.

Warm transition, two queued slots and simulated successful IRQs. A1 uses the
modeled movie row, flags and six-slot layout throughout. Only rectangle data
or the event lookup is varied in RAM after the initial sensor request. Even
the empty-row negative control gets artificial success inputs. No pixel DMA,
sensor timing, register latching or physical validity is assumed.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from order_checks import TARGETS
from replay_latch_slots import signal
from replay_latch_window import Trace, launch
from replay_movie_events import STREAM_BASE, read_segments_and_profile
from replay_order_raw import EVENT, SLOT
from replay_slot_geometry import DESCRIPTOR, GEOMETRY, MODE_ROWS
from replay_transition_start import LR, R0

STATIC = 0x0275B60C


def run(firmware, mode, variant):
    m = launch(firmware, mode)
    t = Trace(m, "native")
    assert m.tick() == 3 and not m.writes
    idx = m.get(MODE_ROWS + mode * 12 + 1, "B")[0]
    assert idx == (30 if m.model else 4)
    tab = STATIC + idx * 58
    rect = GEOMETRY + idx * 32
    original = struct.unpack_from("<8I", firmware[0][STREAM_BASE], rect - STREAM_BASE)
    outer = m.get(tab, "2H")
    first = m.get(tab + 4, "4H")
    mid = m.get(tab + 0x14, "4H")
    active = m.get(tab + 0x1C, "4H")
    assert mid[3] == TARGETS[mode][1]
    assert mid[1] + mid[3] == outer[1]
    if m.model:
        assert original == (0,) * 8
        assert m.get(rect, "8I") == (
            0,
            first[1],
            mid[1] - first[1],
            outer[0],
            0,
            mid[1],
            active[3],
            active[2],
        )
    else:
        assert original == m.get(rect, "8I") == (0, 14, 334, 11760, 16, 348, 2204, 4096)

    # These edits affect the copy in the emulator, never the DAT.
    if variant == "rom_pair":
        m.put(rect, "8I", *original)
    elif variant == "one_primary_row":
        m.put(rect + 8, "I", 1)
    elif variant == "change_secondary_rows":
        m.put(rect + 24, "I", 2908 if m.model else 2208)
    elif variant == "change_mid_rows":
        m.put(tab + 0x1A, "H", mid[3] - 4)

    selected = m.get(rect, "8I")
    x, y, h, w, bx, by, bh, bw = selected
    calls = []
    statuses = []

    def watch(cpu, pc, size, data):
        if pc == 0x0239AC0C:
            assert cpu.reg_read(R0) == mode
            calls.append(hex(cpu.reg_read(LR) - 4))
        elif pc == 0x0239AC38:
            assert cpu.reg_read(R0 + 12) == rect
        else:
            status = cpu.reg_read(R0)
            statuses.append(status if status < 2**31 else status - 2**32)

    for pc in (0x0239AC0C, 0x0239AC38, 0x021F35A8, 0x021F35B8):
        m.cpu.hook_add(uc.UC_HOOK_CODE, watch, begin=pc, end=pc)
    m.cpu.ctl_flush_tb()
    assert m.tick() == 5
    assert calls == ["0x24d4174"]
    assert statuses == ([0, 0] if h else [-30, -30])
    assert m.get(DESCRIPTOR + 0x10, "4I") == selected[:4]
    assert m.get(DESCRIPTOR + 0x48, "4I") == selected[4:]
    config = dict(m.writes)
    assert config[0x40] == 1 and config[0x8C] == 8192
    fields = (0x44, 0x48, 0x78, 0x7C)
    if h:
        assert tuple(config[k] for k in fields) == (
            w,
            y << 16 | h,
            bx << 16 | ((bw + 127) & ~127),
            bh,
        )
    else:
        assert not set(fields).intersection(config)
    geometry = {hex(k): hex(config[k]) for k in fields if k in config}
    rows = []
    for i in range(2):
        assert m.tick() == 5  # queue slot i+1 before the current completion
        a, ph, pw, _, _, b, sh, sw, alloc, aw = m.get(SLOT + 64 * i, "Q4IQ4I")
        assert (ph, pw, sh, sw, alloc, aw) == (h, w, bh, bw, bh, 4096)
        m.task = 0x4F
        n = len(m.out)
        signal(m, t.irq)
        signal(m, t.irq)
        (packet,) = m.out[n:]
        assert packet[:3] == (0x1549, 0x4F, 0x4F)
        assert struct.unpack_from("<QII", packet[3]) == (a, h, w)
        # Change a single field after posting, before task dispatch.
        if i and variant == "late_mid_rows":
            m.put(tab + 0x1A, "H", mid[3] - 4)
        if i and variant == "late_secondary_y":
            m.put(rect + 20, "I", by + 1)
        assert m.deliver(0x1549, packet[3]) == 5
        event = EVENT + i * 0x7FE0
        slot, _, address, top, bottom, _, _, pitch, span = m.get(event, "IIQ4H2I")
        assert (slot, address, pitch, span) == (i, b, 8192, 8192 * bh)
        assert top == active[3] // 2 + active[1] - mid[1]
        assert top + bottom == m.get(tab + 0x1A, "H")[0]
        phase = m.get(event + 0x6B, "2B")
        assert m.get(0x0275B1DC, "2I") == (2, 2)
        assert phase == tuple(
            (a0 + b0) % 2
            for a0, b0 in zip(m.get(tab + 0x31, "2B"), m.get(rect + 16, "2I"))
        )
        rows.append(
            dict(
                slot=i,
                primary=hex(a),
                secondary=hex(b),
                packet_1549=packet[3].hex(),
                event_segments=[top, bottom],
                pitch=pitch,
                span=span,
                event_6b_6c=phase,
            )
        )
    assert calls == ["0x24d4174", "0x24d4a98", "0x24d4a98"]
    assert sum(k == 0x40 for k, _ in m.writes) == 1
    return dict(
        mode=hex(mode),
        variant=variant,
        requested=TARGETS[mode],
        static_table=hex(tab),
        outer_wh=outer,
        first_xywh=first,
        mid_xywh_original=mid,
        active_xywh=active,
        pair_table=hex(rect),
        rom_pair_xyhw=original,
        submitted_pair_xyhw=selected,
        lookup_sites=calls,
        ccdif_xyhw_registers=geometry,
        setter_rc=statuses,
        slots=rows,
    )


def replay(firmware):
    cases = []
    for mode in (0x5E, 0xA1):
        controls = [
            "baseline",
            "one_primary_row",
            "change_secondary_rows",
            "change_mid_rows",
            "late_mid_rows",
            "late_secondary_y",
        ]
        if mode == 0xA1:
            controls.append("rom_pair")
        trials = {v: run(firmware, mode, v) for v in controls}
        base = trials["baseline"]
        for v, t in trials.items():
            if v in ("change_mid_rows", "late_mid_rows", "late_secondary_y"):
                assert t["ccdif_xyhw_registers"] == base["ccdif_xyhw_registers"]
            for i, (a, b) in enumerate(zip(base["slots"], t["slots"])):
                expected = dict(a)
                if v in ("one_primary_row", "rom_pair"):
                    expected["packet_1549"] = b["packet_1549"]
                if v in ("change_secondary_rows", "rom_pair"):
                    expected["span"] = t["submitted_pair_xyhw"][6] * 8192
                if v == "change_mid_rows" or (i and v == "late_mid_rows"):
                    top, bottom = a["event_segments"]
                    expected["event_segments"] = [top, bottom - 4]
                if i and v == "late_secondary_y":
                    expected["event_6b_6c"] = (1, 1)
                assert expected == b, (v, expected, b)
        cases.extend(trials.values())
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
