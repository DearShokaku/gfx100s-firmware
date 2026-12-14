"""Follow CCDIF completions through the active movie task and recorder input on 2.13.

Host schedules each status and callback opportunity and drains task 0x4F in
FIFO order. A1 uses a modeled movie lookup, geometry and six-slot pool.
Prequeue slots 0 and 1, without a third slot. Supply recorder registration
and active task states. No elapsed time, DMA or physical error is simulated.
"""

import argparse
from collections import deque
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP as SP

from fault_checks import check_pair
from plane_checks import event_plane
from replay_movie_events import read_segments_and_profile
from replay_latch_slots import request, state
from replay_latch_window import launch, IRQ, STATUS, VECTOR
from replay_order_raw import B, DEV, EVENT, SLOT
from replay_transition_start import PC, LR, R0, RAM, STATE

MAIL = 0x0337AB18
MACHINES = 0x02DA49EC
RECORD = RAM + 0x21000
MSG = RAM + 0x31000
SIZE = 0x7FE0
SEEN = 0x01870208
TALLY = 0x01870204
# Interrupt values, two auxiliary sources and task-drain points.
CHANNEL = "channel1"
AUX = "auxiliary"
DRAIN = "drain"
SCHEDULES = {
    "on_time": (1, 2, DRAIN, AUX, DRAIN, CHANNEL, DRAIN),
    "two_slots": (
        1,
        2,
        DRAIN,
        AUX,
        DRAIN,
        CHANNEL,
        DRAIN,
        1,
        2,
        DRAIN,
        AUX,
        DRAIN,
        CHANNEL,
        DRAIN,
    ),
    "mixed_status": (0xD, 2, DRAIN, AUX, DRAIN, CHANNEL, DRAIN),
    "single_alternate": (4, DRAIN),
    "partial_alternate": (1, 4, DRAIN),
    "alternate_first": (4, DRAIN, 1, 2, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "alternate_then_aux": (4, DRAIN, AUX, DRAIN, CHANNEL, DRAIN),
    "alternate_then_channel": (4, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "partial_before_drain": (1, 2, 1, DRAIN, 4, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "drain_before_second": (1, 2, DRAIN, 4, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "drain_after_second": (1, 2, 4, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "drain_after_second_bit3": (1, 2, 8, DRAIN, AUX, DRAIN, CHANNEL, DRAIN),
    "drain_after_two_successes": (1, 2, 1, 2, DRAIN, CHANNEL, DRAIN, AUX, DRAIN),
    "repeat_previous": (
        1,
        2,
        DRAIN,
        AUX,
        DRAIN,
        CHANNEL,
        DRAIN,
        4,
        DRAIN,
        CHANNEL,
        DRAIN,
    ),
}


class Receiver:
    """Reuse the same address space, stopping at message / descriptor boundaries."""

    def __init__(self, m):
        self.m = m
        u = m.cpu
        u.mem_map(RAM + 0x20000, 0x40000)
        u.ctl_flush_tb()
        fp = RAM + 0x17000
        # Build the recorder holder table for context 0, as in replay_ready_movie.
        m.task = 0x20
        self.run(0x023306D8, 0x0233073C, r4=fp - 0x38, r5=0)
        holders = m.get(fp - 0x38, "11I")
        assert holders == (10, *(EVENT + i * SIZE for i in range(10)))
        self.run(0x02333C9C, 0x012B6C9C, r11=fp, r4=fp - 0x38, sp=fp - 0x88)
        code, src, dst, n, ptr = m.get(u.reg_read(R0 + 1), "HBBII")
        assert (code, src, dst, n) == (0x1451, 0x20, 0x4A, 52)
        self.send(code, src, dst, u.mem_read(ptr, n), 0x023AADE4)
        assert m.get(0x02D7821C, "13I") == (0x0232EB68, *holders, 0x0232EAD4)
        # Supply the recorder session separately. Leave the live capture task intact.
        m.put(0x02C46BE8 + 0xE, "HI", 11, 0xB60000)
        m.put(0x0337A0E0, "I", 0xB60000)
        m.put(0x01A2F3DC + 0x18 + 0x2D, "B", 3)
        self.run(0x02409500, 0x02409524)
        assert m.get(0x01A436EC, "11I") == holders
        m.put(MACHINES, "H", 1)
        m.put(MACHINES + 52, "H", 3)
        m.task = 0x4F

    def run(self, start, stop, **regs):
        u = self.m.cpu
        u.reg_write(SP, RAM + 0x18000)
        u.reg_write(LR, RAM)
        for k, v in regs.items():
            u.reg_write(SP if k == "sp" else R0 + int(k[1:]), v)
        u.emu_start(start, stop, count=500000)
        assert u.reg_read(PC) == stop, hex(u.reg_read(PC))

    def send(self, code, src, dst, body, stop):
        m = self.m
        m.task = 0x4A
        m.put(MAIL + 4, "HBBII", code, src, dst, len(body), MAIL + 16)
        m.cpu.mem_write(MAIL + 16, bytes(body))
        self.run(0x023AADB4, stop, r5=MAIL, r6=0xFFFFFFFF, r7=MAIL + 16)

    def accept(self, packet, *, limit=2):
        m = self.m
        u = m.cpu
        assert packet[:3] == (0x14DE, 0x4F, 0x4A) and len(packet[3]) == 8
        i, code = struct.unpack_from("<IB", packet[3])
        assert i < limit <= m.count and code == 0
        u.ctl_flush_tb()
        self.send(*packet, 0x012B6C9C)
        msg, src, dst, n, ptr = m.get(u.reg_read(R0 + 1), "HBBII")
        ev = EVENT + SIZE * i
        assert (msg, src, dst, n, m.get(ptr)[0]) == (0x126E, 0x4A, 0x20, 48, ev)
        base = m.get(ev + 8, "Q")[0]
        pitch, span = m.get(ev + 0x18, "II")
        result = dict(
            slot=i, event_126e=hex(ev), base=hex(base), pitch=pitch, span=span
        )
        if not base or not pitch or not span:
            # A notification alone is insufficient. Stop before conversion.
            result["receiver"] = "empty_event_not_followed"
        else:
            m.task = 0x20
            m.put(MSG, "H", msg)
            u.mem_write(MSG + 16, bytes(u.mem_read(ptr, n)))
            self.run(0x0232DF88, 0x0232E048, r0=RECORD, r1=MSG, r2=0, sp=RAM + 0x4C000)
            fp = u.reg_read(R0 + 11)
            assert m.get(RECORD + 0x7A04) == (i,)
            assert m.get(fp - 0x4C, "Q") == m.get(SLOT + 64 * i + 24, "Q") == (base,)
            assert m.get(fp - 0x38) == (pitch,) == (8192,)
            result["receiver"] = "descriptor"
        m.task = 0x4F
        return result


def run(fw, mode, scenario, probe=None):
    m = launch(fw, mode)
    assert m.tick() == 3
    slots = [request(m, i) for i in range(2)]
    rx = Receiver(m)
    if probe is not None:
        probe(m, slots[0])
    assert m.get(STATE) == (5,) and m.get(0x02D68838, "B") == (14,)
    assert m.get(0x01B0996C) == (0x024D4638,) and m.get(DEV + 0xF4C) == (0x024B8C38,)
    assert m.get(0x03515BAC) == (0x02404188,)
    assert m.get(0x02D93280 + 0x2C) == (0x02364DA0,)
    assert m.get(0x017683CC + 4) == (0x0132748C,)
    assert m.get(VECTOR) == (IRQ,)
    queue = deque()
    log = []
    receivers = []
    selected = []
    accesses = []
    sites = []
    mask_writes = []

    def write_mask(u, op, addr, n, val, data):
        mask_writes.append((hex(u.reg_read(PC)), val))

    def code(u, pc, n, data):
        sites.append(pc)
        if pc == 0x024D8528:
            selected.append(u.reg_read(R0))

    def count(u, op, addr, n, val, data):
        pc = u.reg_read(PC)
        accesses.append((hex(pc), hex(addr)))

    for pc in (
        0x024D8528,
        0x024B8DEC,
        0x024CD4C0,
        0x024D38E8,
        0x024D885C,
        0x024D8F6C,
        0x024D843C,
        0x02404188,
        0x024F1D20,
        0x024D4638,
        0x024B8C38,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc)
    m.cpu.hook_add(uc.UC_HOOK_MEM_READ, count, begin=TALLY, end=SEEN + 3)
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write_mask, begin=B + 0x5F4, end=B + 0x5F4)
    m.cpu.ctl_flush_tb()

    def mark(action, **extra):
        log.append(
            dict(
                action=action,
                mask=m.get(B + 0x5F4, "B")[0],
                selected_word=m.get(B + 0x5C4)[0],
                slots=[state(m, i) for i in (0, 1)],
                counts=m.get(TALLY, "II"),
                **extra,
            )
        )

    for step in SCHEDULES[scenario]:
        m.task = 0x4F
        if step == DRAIN:
            while queue:
                msg, src, dst, body = queue.popleft()
                before = len(m.out)
                cut = len(sites)
                prev = len(selected)
                offset = len(mask_writes)
                assert m.deliver(msg, body, src) == 5
                segment = sites[cut:]
                trace = dict(message=hex(msg))
                if msg == 0x154B:
                    assert not body and 0x024B8DEC in segment
                    assert len(selected) == prev and not m.out[before:]
                if msg == 0x1549:
                    assert 0x024CD4C0 in segment and 0x024D38E8 in segment
                    assert len(selected) == prev + 1
                    i = selected[-1]
                    a = struct.unpack_from("<Q", body)[0]
                    ev = EVENT + SIZE * i
                    trace.update(
                        receipt_primary=hex(a),
                        picked=i,
                        event_secondary=hex(m.get(ev + 8, "Q")[0]),
                    )
                    if a != int(slots[i]["primary"], 16):
                        trace["identity"] = "address_conflict"
                    else:
                        matched = event_plane(
                            i,
                            m.cpu.mem_read(SLOT + 64 * i, 64),
                            body,
                            m.cpu.mem_read(ev, 32),
                        )
                        assert matched["plane"] == "secondary"
                        trace["identity"] = "address_match"
                if msg == 0x153F:
                    assert 0x024D885C in segment
                if msg == 0x1548:
                    assert 0x024D8F6C in segment
                for packet in m.out[before:]:
                    if packet[0] == 0x14DE:
                        assert 0x024D843C in segment and 0x02404188 in segment
                        obj = rx.accept(packet)
                        receivers.append(obj)
                        trace["forwarded"] = obj
                mark("consume", mask_writes=mask_writes[offset:], **trace)
            continue

        n = len(m.out)
        if step == CHANNEL:
            m.call(0x0132748C)
        elif step == AUX:
            m.call(0x02364DA0, 0)
        else:
            m.put(STATUS, "I", step)
            m.call(IRQ)
        posted = m.out[n:]
        assert all(p[1:3] == (0x4F, 0x4F) for p in posted)
        if step in (CHANNEL, AUX):
            assert len(posted) == 1 and posted[0][0] == (
                0x153F if step == CHANNEL else 0x1548
            )
        queue.extend(posted)
        mark(
            "input",
            source=step if isinstance(step, str) else hex(step),
            posted=[hex(p[0]) for p in posted],
        )
    assert not queue
    issues = check_pair(slots, log)
    assert mask_writes.count(("0x24d8894", 3)) == int(
        scenario in ("alternate_then_channel", "repeat_previous")
    )
    assert not sites.count(0x024F1D20)
    assert set(accesses).issubset(
        {("0x11b265c", "0x1870208"), ("0x11b2674", "0x1870204")}
    )
    return dict(
        mode=hex(mode),
        scenario=scenario,
        log=log,
        selected=selected,
        issues=issues,
        recorder=receivers,
        counter_readers=sorted(set(accesses)),
        fallback=sites.count(0x024F1D20),
    )


def replay(fw):
    # Slot numbers in the actual 0x14DE / 0x126E messages, including the
    # empty event that stops before descriptor conversion.
    expected = {
        "on_time": [0],
        "two_slots": [0, 1],
        "mixed_status": [0],
        "single_alternate": [],
        "partial_alternate": [],
        "alternate_first": [1],
        "alternate_then_aux": [],
        "alternate_then_channel": [0],
        "partial_before_drain": [0],
        "drain_before_second": [0],
        "drain_after_second": [1],
        "drain_after_second_bit3": [1],
        "drain_after_two_successes": [1],
        "repeat_previous": [0, 0],
    }
    cases = []
    for mode in (0x5E, 0xA1):
        rows = {name: run(fw, mode, name) for name in SCHEDULES}
        for name, r in rows.items():
            assert [e["slot"] for e in r["recorder"]] == expected[name]
            reasons = {issue["reason"] for issue in r["issues"]}
            if name in (
                "drain_after_second",
                "drain_after_second_bit3",
                "drain_after_two_successes",
            ):
                assert "receipt_slot_conflict" in reasons
            elif name == "alternate_then_channel":
                assert "wrong_or_empty_source" in reasons
            elif name == "repeat_previous":
                assert (
                    "duplicate_forward" in reasons and "no_matching_receipt" in reasons
                )
            else:
                assert not reasons
        assert rows["drain_after_two_successes"]["selected"] == [1, 1]
        assert (
            rows["repeat_previous"]["recorder"][0]
            == rows["repeat_previous"]["recorder"][1]
        )
        assert rows["mixed_status"]["log"][-1]["counts"] == (1, 1)
        cases.extend(rows.values())
    return dict(scope=__doc__, schedules=SCHEDULES, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
