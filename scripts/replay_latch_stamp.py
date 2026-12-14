"""Trace 0x40/41 replies, the 0x1549 tail and RAW slot selection on GFX100S 2.13.

Warm start, deterministic peripheral replies, queue delivery and two simulated
successes. A1 uses the existing modeled movie row and pool. No physical clock,
pixel data, hardware interpretation of register names or sensor latch assumed.
"""

import argparse
from collections import deque
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_apply_bus import setup
from replay_apply_readback import CHECK
from replay_movie_events import read_segments_and_profile
from replay_order_raw import DEV, EVENT, SLOT
from replay_transition_start import INBOX, LR, PC, R0

TAIL = DEV + 0x1EC
MARK = (0x7654, 0x2468ACE0)
DEFAULT = (0xFFF,) * 3
START = 0xFFF6C040
PAIR = 0xFFF701A0
CENTER = 0xFFF701A4
CALLERS = (0x024D5A14, 0x024D9608, 0x024D581C)


def limits(t):
    # Effective offsets for these two specific replay contexts.
    return (min(65535, t + 0x200) << 16) | max(0, t - 0x1000)


def parity(m):
    """Separate alternate argument after RAW ready, without sending a message."""
    rows = []
    for x, y in [(0, 0), (1, 0), (0, 1), (1, 1), (2, 3), (7, 8)]:
        m.put(DEV + 0x1D8, "II", x, y)
        m.put(TAIL, "HxxI", *MARK)
        m.call(0x02385700, 3)
        a, b, c = m.get(TAIL, "BBxxI")
        assert (a, b, c) == ((x + 1) % 2, y % 2, 0)
        rows.append((x, y, a, b, c))
    return rows


def case(firmware, mode, name, values=DEFAULT):
    m, _ = setup(firmware, mode, True, 0, "PAB")
    m.watch_batch("warm")
    values = tuple(values)
    m.replies.update(
        {0x40: deque(v & 255 for v in values), 0x41: deque(v >> 8 for v in values)}
    )
    callers = []
    outputs = []
    copies = []
    events = []
    zero = []
    counters = []
    reads = []
    selected = []

    def code(cpu, pc, size, data):
        r0 = cpu.reg_read(R0)
        if pc == 0x02504318:
            callers.append(cpu.reg_read(LR))
        elif pc == 0x02504468:
            outputs.append(m.get(cpu.reg_read(R0 + 4) + 0x20, "H")[0])
            events.append("reply")
        elif pc == 0x0250CE5C:
            assert cpu.reg_read(R0 + 3) == m.get(r0 + 0x20, "H")[0]
            copies.append(cpu.reg_read(R0 + 3))
        elif pc == 0x02385700:
            if r0 == 1:
                events.append("tail_init")
                if name == "before_reset":
                    m.put(TAIL, "HxxI", *MARK)
        elif pc == 0x024D38E8:
            assert cpu.reg_read(R0 + 1) == 3
            events.append("scan_status_3")
        elif pc == 0x024D38EC:
            selected.append(r0)
        elif pc == 0x024CD4C0:
            events.append("receive_1549")

    def write(cpu, access, a, n, v, data):
        pc = cpu.reg_read(PC)
        if a in (START, PAIR, CENTER):
            assert n == 4 and pc == 0x0005AF98
            assert (
                cpu.reg_read(LR)
                == {START: 0x011B2AA0, PAIR: 0x011B8620, CENTER: 0x011B8640}[a]
            )
            events.append((a, v))
        elif pc in (0x02385788, 0x0238578C, 0x02385790):
            zero.append((pc, a - TAIL, n, v))
        elif a in (DEV + 0x228, DEV + 0x232):
            counters.append((a - DEV, v))

    def read(cpu, access, a, n, v, data):
        if m.get(INBOX, "H") == (0x1549,):
            reads.append((cpu.reg_read(PC), a - INBOX - 16, n))

    for pc in (
        0x02504318,
        0x02504468,
        0x0250CE5C,
        0x02385700,
        0x024D38E8,
        0x024D38EC,
        0x024CD4C0,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc)
    for lo, hi in (
        (START, START),
        (PAIR, CENTER),
        (TAIL, TAIL + 7),
        (DEV + 0x228, DEV + 0x232),
    ):
        m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=lo, end=hi)
    for offset in (0, 0x100):
        m.cpu.hook_add(
            uc.UC_HOOK_MEM_READ,
            read,
            begin=INBOX + offset + 16,
            end=INBOX + offset + 39,
        )
    m.cpu.ctl_flush_tb()
    m.start(True, m.model, a1_record_state=3)
    assert m.tick() == 3 and m.tick() == 5
    assert tuple(callers) == CALLERS and tuple(outputs) == values
    a, b, c = values
    assert copies == [a, c]
    assert m.reads_at_request == [(1, CHECK[mode]), (64, a & 255), (65, a >> 8)]
    assert m.get(0x035107C8, "H") == m.get(0x0351044C, "H") == (b,)
    assert m.get(DEV + 0x175C, "H") == (a,) and m.get(DEV + 0x178C, "H") == (c,)
    assert zero == [(0x02385788, 4, 4, 0), (0x0238578C, 0, 1, 0), (0x02385790, 1, 1, 0)]
    assert m.get(TAIL, "HxxI") == (0, 0)
    assert m.get(DEV + 0x228) == (0xFFFFFFFF,)
    tail = (MARK[0] if name == "tail_10" else 0, MARK[1] if name == "tail_14" else 0)
    if any(tail):
        m.put(TAIL, "HxxI", *tail)
    if name == "countdown":
        m.put(DEV + 0x228, "I", 2)
    raw = m.finish()
    assert events == [
        "reply",
        "tail_init",
        (START, 1),
        (PAIR, limits(a)),
        (CENTER, 0x02000000 | a),
        "reply",
        "reply",
        (PAIR, limits(c)),
        (CENTER, 0x02000000 | c),
        "receive_1549",
        "scan_status_3",
    ], events
    assert selected == [0]
    assert [v for k, v in counters if k == 0x232] == [0, 1, 2, 0]
    assert [v for k, v in counters if k == 0x228] == (
        [0xFFFFFFFF, 1, 0] if name == "countdown" else [0xFFFFFFFF]
    )
    (payload,) = [p for msg, src, dst, p in m.out if msg == 0x1549]
    assert len(payload) == 24 and payload[:16] == bytes(m.cpu.mem_read(SLOT, 16))
    assert struct.unpack_from("<HxxI", payload, 16) == tail
    # Outer dispatch copies the inbox to +0x100. Trace both ranges through
    # RAW ready to distinguish that copy from a later use of the fields.
    assert reads == [(0x012BA054, i, 4) for i in range(0, 24, 4)], reads
    assert bytes(m.cpu.mem_read(INBOX + 0x110, 24)) == payload
    result = dict(
        case=name,
        replies=[hex(v) for v in values],
        writes=[
            [hex(x), hex(y)] for x, y in (e for e in events if isinstance(e, tuple))
        ],
        message_1549=payload.hex(),
        status3_slot=selected[0],
        ready=raw["ready_mask"],
        counter_228=[hex(v) for k, v in counters if k == 0x228],
    )
    snapshot = (
        bytes(m.cpu.mem_read(SLOT, 64)),
        bytes(m.cpu.mem_read(EVENT, 0x7FE0)),
        tuple(m.writes),
    )
    if name == "baseline":
        result["alternate_argument_3_xy_ab_word"] = parity(m)
    return result, snapshot


def replay(firmware):
    data = {}
    for mode in CHECK:
        rows = []
        original, reference = case(firmware, mode, "baseline")
        rows.append(original)
        for name, values in (
            ("separate", (0x916A, 0xA27B, 0xB38C)),
            ("saturation", (0x42, 0x167B, 0xFFA5)),
            ("middle_only", (0xFFF, 0x1234, 0xFFF)),
            ("before_reset", DEFAULT),
            ("tail_10", DEFAULT),
            ("tail_14", DEFAULT),
            ("countdown", DEFAULT),
        ):
            row, test = case(firmware, mode, name, values)
            assert test == reference
            if name not in ("tail_10", "tail_14"):
                assert row["message_1549"] == original["message_1549"]
            rows.append(row)
        data[hex(mode)] = rows
    return dict(
        scope=__doc__,
        return_addresses=[hex(pc) for pc in CALLERS],
        controls="before_reset seeds both tail fields at 0x02385700(1). tail_10 and tail_14 separately seed DEV+1EC and +1F0 after setup. countdown supplies 2 at DEV+228. Argument 3 is a separate manual call after RAW ready.",
        comparison="Within each mode all 64 bytes of slot 0, 0x7FE0 bytes of its event record and CCDIF writes at offsets 0x40..0x90 match the baseline.",
        modes=data,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for the firmware replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
