"""GFX100S 2.13 auxiliary IRQ registration, recheck and movie notification.

The host starts the registered interrupt function and supplies a distinct
0xFFF7000C snapshot for each CPU read. No write-to-clear behavior, physical
interrupt assertion, event ordering, DMA or frame timing is modeled. The warm
movie start uses a modeled A1 lookup, flags, geometry and six-slot layout.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_latch_slots import request, state
from replay_latch_window import launch
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV
from replay_transition_start import LR, PC, R0

TABLE = 0x01871278
IRQ_ID = 0x6A
ENTRY = TABLE + IRQ_ID * 20
HANDLER = 0x011B7F14
CALLBACK = 0x02364DA0
STATUS = 0xFFF7000C
DRIVER = 0x01A3C194
CONFIG = 0x02D93280
LOW_BITS = (5, 6, 9, 1, 8, 3, 2, 4, 0, 7)


def decoded(word):
    """Only low ten bits of the initial snapshot select pairs to recheck."""
    return sum(
        ((1 << dst) | (1 << (12 + bit)))
        for bit, dst in enumerate(LOW_BITS)
        if word & (1 << bit)
    )


WRAPPER = 0x011E8318
UPPER = 0x024B8C38


def interrupt(m, snapshots=(1, 0), wrapper=False):
    """Run the registered handler with a finite sequence ending in a passing poll."""
    assert m.get(ENTRY + 16) == (HANDLER,)
    assert m.get(DRIVER + 8) == (CALLBACK,)
    assert len(snapshots) >= 2
    mask = snapshots[0] & 0x3FF
    paired = mask | (mask << 16)
    assert all(v & paired for v in snapshots[1:-1]) and not snapshots[-1] & paired
    stream = iter(snapshots)
    accesses = []
    calls = []

    def io(u, op, addr, size, value, data):
        assert addr == STATUS and size == 4
        if op == uc.UC_MEM_READ:
            value = next(stream)
            m.put(STATUS, "I", value)
        accesses.append((op, value))

    def callback(u, pc, size, data):
        calls.append((u.reg_read(LR), u.reg_read(R0)))

    cpu = m.cpu
    handles = [
        cpu.hook_add(
            uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, io, begin=STATUS, end=STATUS + 3
        ),
        cpu.hook_add(uc.UC_HOOK_CODE, callback, begin=CALLBACK, end=CALLBACK),
    ]
    try:
        cpu.ctl_flush_tb()
        m.call(WRAPPER if wrapper else m.get(ENTRY + 16)[0])
    finally:
        for h in handles:
            cpu.hook_del(h)
    assert accesses == [
        (uc.UC_MEM_READ, snapshots[0]),
        (uc.UC_MEM_WRITE, snapshots[0]),
        *((uc.UC_MEM_READ, v) for v in snapshots[1:]),
    ]
    assert calls == [(0x011B7F50, decoded(snapshots[0]))]
    return dict(
        snapshots=list(map(hex, snapshots)),
        ack=hex(accesses[1][1]),
        callback_argument=hex(calls[0][1]),
        polls=len(snapshots) - 1,
    )


# Output masks at +8 of 0x1548 after conversion by 0x0235CDD4.
PAYLOAD = (
    0x4080,
    0x500,
    0xA00,
    0x1001,
    0x2010,
    0x80040,
    0x8004,
    0x10020,
    0x20002,
    0x40008,
)
STEPS = (
    (0, 0),
    (0x03FF0000, 0x03FF0000),
    *((v, v, v << 16, 0) for v in (1 << i for i in range(10))),
    (0x03FF03FF, 1, 0x2000000, 0),
    (0x20, 0x00010001),
)


def registration(m):
    writes = []
    points = []
    captures = []

    def put(u, op, addr, n, val, data):
        assert n == 4
        writes.append((hex(addr), hex(val), hex(u.reg_read(PC)), hex(u.reg_read(LR))))

    def code(u, pc, n, data):
        r0, r1, r2, r3 = [u.reg_read(R0 + i) for i in range(4)]
        if pc == 0x02370594:
            assert (r0, r1) == (CONFIG, CALLBACK)
        elif pc in (0x0237AEB8, 0x021F2114):
            if r2 != CONFIG:
                return
            assert (r0, r1, r3) == (2, 0x1F00FF, 0)
        elif pc == 0x011BCD60:
            assert r1 == CALLBACK
        elif pc == 0x011E8DE4:
            if r0 != 0x58:
                return
        elif pc == 0x011E8BA8:
            if r1 != HANDLER:
                return
            assert r2 == DRIVER + 4 and m.get(r0, "4I") == (IRQ_ID, 0xD0, 3, 2)
        elif pc == 0x011B81E4:
            assert (r1, r2) == (1, 0x3DF3FF)
        captures.append(hex(pc))

    sites = (
        0x0237C394,
        0x02370594,
        0x0237AEB8,
        0x021F2114,
        0x011BCD60,
        0x011E8DE4,
        0x011E8BA8,
        0x011B81E4,
        0x02360F04,
    )
    points.extend(
        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc) for pc in sites
    )
    for addr in (
        DRIVER + 8,
        ENTRY + 16,
        STATUS - 8,
        STATUS - 4,
        0xFFF702E4,
        DEV + 0xF4C,
    ):
        points.append(m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, put, begin=addr, end=addr))
    m.cpu.ctl_flush_tb()
    assert m.get(0x015A81AC + IRQ_ID * 4) == (WRAPPER,)
    assert m.tick() == 3 and not captures
    assert m.get(DRIVER + 8) == m.get(ENTRY + 16) == (0,)
    assert m.get(STATUS - 8, "2I") == (0x3FF0000,) * 2
    request(m, 0)
    assert captures == list(map(hex, sites))
    n = len(writes)
    request(m, 1)
    assert captures == list(map(hex, sites)) and n == len(writes)
    for h in points:
        m.cpu.hook_del(h)
    assert m.get(ENTRY, "5I") == (IRQ_ID, 0xD0, 3, 2, HANDLER)
    assert m.get(DRIVER + 8) == m.get(CONFIG + 0x2C) == (CALLBACK,)
    assert m.get(0xFFF702E4) == (0x120,)
    assert m.get(STATUS - 8, "2I") == (0x03FF03FF, 0x03FF03DF)
    assert m.get(DEV + 0xF48, "B") == (1,) and m.get(DEV + 0xF4C) == (UPPER,)
    assert m.get(DEV + 0x1130, "B") == (0,)
    m.task = 0x4F
    return dict(sites=captures, writes=writes)


def pair(m):
    return [state(m, i) for i in range(2)]


def sample(m, seq):
    mask = []
    calls = []

    def write(u, op, a, n, v, d):
        mask.append((hex(u.reg_read(PC)), v))

    def capture(u, pc, n, d):
        if pc == UPPER:
            assert u.reg_read(LR) == 0x02364B48 and u.reg_read(R0) == 0
        calls.append(hex(pc))

    pcs = (
        WRAPPER,
        0x011E6320,
        HANDLER,
        0x0236468C,
        0x0235DC34,
        0x0235CDD4,
        UPPER,
        0x024B8CB4,
    )
    hs = [m.cpu.hook_add(uc.UC_HOOK_CODE, capture, begin=p, end=p) for p in pcs]
    hs.append(
        m.cpu.hook_add(
            uc.UC_HOOK_MEM_WRITE, write, begin=DEV + 0x1124, end=DEV + 0x1124
        )
    )
    old = pair(m)
    n = len(m.out)
    initial = m.get(DEV + 0x12F4)[0]
    result = interrupt(m, seq, wrapper=True)
    for h in hs:
        m.cpu.hook_del(h)
    assert calls == list(map(hex, pcs))
    assert [v for _, v in mask] == [0x1F00FF, 0]
    assert pair(m) == old
    assert m.get(DEV + 0x1124, "2I") == (0, decoded(seq[0]))
    (msg,) = m.out[n:]
    assert msg[:3] == (0x1548, 0x4F, 0x4F) and len(msg[3]) == 32
    bank, ptr, word = struct.unpack_from("<III", msg[3])
    assert bank == initial and ptr == 0x02AAE900
    assert word == sum(v for i, v in enumerate(PAYLOAD) if seq[0] & (1 << i))
    assert (bank, m.get(DEV + 0x12F4)[0]) in (
        (0xFFF10000, 0xFFF17000),
        (0xFFF17000, 0xFFF10000),
    )
    return dict(
        **result, gate=mask, calls=calls, word_1548=hex(word), bank=hex(bank), slots=old
    )


def stop(m, entry):
    pcs = (
        0x0235E1C4,
        0x0237AF2C,
        0x024D360C,
        0x024B8CC0,
        0x02361C90,
        0x0237B294,
        UPPER,
        0x024B8BF0,
    )
    calls = []

    def code(u, pc, n, d):
        if pc == UPPER:
            assert u.reg_read(LR) == 0x0237B2EC and u.reg_read(R0) == 1
        calls.append(hex(pc))

    for pc in pcs:
        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc)
    m.cpu.ctl_flush_tb()
    before = pair(m)
    n = len(m.out)
    assert m.get(DEV, "B") == (3,) and m.get(DEV + 0xF48, "B") == (1,)
    assert m.get(0x035169B8 + 0xC15, "B") == (1,)
    assert m.call(entry) == 0
    full = entry == 0x024D15D0
    assert calls == list(
        map(hex, (pcs[:4] + (pcs[-1],) if full else (pcs[4],)) + pcs[5:])
    )
    assert m.out[n:] == [(0x154B, 0x4F, 0x4F, b"")] * (2 if full else 1)
    assert pair(m) == ([(3, 0, 0), (2, 0, 0)] if full else before)
    assert m.get(DRIVER + 8) == m.get(ENTRY + 16) == m.get(DEV + 0xF4C) == (0,)
    assert m.get(STATUS - 8, "2I") == (0x3FF0000,) * 2
    m.call(WRAPPER)
    assert len(m.out) - n == 1 + int(full)
    return dict(
        entry=hex(entry),
        calls=calls,
        before=before,
        after=pair(m),
        empty_154b=len(m.out) - n,
    )


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        m = launch(fw, mode)
        reg = registration(m)
        samples = [sample(m, s) for s in STEPS]
        assert m.get(B + 0x5F4, "B") == (0,)
        exits = []
        for entry in (0x02361C90, 0x024D15D0):
            m = launch(fw, mode)
            assert registration(m) == reg
            exits.append(stop(m, entry))
        cases.append(
            dict(mode=hex(mode), registration=reg, series=samples, exits=exits)
        )
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
