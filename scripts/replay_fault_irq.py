"""Probe CCDIF low-bit priority and callback registration on GFX100S 2.13.

Each case starts from a fresh warm movie transition. A1 uses a modeled movie
row, flags and six-slot layout. Host-supplied snapshots are independent of
CPU register writes. No DMA, flag legality, interrupt timing or hardware
interpretation of status, masks, clearing or overrun conditions is assumed.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc

from replay_latch_ccdif import (
    B,
    DEV,
    DIAGNOSTICS,
    EVENT,
    IRQ,
    OTHER,
    PORT,
    SLOT,
    STATUS,
    SUCCESS,
    VECTOR,
    observe,
)
from replay_latch_window import launch
from replay_movie_events import read_segments_and_profile
from replay_transition_start import LR, R0

COUNTS = 0x01870204
SHADOW = 0x01A47298


def prepare(fw, mode, variant):
    m = launch(fw, mode)
    assert m.tick() == 3 and not m.writes
    dual = int(variant != "single_request")
    readback = 0 if variant == "readback_zero" else dual
    config = 0x01000100 | (dual << 22)
    enabled = 0xF if readback else 0xD
    trace = []

    configuring = True

    def probe(cpu, pc, size, data):
        if not configuring:
            return
        lr = cpu.reg_read(LR)
        r0, r1, r2 = (cpu.reg_read(R0 + i) for i in range(3))
        if pc == 0x0235EAD4:
            assert lr == 0x024D4384 and r0 == 1
            if not dual:
                # Keep both software slot addresses but submit only the first plane.
                cpu.reg_write(R0, 0)
            trace.append(("request", dual))
        elif pc == 0x0237AEB8 and lr == 0x0235ED40:
            assert (r0, r1, r2) == (2, config, DEV + 0x30)
            trace.append(("driver", hex(r1)))
        elif pc == 0x011B4758:
            assert r2 == dual and lr == (0x021F25B4 if dual else 0x021F2274)
            trace.append(("c074", r2))
        elif pc == 0x011B3658 and lr == 0x021F265C:
            assert (r1, r2) == (SUCCESS, OTHER)
            trace.append(("register", hex(r0)))
        elif pc == 0x011B22B0:
            assert r0 == 0 and lr == 0x011B3728
            assert m.get(PORT + 0x74) == (dual,)
            if variant == "readback_zero":
                # Change only the value seen by the registration helper.
                m.put(PORT + 0x74, "I", 0)
            trace.append(("sample", readback))
        elif pc == 0x011B26A0 and r0 == 2:
            assert lr == 0x011B379C and (r1, r2) == (1, enabled)
            trace.append(("c060", hex(r2)))

    for pc in (0x0235EAD4, 0x0237AEB8, 0x011B4758, 0x011B3658, 0x011B22B0, 0x011B26A0):
        m.cpu.hook_add(uc.UC_HOOK_CODE, probe, begin=pc, end=pc)
    m.cpu.ctl_flush_tb()
    assert m.tick() == 5
    configuring = False
    assert [k for k, v in trace] == [
        "request",
        "driver",
        "c074",
        "register",
        "sample",
        "c060",
    ]
    assert m.get(DEV + 0x1C0, "B") == (dual,)
    assert m.get(DEV + 0x232, "B") == (0,)
    assert m.writes[-3:] == [(0x64, 15), (0x60, enabled), (0x40, 1)]
    second = [a for a, v in m.writes if a in (0x78, 0x7C, 0x80, 0x84, 0x88, 0x8C)]
    assert second == ([0x78, 0x7C, 0x80, 0x84, 0x88, 0x8C] if dual else [])
    assert m.get(VECTOR) == (IRQ,)
    assert m.get(0x01A41024) == (SUCCESS,) and m.get(0x01A41034) == (OTHER,)
    return m, dict(trace=trace, secondary_registers=list(map(hex, second)))


def case(fw, mode, flag, variant="stock_request"):
    m, config = prepare(fw, mode, variant)
    m.task = 0x4F
    reads, callbacks, counter = observe(m)
    start = len(m.out)
    before = m.get(COUNTS, "2I")
    n = len(m.writes)
    m.put(STATUS, "I", flag)
    m.call(m.get(VECTOR)[0])
    assert m.get(SHADOW) == (flag,)
    ack = 2 if flag & 2 else 13
    assert [(a, v) for a, v in m.writes[n:] if a == 0x64] == [(0x64, ack)]
    assert reads.count(0x64) == 1 and reads[0] == 0x64 and 0x60 not in reads
    assert [a for a in reads if a in DIAGNOSTICS] == (
        [] if flag & 2 else list(DIAGNOSTICS)
    )
    delta = tuple(a - b for a, b in zip(m.get(COUNTS, "2I"), before))
    assert delta == tuple(int(not (flag & 2) and bool(flag & bit)) for bit in (8, 4))
    expected = []
    if flag & 1:
        expected.append((SUCCESS, 0x011B2608))
    if flag & 2:
        expected.append((SUCCESS, 0x011B2634))
    if not flag & 3:
        expected.append((OTHER, 0x011B269C))
    assert callbacks == expected
    messages = m.out[start:]
    if not flag & 3:
        expected_msg = 0x154B
        assert counter == [1, 0]
    elif variant == "single_request":
        assert flag == 1 and counter == [1]
        expected_msg = 0x1549
    elif flag & 3 == 3:
        expected_msg = 0x1549
        assert counter == [1, 2, 0]
    else:
        expected_msg = None
        assert counter == [1]
    assert [x[0] for x in messages] == ([] if expected_msg is None else [expected_msg])
    assert m.get(SLOT + 0x30, "B3xI") == ((3 if messages else 2), 0)
    event = None
    if expected_msg == 0x1549:
        assert m.deliver(expected_msg, messages[0][3]) == 5
        assert m.get(B + 0x5F4, "B") == (1,)
        addr = m.get(EVENT + 8, "Q")[0]
        pitch, span = m.get(EVENT + 0x18, "2I")
        assert addr == m.get(SLOT + 0x18, "Q")[0] == 0xBB020080
        assert (pitch, span) == (8192, 8192 * (2912 if mode == 0xA1 else 2204))
        event = dict(address=hex(addr), pitch=pitch, span=span)
    else:
        assert m.get(B + 0x5F4, "B") == (0,)
    return dict(
        mode=hex(mode),
        variant=variant,
        config=config,
        input_c064=hex(flag),
        written_c064=hex(ack),
        diagnostic_reads=[hex(a) for a in reads if a in DIAGNOSTICS],
        increments_01870204_208=delta,
        callback_calls=[hex(lr - 4) for _, lr in callbacks],
        device_232=counter,
        posted=hex(expected_msg) if messages else None,
        consumed_1549=event,
    )


def replay(fw):
    rows = []
    for mode in (0x5E, 0xA1):
        results = [case(fw, mode, f) for f in range(16)]
        assert [r["posted"] for r in results] == ["0x154b", None, None, "0x1549"] * 4
        results.extend(
            case(fw, mode, f, variant)
            for f, variant in (
                (1, "single_request"),
                (1, "readback_zero"),
                (3, "readback_zero"),
            )
        )
        rows.extend(results)
    return dict(scope=__doc__, cases=rows)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
