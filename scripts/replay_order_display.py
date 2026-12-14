"""GFX100S 2.13 display completion and one-shot preset scheduling controls.

Independent starting display state and flags. Host supplies two client addresses,
the callback at the registration fragment, device completions and queue timing.
Hardware setup fragments are skipped. No claim that these callbacks occur at
this point on a camera, that the hardware reads pixels, or that RAW is ready.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_order_sender import display as dispatch
from replay_transition_start import DISPLAY, PC, R0, RAM, Switch
from transition_checks import window

D = 0x032BD278
DEVICE = 0x02D91F80
CACHE = 0x02C450FC
CALLBACK = 0x025163FC
ENQUEUE = 0x02524C9C
COMPLETIONS = (0x02364D8C, 0x02364D78)
POST = (0x1630, 0x50, 0x50, b"")


def setup(firmware, state, mode):
    m = Switch(*firmware)
    m.start(False, mode == 0xA1)
    m.transition(False)
    m.put(DISPLAY, "B", state)
    m.start(True, mode == 0xA1)
    assert m.get(CACHE, "B") == (0x7E,)
    m.clear()
    m.task = 0x50
    # Simulated pre-existing display callback. The later 0x162E packet
    # will set fresh flags and a new display type if the state accepts it.
    m.put(D + 0xF8E, "B", 1)
    m.put(D + 0xC, "I", 1)
    assert m.get(D + 0xF91, "2B") == (0, 0)
    return m


def observe(m):
    sites = []
    changes = []

    def branch(cpu, pc, size, user):
        sites.append(pc)

    def write(cpu, access, address, size, value, user):
        assert size == 1
        changes.append((hex(cpu.reg_read(PC)), hex(address - D), value))

    for pc in (
        0x02364C20,
        CALLBACK,
        0x02516528,
        ENQUEUE,
        0x0251B608,
        0x0251C7A4,
        0x0251CEF8,
        0x0251DB84,
        0x0251C520,
        0x0251D45C,
        0x0251E248,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, branch, begin=pc, end=pc)
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=D + 0xF91, end=D + 0xF92)
    m.cpu.ctl_flush_tb()
    return sites, changes


def register(m):
    """Two nonzero synthetic display descriptors, no third client."""
    m.put(DEVICE, "B", 3)
    assert m.get(DEVICE + 0x238, "B") == m.get(DEVICE + 0x1130, "B") == (0,)
    sp = RAM + 0x18000
    fp = sp + 0x300
    m.put(fp - 0xD8, "I", 0x62000000)
    m.put(fp - 0xDC, "I", 0x63000000)
    m.cpu.reg_write(arm.UC_ARM_REG_SP, sp)
    m.cpu.reg_write(arm.UC_ARM_REG_R11, fp)
    m.cpu.reg_write(R0 + 6, CALLBACK)
    # Retain the real argument passage, callback slot and registration mask.
    # Skip unrelated device setup between the three fragments.
    for start, stop in (
        (0x02519128, 0x0236583C),
        (0x023659F8, 0x02365A40),
        (0x02365B48, 0x02365BB4),
    ):
        m.cpu.emu_start(start, stop, count=500000)
        assert m.cpu.reg_read(PC) == stop
    assert m.get(DEVICE + 0x23C) == (CALLBACK,)
    assert m.get(DEVICE + 0x238, "B") == (1,)
    assert m.get(DEVICE + 0x8B4, "II") == (0, 0x600)


def joined(m, sites, reverse):
    m.task = 0x50
    first, second = COMPLETIONS[::-1] if reverse else COMPLETIONS
    before = sites.count(CALLBACK)
    m.call(first)
    assert m.get(DEVICE + 0x8B4) == (0x400 if reverse else 0x200,)
    assert sites.count(CALLBACK) == before
    m.call(second)
    assert m.get(DEVICE + 0x8B4) == (0,)
    assert sites.count(CALLBACK) == before + 1
    assert sites.count(0x02364C20) == before + 1


def target(mode):
    return (83, 2912) if mode == 0xA1 else (1143, 2208)


def callback_case(firmware, state, mode, consume_early):
    m = setup(firmware, state, mode)
    sites, changes = observe(m)
    register(m)
    joined(m, sites, False)
    assert m.out == [POST]
    assert changes == [("0x251643c", "0xf91", 1), ("0x251655c", "0xf92", 1)]
    source = (0x0251B608, 0x0251C7A4, 0x0251DB84)[(state - 3) // 2]
    assert sites[-3:] == [0x02516528, source, ENQUEUE]
    assert not m.batches
    if consume_early:
        dispatch(m, m.out[0])
    assert m.deliver(0x1540) == 2
    assert m.get(CACHE, "B") == (mode,)
    assert len(m.bus) == 20
    if not consume_early:
        dispatch(m, m.out[0])
    submitted = window(m.batches)
    assert submitted == ((83, 972) if consume_early else target(mode))
    # Attempt a second pair of completions in the opposite order. The
    # same callback runs but the send latch is still set.
    joined(m, sites, True)
    assert sites.count(0x02516528) == 2 and sites.count(ENQUEUE) == 1
    assert m.get(D + 0xF91, "2B") == (1, 1)
    assert len(m.out) == 2 and m.out[1][:3] == (0x162E, 0x4F, 0x50)
    update = m.out[1]
    assert update[3][0x70:0x72] == bytes([0, 1])
    m.clear()
    sites.clear()
    dispatch(m, update)
    # The display may accept 0x162E and take a direct path without
    # enqueuing another 0x1630. Retain the unmodified message payload.
    accepts = state in (4, 5, 6, 8)
    assert not m.out
    assert (0x0251C520 in sites) == accepts
    assert (0x02519C68 in m.trace) == accepts
    assert m.get(DISPLAY, "B") == (4 if accepts else state,)
    if accepts:
        assert window(m.batches) == target(mode)
        assert changes[-2:] == [("0x25123f4", "0xf92", 0), ("0x251655c", "0xf92", 1)]
    else:
        assert not m.batches
    return dict(
        mode=hex(mode),
        state=state,
        send_site=hex(source),
        consumption="before_1540" if consume_early else "after_1540",
        from_1630=submitted,
        posts_after_two_joins=1,
        flag_writes=changes,
        from_162e=window(m.batches) if accepts else None,
        display_after_162e=m.get(DISPLAY, "B")[0],
    )


def indirect(firmware, state, via_wrapper):
    """Compare the common callback and a direct 0x0251C700 entry."""
    m = setup(firmware, state, 0x5E)
    m.put(D + 0xC, "I", 2)
    sites, changes = observe(m)
    entry = CALLBACK if via_wrapper else 0x0251C700
    m.call(entry)
    assert m.out == [(0x15E7, 0x50, 0x50, b"")]
    dispatch(m, m.out[0])
    assert (POST in m.out) == (not via_wrapper)
    assert (0x0251CEF8 in sites) == (not via_wrapper)
    return dict(
        state=state,
        entry=hex(entry),
        flag_writes=changes,
        messages=[hex(p[0]) for p in m.out],
    )


def direct(firmware, selector, busy):
    """Independent controls for the three calls bypassing the local queue."""
    m = setup(firmware, 4, 0xA1)
    m.deliver(0x1540)
    m.clear()
    m.task = 0x50
    m.put(D + 0xF8D, "B", selector)
    m.put(D + 0xF91, "BB", 1, int(busy))
    sites, changes = observe(m)
    m.call(0x02511B94)
    expected = (0x0251C520, 0x0251D45C, 0x0251E248)[selector]
    state = m.get(DISPLAY, "B")[0]
    assert state == 4 + selector * 2
    assert 0x02516528 in sites and (expected in sites) == (not busy)
    assert (0x02519C68 in m.trace) == (not busy)
    assert POST not in m.out
    if busy:
        assert not m.batches
    else:
        assert window(m.batches) == target(0xA1)
    return dict(
        selector=selector,
        state=state,
        busy=busy,
        flag_writes=changes,
        call_site=None if busy else hex(expected),
        window=None if busy else window(m.batches),
    )


def replay(firmware):
    return dict(
        scope=__doc__,
        display_base=hex(D),
        simulated_completion_mask="0x600",
        callback_cases=[
            callback_case(firmware, s, mode, early)
            for mode in (0x5E, 0xA1)
            for s in range(3, 9)
            for early in (True, False)
        ],
        count_two=[indirect(firmware, s, via) for s in (5, 6) for via in (True, False)],
        direct_controls=[
            direct(firmware, i, busy) for i in range(3) for busy in (False, True)
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
