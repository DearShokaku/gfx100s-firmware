"""Replay 0x162C preparation and the registered channel-0 display callback.

The host supplies display pre-state, event opportunities and device replies.
The display cache at +0xF9B can differ from the next recording mode.
No display IRQ timing or sensor latching is inferred.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from replay_movie_events import read_segments_and_profile
from replay_order_sender import D, display
from replay_order_display import COMPLETIONS, DEVICE, register
from replay_transition_start import DISPLAY, LR, PC, R0, Switch

CHANNEL_0 = 0x01327520
SLOT_0 = 0x01B09838 + 0xF4
SELECTOR = D + 0xF9B
PENDING = D + 0x20
WAIT = 0x80000
PROFILE_BYTE = 0x01A41FBC


def pulse(m):
    """Run the registered callback list and consume its task-0x50 messages."""
    old = m.task
    m.task = 0x50
    start = len(m.out)
    try:
        m.call(CHANNEL_0)
        emitted = m.out[start:]
        for packet in emitted:
            if packet[2] == 0x50:
                display(m, packet)
    finally:
        m.task = old
    return [hex(row[0]) for row in m.out[start:]]


def begin(m, packet, key):
    assert packet[:3] == (0x162C, 0x4A, 0x50)
    assert int.from_bytes(packet[3][8:12], "little") == 0x024187CC
    m.put(SELECTOR, "B", key)
    display(m, packet)


def prepare(m, packet, key=0x7B):
    """Successful first-stage fixture for a subsequent 0x15D1 replay."""
    begin(m, packet, key)
    assert m.get(DISPLAY, "B") == (4,)
    assert m.get(PENDING) == (WAIT,)
    assert m.get(SLOT_0) == (0x0251B244,)
    assert m.get(SLOT_0 + 0x40) == (0x0251B428,)
    messages = pulse(m)
    assert messages == ["0x1631", "0x15e3", "0x14e7"]
    assert m.out[-1] == (0x14E7, 0x50, 0x4A, b"\0")
    assert m.get(PENDING) == (0,) and m.get(DISPLAY, "B") == (4,)
    return dict(display_selector=hex(key), messages=messages, display_after=4)


def prepare_joined(m, packet, mode=0x5E, register_fn=register, order="PAB"):
    """Vary a channel-0 pulse P and two completion inputs A and B."""
    assert sorted(order) == list("ABP")
    m.put(D + 0xF7C, "I", 1)
    begin(m, packet, mode)
    assert m.get(PENDING) == (WAIT,) and m.get(D + 0xC) == (1,)
    register_fn(m)
    assert m.task == 0x50
    start = len(m.out)

    def deliver(event):
        if event == "P":
            assert pulse(m) == ["0x15e3"] and m.get(D + 0xC) == (2,)
            return
        index = int(event == "B")
        before = m.get(DEVICE + 0x8B4)[0]
        n = len(m.out)
        m.call(COMPLETIONS[index])
        after = m.get(DEVICE + 0x8B4)[0]
        assert after == (0 if before else 0x200 << index)
        for item in m.out[n:]:
            display(m, item)

    for event in order:
        deliver(event)
    # A join before P can see count 1, so no preparation reply yet.
    waiting = m.get(PENDING)[0]
    assert waiting == (WAIT if order[-1] == "P" else 0)
    first = [hex(row[0]) for row in m.out[start:]]
    if waiting:
        assert first == ["0x15e3"] and m.get(DISPLAY, "B") == (4,)
        deliver("A")
        assert m.get(PENDING) == (WAIT,)
        deliver("B")
    messages = [hex(row[0]) for row in m.out[start:]]
    assert messages == ["0x15e3", "0x1631", "0x15e4", "0x14e7"]
    assert m.out[-1] == (0x14E7, 0x50, 0x4A, b"\0")
    assert m.get(PENDING) == (0,) and m.get(DISPLAY, "B") == (4,)
    return dict(
        cached_mode=hex(mode),
        threshold=1,
        order=order,
        first_messages=first,
        first_pending=hex(waiting),
        extra_pair=bool(waiting),
        messages=messages,
        display_after=4,
    )


def standby(firmware, mode):
    m = Switch(*firmware)
    m.start(False, mode == 0xA1)
    m.put(DISPLAY, "B", 4)
    return m


def request(m):
    """Stop at the upper task's actual 0x162C envelope, before either callback."""
    m.clear()
    m.task = 0x4A
    m.call(0x02404A5C, 0x0A)
    for addr, value in ((0x02DA4A04, 6), (0x02DA4A06, 1), (0x02DA4A20, 4)):
        m.put(addr, "H", value)
    m.event(0x0A)
    m.task = 0x50
    packet = m.out[-1]
    assert packet[:3] == (0x162C, 0x4A, 0x50)
    return packet


def observe(m):
    sites = []
    writes = []

    def tap(cpu, pc, size, data):
        sites.append((pc, cpu.reg_read(LR)))

    def write(cpu, access, addr, size, value, data):
        assert size == 4
        writes.append((cpu.reg_read(PC), value))

    for site in (
        0x0251B244,
        0x025163FC,
        0x02516574,
        0x02516614,
        0x02515368,
        0x024187CC,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, tap, begin=site, end=site)
    for address in (PENDING, D + 0xF7C):
        m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=address, end=address + 3)
    m.cpu.ctl_flush_tb()
    return sites, writes


def warm(firmware, mode, case, expected):
    """Use the first standby update. Changes to its payload are controls only."""
    m = Switch(*firmware)
    m.put(DISPLAY, "B", 4)
    assert m.start(False, mode == 0xA1)["packet_fb"] == 0
    sites, writes = observe(m)
    # Switch initially supplies 1. Change only the emulated profile after
    # startup for the waiting controls, with no edits to the 0x162E payload.
    assert m.get(PROFILE_BYTE, "B") == (1,)
    flag = int(not case.startswith("wait"))
    if not flag:
        m.put(PROFILE_BYTE, "B", 0)
    source = []

    def capture(cpu, pc, size, data):
        source.append((pc, cpu.reg_read(R0), cpu.reg_read(R0 + 4)))

    for pc in (0x0134A6E4, 0x0241A298, 0x02524BC8):
        m.cpu.hook_add(uc.UC_HOOK_CODE, capture, begin=pc, end=pc)
    m.cpu.ctl_flush_tb()
    assert m.deliver(0x1540) == 2
    (send_ptr,) = [r0 for pc, r0, r4 in source if pc == 0x02524BC8]
    assert (0x0241A298, flag, send_ptr + 0x34) in source
    assert any(pc == 0x0134A6E4 and r0 + 0x94 == PROFILE_BYTE for pc, r0, r4 in source)
    pkt = m.out[-1]
    assert pkt[:3] == (0x162E, 0x4F, 0x50)
    payload = bytearray(pkt[3])
    assert payload[0x35] == flag and payload[0x70:0x74] == bytes([0, 1, 0, 3])
    assert m.call(0x02389BD0) == 3
    if case == "byte71_zero":
        payload[0x71] = 0
    elif case == "byte73_mismatch":
        payload[0x73] = 0
    if case == "published_96":
        m.put(0x033CF4E8, "B", 0x96)
    published = m.call(0x02362D08)
    assert published == (0x96 if case == "published_96" else mode)
    display(m, (*pkt[:3], bytes(payload)))
    assert m.get(D + 0x155, "B") == (payload[0x35],)
    assert m.get(D + 0xF8D, "BB") == tuple(payload[0x70:0x72])
    assert m.get(SELECTOR, "B") == (published,)
    assert m.get(D + 0xF7C) == (expected,)
    writer = {1: 0x025121A4, 2: 0x025123E4, 3: 0x025123C0, 4: 0x025123E4}[expected]
    assert (writer, expected) in writes
    assert m.get(D + 0xF97, "B") == (1,)
    assert m.get(D + 0xF9A, "B") == (int(expected != 1),)
    assert m.get(PENDING) == (0,)
    writes.clear()
    sites.clear()
    display(m, request(m))
    if not case.startswith("wait"):
        assert m.out[-1] == (0x14E7, 0x50, 0x4A, b"\0")
        assert sites == [(0x024187CC, 0x02511790)] and not writes
    else:
        assert writes == [(0x025113E4, WAIT)]
        assert m.get(PENDING) == (WAIT,) and len(m.out) == 1
        for index in range(1 if case == "wait_equal" else 2):
            assert pulse(m) == ["0x15e3"]
            assert m.get(D + 0xC) == (index + 2,)
        if case == "wait_block":
            m.put(D + 0xF8F, "B", 1)
        if case == "wait_latched":
            m.put(D + 0xF90, "B", 1)
        if case == "wait_other_mask":
            m.put(PENDING, "I", WAIT | 4)
        register(m)
        n = len(m.out)
        m.call(COMPLETIONS[0])
        assert len(m.out) == n and m.get(DEVICE + 0x8B4) == (0x200,)
        m.call(COMPLETIONS[1])
        assert m.get(DEVICE + 0x8B4) == (0,)
        assert (0x02516574, 0x0251B71C) in sites
        blocked = case in ("wait_equal", "wait_block", "wait_latched")
        assert [row[0] for row in m.out[n:]] == (
            [0x15E4] if blocked else [0x1631, 0x15E4]
        )
        for event in m.out[n:]:
            display(m, event)
        assert m.get(PENDING) == (
            WAIT if blocked else 4 if case == "wait_other_mask" else 0,
        )
        assert (m.out[-1][0] == 0x14E7) == (case == "wait_complete")
        if case == "wait_complete":
            assert (0x024187CC, 0x0251525C) in sites
    state = m.get(DISPLAY, "B")[0]
    assert state == 4
    return dict(
        standby=hex(mode),
        case=case,
        published=hex(published),
        profile_01a41fbc=flag,
        byte35=payload[0x35],
        tail=payload[0x70:0x74].hex(),
        threshold=expected,
        threshold_writer=hex(writer),
        counter=m.get(D + 0xC)[0],
        mask_writes=[[hex(a), hex(v)] for a, v in writes],
        messages=[hex(row[0]) for row in m.out],
        callback_return=[hex(lr) for pc, lr in sites if pc == 0x024187CC],
        display_after=state,
    )


def cold(firmware, mode):
    """No preceding 0x162E. Supply cache and threshold independently."""
    m = standby(firmware, mode)
    sites, writes = observe(m)
    report = prepare_joined(m, request(m), mode)
    assert writes == [(0x025150F0, WAIT), (0x02516644, 0)]
    assert (0x0251B244, 0x01327574) in sites
    assert (0x02516574, 0x0251B71C) in sites
    assert (0x024187CC, 0x0251525C) in sites
    return report


def alternate(firmware, exit_pending):
    """Positive control on another cache value. No synthetic dual registration."""
    m = standby(firmware, 0x5E)
    sites, writes = observe(m)
    pkt = request(m)
    if exit_pending:
        begin(m, pkt, 0x7B)
        m.put(D + 0x24, "B", 1)
        assert pulse(m) == ["0x1631", "0x15e3"]
        assert m.get(DISPLAY, "B") == (15,)
        assert any(pc == 0x02515368 for pc, lr in sites)
    else:
        prepare(m, pkt, 0x7B)
    assert writes == [(0x025150F0, WAIT), (0x02516644, 0)]
    assert (0x02516574, 0x0251B41C) in sites
    return dict(
        cached_mode="0x7b",
        exit_pending=exit_pending,
        messages=[hex(row[0]) for row in m.out],
        display_after=m.get(DISPLAY, "B")[0],
    )


def main():
    if not __debug__:
        raise RuntimeError("This replay requires assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    firmware = read_segments_and_profile(parser.parse_args().dat)
    cases = {
        "original": 2,
        "byte71_zero": 1,
        "byte73_mismatch": 3,
        "published_96": 4,
        "wait_equal": 2,
        "wait_block": 2,
        "wait_latched": 2,
        "wait_other_mask": 2,
        "wait_complete": 2,
    }
    report = dict(
        after_standby_162e=[
            warm(firmware, mode, case, value)
            for mode in (0x5E, 0xA1)
            for case, value in cases.items()
        ],
        without_standby_162e=[cold(firmware, mode) for mode in (0x5E, 0xA1)],
        alternate_cache=[alternate(firmware, v) for v in (False, True)],
        scope="Supplied task scheduling, display 4, simulated device replies and client descriptors. Switch seeds profile 0x01A41FBC=1. Wait controls clear it only after startup. Two threshold controls edit the payload and another changes the published mode. No elapsed time or RAW pixels.",
    )
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
