"""GFX100S 2.13 channel-0 callbacks, mode-cache ordering and 0x162E.

One channel-0 invocation is supplied after the deferred startup. The display
state, which stock registration fragment to run, message delivery order,
0x29 diagnostic input, optional 0x0251648C initialization and device status
are supplied by the host. The host schedules task 0x4F and one display
queue, preserving send order within each queue. No real interrupt timing or RAW capture.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_order_sender import display
from replay_transition_start import Switch, DISPLAY, R0, PC, RAM, STATE
from transition_checks import timing, window

BASE = 0x01B09838
D = 0x032BD278
CACHE = 0x02C450FC
SENSOR = (0x024D0B44, 2)
# Registration start, end, channel-0 callback, order field, message.
PAIRS = {
    4: (0x0251B174, 0x0251B1AC, 0x0251B244, 0, 0x15E3),
    6: (0x0251CBBC, 0x0251CBF4, 0x0251C52C, 1, 0x15E6),
    8: (0x0251DA20, 0x0251DA50, 0x0251D468, 1, 0x15EA),
}
IDLE = (0x02511C68, 0x02511C84, 0x0250E9C4, 0, 0x162F)


def registered(m):
    (count,) = m.get(BASE + 0xDC, "B")
    assert count <= 5
    return [m.get(BASE + 0xF4 + 8 * i, "IB") for i in range(count)]


def register_display(m, spec):
    start, end, *_ = spec
    m.cpu.reg_write(R0 + 4, D)
    m.cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x18000)
    m.cpu.reg_write(arm.UC_ARM_REG_R11, RAM + 0x18800)
    m.cpu.emu_start(start, end, count=500000)
    assert m.cpu.reg_read(PC) == end and m.cpu.reg_read(R0) == 0


def run(firmware, mode, state, link, flag=0, sensor_first=False, initialize=False):
    """Send both messages from one interrupt. Never inject 0x1630."""
    m = Switch(*firmware)
    override = mode == 0xA1
    m.start(False, override)
    middle = m.transition(False)
    assert middle["driver"] == "0x7e" and not registered(m)
    m.put(DISPLAY, "B", state)
    spec = IDLE if link == "idle" else PAIRS[state]
    if link in ("idle", "before"):
        register_display(m, spec)
        assert registered(m) == [spec[2:4]]
    assert m.start(True, override)["fresh_program"] is None
    if link == "after":
        register_display(m, spec)
    callbacks = registered(m)
    assert callbacks == [SENSOR] + ([] if link == "none" else [spec[2:4]])
    assert m.get(BASE + 0x15C, "B") == (0,) and m.get(CACHE, "B") == (0x7E,)
    assert m.get(D + 0x29, "B") == (0,) and m.get(D + 0x1450, "B") == (0,)
    assert m.get(D + 0x2CB0, "B") == (0,)
    if initialize:
        # Isolate this call from the display pre-state used in other runs.
        m.call(0x0251648C)
        assert m.get(D + 0x2CB0, "B") == (1,)
    if flag:
        m.put(D + 0x29, "B", flag)
    m.clear()
    calls = []
    writes = []
    before_check = []

    def watch(cpu, pc, size, data):
        calls.append(pc)
        if pc == 0x02524C28:
            assert m.get(CACHE, "B") == (mode,)
            assert m.get(0x032A0569, "B") == (2,)
            assert len(m.bus) == 10
        if pc == 0x0252FA70:
            before_check.append((m.get(D + 0x29, "B")[0], m.get(D + 0x1450, "B")[0]))

    def store(cpu, access, addr, size, value, data):
        writes.append((cpu.reg_read(PC), addr - D, value))

    for pc in (
        SENSOR[0],
        spec[2],
        0x02508D2C,
        0x02524C28,
        0x02511D14,
        0x0252FA70,
        0x02512180,
        0x02516528,
        0x0251C520,
        0x02519C68,
        0x0250B390,
        0x0250F840,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, watch, begin=pc, end=pc)
    for offset in (0xF91, 0xF92, 0x1450):
        m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, store, begin=D + offset, end=D + offset)
    m.cpu.ctl_flush_tb()
    (irq,) = m.get(0x017683CC)
    assert irq == 0x01327520
    m.task = 0x4F
    m.call(irq)
    assert calls == [pc for pc, _ in callbacks]
    assert m.out[0] == (0x1540, 0x4F, 0x4F, b"")
    triggered = m.out.copy()
    if link == "none":
        assert len(triggered) == 1
    else:
        assert len(triggered) == 2 and triggered[1] == (spec[4], 0x50, 0x50, b"")
    assert not m.bus and not m.batches and m.get(STATE) == (2,)
    slot_at_irq = m.get(D + 0x1450, "B")[0]
    if not sensor_first and len(triggered) == 2:
        display(m, triggered[1])
    assert m.get(CACHE, "B") == (0x7E,)
    msg, src, _, payload = triggered[0]
    assert m.deliver(msg, payload, src) == 2
    packet = m.out[-1]
    assert packet[:3] == (0x162E, 0x4F, 0x50) and len(packet[3]) == 0x78
    if sensor_first and len(triggered) == 2:
        display(m, triggered[1])
    assert list(map(len, m.batches)) == [5, 5] and len(m.bus) == 20
    assert timing(m.bus[:10]) == timing(m.bus[10:])
    assert timing(m.bus[:10])[1] == 3003000
    display(m, packet)
    sequence = [pc for pc in calls if pc in (0x02508D2C, 0x02524C28, 0x02511D14)]
    assert sequence == [0x02508D2C, 0x02524C28, 0x02508D2C, 0x02511D14]
    assert all(x[0] != 0x1630 for x in m.out)
    if link == "idle":
        assert 0x0250F840 in calls
    active = link in ("before", "after")
    expected_slot = 1 + int(initialize) if active else 0
    assert slot_at_irq == (expected_slot if state != 6 else 0)
    assert before_check == [(flag, expected_slot)]
    if active:
        assert (0x0252A270, 0x1450, expected_slot) in writes
    immediate = expected_slot != 1 or bool(flag)
    assert (0x02512180, 0xF91, int(immediate)) in writes
    assert (0x025123F4, 0xF92, 0) in writes
    assert 0x02516528 in calls
    assert all(
        (pc in calls) == immediate for pc in (0x0251C520, 0x02519C68, 0x0250B390)
    )
    if immediate:
        pair = window(m.batches)
        assert pair == ((83, 2912) if override else (1143, 2208))
    else:
        assert not any(6 <= k <= 9 for batch in m.batches for k, _ in batch)
        pair = None
    return dict(
        mode=hex(mode),
        display=state,
        registration=link,
        callbacks=[[hex(pc), priority] for pc, priority in callbacks],
        sensor_task_first=sensor_first,
        sent=[hex(x[0]) for x in m.out],
        initialize_0251648c=initialize,
        slot_1450_at_irq_exit=slot_at_irq,
        inputs_29_1450=before_check[0],
        flag_f91=int(immediate),
        batches=list(map(len, m.batches)),
        fields_06_09=pair,
        observed_pcs=list(map(hex, calls)),
    )


def replay(firmware):
    rows = []
    for mode in (0x5E, 0xA1):
        rows.append(run(firmware, mode, 4, "idle"))
        for state in PAIRS:
            rows.extend(
                [
                    run(firmware, mode, state, "none"),
                    run(firmware, mode, state, "before"),
                    run(firmware, mode, state, "after"),
                    run(firmware, mode, state, "before", sensor_first=True),
                    run(firmware, mode, state, "before", flag=1),
                    run(firmware, mode, state, "before", initialize=True),
                ]
            )
    return dict(
        scope=__doc__,
        cutoff="Return of the first 0x162E handler. No later callbacks serviced.",
        registration="before/after = install display pair before/after sensor setup. idle = separate 0x162F callback. none = sensor only.",
        rows=rows,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate the replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
