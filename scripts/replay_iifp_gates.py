"""GFX100S 2.13, movie task 0x22 and the IIFP profile controls.

Run through the handoff to task 0x23 only, leaving that queue undrained.
Use Stream's synthetic capture, metadata, scheduler, status, diagnostic returns
and per-command interrupt. Perturb only RAM inputs after task 0x21. No pixel
transfers or inference of physical enable signals from register writes.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP as SP

from replay_movie_events import read_segments_and_profile
from replay_pressure_jobs import Stream, IIFP, LOOP, RECEIVE
from pressure_jobs import WORKER, OWNER
from replay_transition_start import R0, PC, LR, RAM
from replay_ispjoin_loop import capture
from replay_join_rotation import reserve
from replay_outer_slots import setup
from replay_sensor_windows import RAM as PROBE

CFG = 0x02A20718
SEQUENCE = 0x02A1EC5C
DEFAULTS = {
    0xB3: 0x47,
    0xB4: 0xBD,
    0xC9: 0,
    0x14804: 3,
    0x14805: 3,
    0x14806: 1,
    0x2504: 0,
    0x2583: 0,
}
# Profile bytes, ctx+0x53F9, ctx+0xD48, expected command if submitted.
CASES = (
    ({}, 0, 0, 0x83700321),
    ({0xB3: 0x45}, 0, 0, 0x83700321),
    ({0xB4: 0xB5}, 0, 0, 0x83700021),
    ({0xC9: 8}, 0, 0, 0x83700331),
    ({0xB3: 0x45, 0xB4: 0xB5, 0x14804: 0, 0x14805: 0, 0x14806: 0}, 0, 0, 0x80000021),
    ({}, 1, 0, 0x83700321),
    ({}, 0, 0, 0x83700321),
    ({}, 0, 1, 0x83700321),
    ({}, 0, 32768, 0x83700321),
    ({0x2504: 13}, 1, 0, 0x83700321),
    ({0x2583: 17}, 0, 0, 0x83700321),
    ({0x14804: 4}, 0, 0, None),  # outside 0..3, driver error control
)


def error_worker(j):
    """Use the same receiver as Stream, expecting it to loop without waiting."""
    m = j.m
    u = m.cpu
    saved = u.context_save()
    m.task = 0x22
    j.context = j.peek(m.task)
    j.in_video = True
    u.reg_write(R0, m.task)
    u.reg_write(SP, OWNER + 0x3B000)
    u.reg_write(LR, RAM)
    u.emu_start(WORKER, RECEIVE, count=100)
    assert u.reg_read(PC) == RECEIVE
    u.emu_start(RECEIVE, LOOP, count=2500000)
    assert u.reg_read(PC) == LOOP
    u.context_restore(saved)
    j.in_video = False


def trial(fw, mode):
    j = Stream(fw, mode)
    m = j.m
    u = m.cpu
    profile = m.get(0x018C3CF0)[0]
    for off, expected in DEFAULTS.items():
        assert m.get(profile + off, "B") == (fw[1][off],) == (expected,)
    assert m.get(SEQUENCE, "H") == (0,)
    trace = {}
    writes = []

    def record(cpu, pc, size, data):
        assert pc not in trace
        trace[pc] = cpu.reg_read(R0)

    def write(cpu, op, addr, size, value, data):
        assert addr == IIFP and size == 4
        writes.append((cpu.reg_read(LR) - 4, value))

    for pc in (
        0x02338AB8,
        0x02338AE4,
        0x02338AF4,
        0x022AE1F8,
        0x022B75E0,
        0x022B7658,
        0x02338AF8,
        0x02338B08,
    ):
        u.hook_add(uc.UC_HOOK_CODE, record, begin=pc, end=pc)
    u.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=IIFP, end=IIFP + 3)
    u.ctl_flush_tb()

    frames = []
    for number, (changes, flag, level, command) in enumerate(CASES, 1):
        if number > 1:
            reserve(j, number % m.count)
        j.pulse.fire()
        capture(j)
        ctx = j.video_step()
        j.worker(0x21)
        assert (
            m.get(ctx + 0x53F9, "B")
            == m.get(ctx + 0xD48)
            == m.get(ctx + 0x1B60, "H")
            == (0,)
        )
        for off, value in changes.items():
            m.put(profile + off, "B", value)
        m.put(ctx + 0x53F9, "B", flag)
        m.put(ctx + 0xD48, "i", level)
        other = m.call(0x022B3880)
        assert other == ((m.get(profile + 0xC9, "B")[0] >> 3) & 1)
        row = dict(
            frame=number,
            slot=j.slot,
            host_profile={hex(k): v for k, v in changes.items()},
            host_53f9=flag,
            host_d48=level,
            separate_022b3880=other,
        )
        trace.clear()
        writes.clear()
        invalid = m.model and command is None
        if invalid:
            error_worker(j)
        else:
            j.worker(0x22)
        if m.model:
            index = (number - 1) % 8
            # Profile thresholds for the supplied zero ctx+0x1B60.
            assert m.get(profile + 0x2810, "h") == (32767,)
            assert m.get(profile + 0x282A, "h") == (0,)
            selector = 1 if flag else (0 if level > 32767 else 1 if level > 0 else 2)
            assert trace[0x022AE1F8] == selector
            assert trace[0x02338AE4] == 1 and trace[0x02338AF4] == ctx
            assert m.get(ctx + 0x1B24, "H") == (index,) and m.get(SEQUENCE, "H") == (
                index + 1,
            )
            assert m.get(CFG, "B") == (2 + other,)
            bit = (m.get(profile + 0xB4, "B")[0] >> 3) & 1
            assert m.get(CFG + 4, "2B") == (bit, bit)
            assert m.get(CFG + 0xE, "B") == (changes.get(0x14804, 3),)
            row.update(
                table_selector=selector,
                index_1b24=index,
                next_index=index + 1,
                cfg_00=m.get(CFG, "B")[0],
                cfg_04_05=m.get(CFG + 4, "2B"),
            )
            if invalid:
                assert trace[0x022B75E0] == 0xFFFFFFE2
                assert 0x022B7658 not in trace and all(
                    pc != 0x021E3B20 for pc, _ in writes
                )
                assert j.diagnostics[-1] == ("0x22b76f8", "recfIifpProcess()")
                row.update(driver_error=-30, diagnostic=j.diagnostics[-1])
            else:
                assert trace[0x022B75E0] == 0 and trace[0x022B7658] == 0x30
                assert writes[-1] == (0x021E3B20, command)
                assert m.get(IIFP + 0x10, "2Q") == m.get(ctx + 0x40, "Q") * 2
                aux = profile + (0, 0xEC000, 0xF5000)[selector]
                aux_field = (
                    m.get(profile + (0, 0x2504, 0x2583)[selector], "H")[0]
                    if selector
                    else 0
                )
                assert m.get(IIFP + 4, "QI") == (aux, aux_field << 16)
                assert m.get(IIFP + 0x20, "5Q") == tuple(
                    0x034F2CE0 + index * 0x2570 + delta
                    for delta in (0, 0x9D0, 0x1860, 0xFE0, 0x20E0)
                )
                assert j.pending_worker(0x23) == number - 1
                row.update(
                    command=hex(command),
                    raw=hex(m.get(ctx + 0x40, "Q")[0]),
                    aux=hex(aux),
                    f00c=hex(aux_field << 16),
                )
                j.wakeup(0x22)
        else:
            assert list(trace) == [0x02338AB8, 0x02338AF8, 0x02338B08]
            assert not writes and m.get(SEQUENCE, "H") == (0,)
        assert trace[0x02338AB8] == int(m.model)
        assert trace[0x02338AF8] == int(m.model and not invalid)
        assert trace[0x02338B08] == ctx and j.outstanding(0x23) == list(
            range(1, number + 1)
        )
        row.update(
            submitted=any(pc == 0x021E3B20 for pc, _ in writes),
            waits_30=0x022B7658 in trace,
            trace_r0={hex(k): hex(v) for k, v in trace.items()},
            control_writes=[(hex(k), hex(v)) for k, v in writes],
            handed_off=number,
        )
        frames.append(row)
        for off in changes:
            m.put(profile + off, "B", DEFAULTS[off])
    assert len(j.commands) == len(j.waits) == len(j.wakeups) == (11 if m.model else 0)
    return dict(
        mode=hex(mode),
        category=m.get(ctx + 0xE8C)[0],
        frames=frames,
    )


def replay(fw):
    # Separate unit probe. Never change a live job's category.
    _, put, _, _, run = setup(*fw, 0x5E)
    scratch = PROBE + 0x1000
    gates = []
    for category in (*range(9), 0xFFFFFFFF):
        put(scratch + 0xE8C, "I", category)
        result = run(0x022AB2C4, R0=scratch)
        assert result == int(not 4 <= category <= 7)
        gates.append((category, result))

    return dict(
        scope=__doc__,
        category_probe=gates,
        defaults={hex(k): v for k, v in DEFAULTS.items()},
        cases=[trial(fw, mode) for mode in (0x5E, 0xA1)],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
