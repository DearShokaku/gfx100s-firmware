"""Trace the first 0x1540 to task 0x50 and compare the 0x1630 callback clocks.

The host supplies the display pre-state, task scheduling and hardware responses.
No image data, physical sensor state or hardware deadlines are inferred.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm
from replay_movie_events import read_segments_and_profile
from replay_transition_start import Switch, DISPLAY, R0, PC, LR, RAM
from transition_checks import window

D = 0x032BD278
M = 0x032C05C8
CLOCK = 0x0005C104
CACHE = 0x02C450FC


def display(m, packet):
    """Copy one captured task-0x50 envelope, run from after receive to next wait."""
    msg, src, dst, payload = packet
    assert dst == 0x50 and len(payload) <= 0xF0
    old = m.task
    m.task = dst
    try:
        m.put(M, "HBBII", msg, src, dst, len(payload), M + 16)
        m.cpu.mem_write(M + 16, payload.ljust(0xF0, b"\0"))
        m.put(M + 0x108, "I", M + 0x110)
        for i, value in [(4, 0x028EC3DC), (5, D), (6, M)]:
            m.cpu.reg_write(R0 + i, value)
        m.cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x18000)
        m.cpu.reg_write(arm.UC_ARM_REG_R11, RAM + 0x18800)
        m.cpu.emu_start(0x0250EB10, 0x0250EB00, count=500000)
        if m.cpu.reg_read(PC) != 0x0250EB00:
            raise RuntimeError(f"task 0x50 stalled at {m.cpu.reg_read(PC):#x}")
    finally:
        m.task = old


class DisplayHandoff(Switch):
    """Follow task 0x50 for two callbacks previously supplied by Switch.handoff."""

    def call(self, entry, *args):
        if entry not in (0x024187CC, 0x024187A4):
            return super().call(entry, *args)
        item = self.out[-1]
        assert item[0] == (0x162C if entry == 0x024187CC else 0x15D1)
        display(self, item)
        self.states.append((hex(item[0]), self.get(DISPLAY, "B")[0]))
        if entry == 0x024187CC:
            # Simulate a display completion opportunity. Keep both tests in
            # 0x02516574 and the real 0x1631 envelope and handler.
            assert self.get(D + 0x20) == (0x80000,)
            assert self.get(D + 0xC) == (1,) and self.get(D + 0xF7C) == (0,)
            super().call(0x02516574)
            event = 0x1631
        else:
            assert self.get(DISPLAY, "B") == (15,)
            super().call(0x0251B52C)
            event = 0x15E4
        assert self.out[-1] == (event, 0x50, 0x50, b"")
        display(self, self.out[-1])
        self.states.append((hex(event), self.get(DISPLAY, "B")[0]))
        assert self.out[-1][0] == (0x14E7 if entry == 0x024187CC else 0x14E6)
        return 0


def prelude(firmware, mode, bit):
    m = DisplayHandoff(*firmware)
    m.states = []
    m.put(0xFFF41254, "I", bit << 9)
    m.start(False, mode == 0xA1)
    m.put(DISPLAY, "B", 4)
    middle = m.transition(bool(bit))
    assert m.states == [("0x162c", 4), ("0x1631", 4), ("0x15d1", 15), ("0x15e4", 2)]
    assert m.get(D + 0x24, "B") == (0,)
    result = m.start(True, mode == 0xA1)
    assert m.get(DISPLAY, "B") == (2,) and result["packet_fb"] == 1
    assert result["fresh_program"]["fields_06_09"] == expected(mode)
    assert 0x024DA910 in m.trace and all(x[0] != 0x1630 for x in m.out)
    return dict(
        mode=hex(mode),
        bit9=bit,
        display_after_message=m.states,
        intermediate=middle["preset_fields"],
        packet_fb=result["packet_fb"],
        on_154f=result["fresh_program"],
        sent_during_handoff=middle["sent"],
    )


def expected(mode):
    return (1143, 2208) if mode == 0x5E else (83, 2912)


SITES = (0x02519B6C, 0x02519BA4, 0x02519C44)
CALLBACK = 0x02519A9C


def timer_case(firmware, mode, case):
    """Run the time comparison inside a registered display callback.

    No 0x1630 is injected. Hardware opportunities are sampled by calling
    0x0126FB6C. Deliberately hold the queue for one retry control.
    """
    m = Switch(*firmware)
    m.start(False, mode == 0xA1)
    m.transition(False)
    state = 5 if case in ("pending", "already_applied") else 4
    m.put(DISPLAY, "B", state)
    setup = m.start(True, mode == 0xA1)
    assert setup["packet_fb"] == 0 and m.get(CACHE, "B") == (0x7E,)
    epoch = 0xFFFFFFFD if case == "wrap" else 100
    m.put(CLOCK, "I", epoch)
    m.clear()
    samples = []
    sites = []

    def observe(cpu, pc, size, data):
        if pc == 0x02519AE4:
            samples.append(cpu.reg_read(R0))
        elif pc == CALLBACK:
            assert cpu.reg_read(LR) == 0x0126FB1C
        else:
            sites.append(pc)

    for pc in (CALLBACK, 0x02519AE4, *SITES):
        m.cpu.hook_add(uc.UC_HOOK_CODE, observe, begin=pc, end=pc)
    if state == 4:
        # Controlled pre-existing callback via the firmware registration API.
        assert m.call(0x02389390, 0, CALLBACK) == 0
        m.call(0x0251B244)
    elif case == "pending":
        m.put(D + 0x20, "I", 1)
    assert m.deliver(0x1540) == 2
    assert m.get(CACHE, "B") == (mode,)
    assert [x[0] for x in m.out] == ([0x15E3, 0x162E] if state == 4 else [0x162E])
    for x in m.out[:]:
        if x[0] == 0x162E and case == "short":
            # Synthetic alternate inputs to 0x02389BD0 and 0x025121E4.
            m.put(0x01A46189, "B", 1)
            m.put(0x01A46193, "B", 2)
            m.put(D + 0xF95, "B", 1)
        display(m, x)
    assert m.get(0x034E9DE8) == m.get(0x01B1D0F8) == (CALLBACK,)
    flags = m.get(D + 0xF91, "BB")
    assert m.get(D + 0xF9A, "B") == (1,)
    assert m.get(D + 0xF80, "III") == (epoch, 20 if case == "short" else 100, 41708)
    applied = case == "already_applied"
    assert flags == (int(state == 5), int(applied))
    if applied:
        assert window(m.batches) == expected(mode)
    else:
        assert not any(len(b) == 255 for b in m.batches)
    boundary = {"short": 2, "pending": 100, "already_applied": 150}.get(case, 10)
    hold = case == "queue_held"
    probes = [0, 2, 3, 4, 8, 10, 11, 12, 100, 101, 150, 151, 152]
    if not hold:
        probes = [t for t in probes if t <= boundary + 1]
    result = []
    for step in probes:
        m.clear()
        sites.clear()
        samples.clear()
        m.put(CLOCK, "I", (epoch + step) & 0xFFFFFFFF)
        m.call(0x0126FB6C)
        assert samples == [10 * step]
        events = m.out[:]
        sends = [x for x in events if x[0] == 0x1630]
        assert len(sites) == len(sends)
        if step == boundary + 1:
            assert sites == [
                SITES[1] if case == "pending" else SITES[2] if applied else SITES[0]
            ]
        elif hold and step == 151:
            assert sites == [SITES[2]]
        else:
            assert not sites and not sends
        assert not m.batches
        if not hold:
            for packet in events:
                display(m, packet)
        if sends and not hold:
            assert window(m.batches) == expected(mode)
            assert m.get(D + 0xF80) == ((epoch + step) & 0xFFFFFFFF,)
        else:
            assert not any(len(b) == 255 for b in m.batches)
        result.append(
            dict(
                delta_ticks=step,
                elapsed_field=samples[0],
                site=[hex(a) for a in sites],
                sent=[hex(x[0]) for x in events],
                submitted=window(m.batches) if sends and not hold else None,
            )
        )
    return dict(
        mode=hex(mode),
        control=case,
        state_at_162e=state,
        registration="by_162e" if state == 5 else "supplied_via_02389390",
        flags_91_92=flags,
        initial_255=expected(mode) if applied else None,
        start_tick=epoch,
        probes=result,
    )


def replay(firmware):
    return dict(
        scope=__doc__,
        prelude_inputs="Standby display state 4. Host invokes 0x02516574 and 0x0251B52C at completion opportunities. No later display state injection.",
        prelude=[prelude(firmware, mode, b) for mode in (0x5E, 0xA1) for b in (0, 1)],
        delay_inputs="Separate deferred starts, display 4 or 5. Elapsed is sampled, not wall time. Short and pending cases supply alternate context. queue_held never drains.",
        delays=[
            timer_case(firmware, mode, case)
            for mode in (0x5E, 0xA1)
            for case in (
                "default",
                "short",
                "pending",
                "already_applied",
                "queue_held",
                "wrap",
            )
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for the firmware replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
