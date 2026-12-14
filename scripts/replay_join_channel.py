"""Trace GFX100S 2.13 channel 1 through RTOS dispatch, 0x153F and 0x126E.

Choose IRQ IDs, CCDIF snapshots and task timing on the host. Run the RTOS IRQ
body from its controller read through its end-of-interrupt write. Host saves
and restores register banks at the exception boundary. No arbitration, pending
signals, CPU timing, sensor input, DMA or physical status is modeled. A1 uses
the experimental movie geometry and pool. An IRQ injection is conditional.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_CPSR as CPSR, UC_ARM_REG_SP as SP

from replay_fault_queue import Receiver
from replay_latch_slots import request, state
from replay_latch_window import launch, STATUS
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, EVENT
from replay_transition_start import R0, PC, RAM

CHANNEL = 0x66
CAPTURE = 0x61
DISPATCH = 0x0004C54C
BEGIN, END = 0x00058D08, 0x00058D54
BEFORE, AFTER = 0x013274DC, 0x013274E0
BASE = 0x01B09838
DEPTH = 0x019D727C
ACK = 0xFFF6C144
# Number, vector, handler, priority byte, configuration field in registration.
PATHS = (
    (CAPTURE, 0x011E83CC, 0x011B257C, 0x80, 1),
    (0x64, 0x011E8390, 0x01327520, 0xA0, 3),
    (0x65, 0x011E837C, 0x024D0198, 0x90, 3),
    (CHANNEL, 0x011E8368, 0x0132748C, 0x90, 3),
)


def registrations(m):
    assert m.get(0x0176C690 + 3, "B") == (0x51,)
    assert m.get(0x015A89AC + 0x51 * 16, "4I") == (CHANNEL, 0x90, 3, 2)
    assert m.get(0x017683CC + 4) == (0x0132748C,)
    assert m.get(ACK - 4) == (7,)
    assert m.get(BASE + 0x15D, "B") == (0,)
    assert m.get(BASE + 0x11C, "B") == (1,)
    assert m.get(BASE + 0x134) == (0x024D4638,)
    results = []
    for irq, vector, handler, priority, field in PATHS:
        assert m.get(0x015A81AC + 4 * irq) == (vector,)
        assert m.get(0x0005C13C + 8 * irq) == (vector,)
        assert m.get(0x01871278 + 20 * irq, "5I") == (irq, priority, field, 2, handler)
        assert m.get(0xFFFF1400 + irq, "B") == (priority,)
        assert m.get(0xFFFF1800 + irq, "B") == (2,)
        results.append(
            dict(
                irq=hex(irq),
                vector=hex(vector),
                handler=hex(handler),
                priority=hex(priority),
                field=field,
                target=2,
            )
        )
    return results


class Controller:
    """Unicorn's CP15 base is zero here. Map only a scratch interface page."""

    def __init__(self, m):
        self.m = m
        self.trace = []
        self.reads = []
        self.eoi = []
        self.calls = []
        self.writes = []
        self.depth = []
        u = m.cpu
        u.mem_map(0x2000, 4096)
        for pc in (
            DISPATCH,
            0x011E6320,
            BEFORE,
            AFTER,
            0x024D4638,
            0x024CF7E8,
            0x024B8D4C,
            0x024D8894,
            0x024D38E8,
            *(p[k] for p in PATHS for k in (1, 2)),
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.visit, begin=pc, end=pc)
        for lo, hi in (
            (0x200C, 0x2013),
            (0xFFF6C000, 0xFFF6C1FF),
            (B + 0x5F4, B + 0x5F4),
        ):
            u.hook_add(
                uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
                self.access,
                begin=lo,
                end=hi,
            )
        u.ctl_flush_tb()

    def visit(self, u, pc, size, data):
        self.calls.append(pc)
        if pc == DISPATCH:
            self.trace.append(("dispatch", hex(u.reg_read(R0))))
        elif pc == 0x011E6320:
            self.trace.append(("wrapper", hex(u.reg_read(R0))))
        elif pc in [r[2] for r in PATHS]:
            level = self.m.get(DEPTH)[0]
            self.depth.append(level)
            self.trace.append(("handler", hex(pc), level))
        else:
            self.trace.append(("pc", hex(pc)))

    def access(self, u, op, addr, n, value, data):
        if op == uc.UC_MEM_READ:
            if addr == 0x200C:
                assert u.reg_read(PC) == 0x000494A0
                self.trace.append(("iar", hex(self.m.get(addr)[0])))
            if addr >= 0xFFF6C000:
                self.reads.append(addr)
        else:
            self.writes.append((addr, value))
            self.trace.append(("write", hex(u.reg_read(PC)), hex(addr), hex(value)))
            if addr == 0x2010:
                assert u.reg_read(PC) == 0x000494B0
                self.eoi.append(value)

    def invoke(self, irq, stop=None, flag=None):
        m = self.m
        u = m.cpu
        saved = u.context_save()
        before = m.get(DEPTH)[0]
        if before:
            assert before == 1 and u.reg_read(CPSR) & 0x9F == 0x1F
        else:
            u.reg_write(CPSR, 0x1DF)
            u.reg_write(SP, RAM + 0x15000)
        u.reg_write(CPSR, 0x1D2)
        u.reg_write(SP, RAM + 0x18000 - 0x400 * before)
        if irq == CAPTURE:
            m.put(STATUS, "I", flag)
        m.put(0x200C, "I", irq)
        if stop:
            assert irq == CHANNEL and stop in (BEFORE, AFTER)
            u.emu_start(BEGIN, stop, count=500000)
            assert u.reg_read(PC) == stop
            self.trace.append(("suspend", hex(stop), hex(u.reg_read(CPSR))))
            self.invoke(CAPTURE, flag=flag)
        u.emu_start(stop or BEGIN, END, count=500000)
        assert u.reg_read(PC) == END and u.reg_read(CPSR) & 31 == 0x12
        assert m.get(DEPTH) == (before,) and self.eoi[-1] == irq
        u.context_restore(saved)


def start(fw, mode):
    m = launch(fw, mode)
    assert m.tick() == 3
    for i in range(2):
        request(m, i)
    m.task = 0x4F
    return m


def control(fw, mode, variant):
    m = start(fw, mode)
    reg = registrations(m)
    ctrl = Controller(m)
    edits = {
        "inhibit": (BASE + 0x15D, "B", 1),
        "empty_list": (BASE + 0x11C, "B", 0),
        "null_callback": (BASE + 0x134, "I", 0),
        "task_byte": (0x035059C0, "B", 0),
        "zero_c140": (ACK - 4, "I", 0),
    }
    if variant in edits:
        m.put(*edits[variant])
    if variant == "off":
        assert m.call(0x013275B4, 1, 0) == 0
        assert m.get(ACK - 4) == (4,)
        ctrl.writes.clear()
        ctrl.reads.clear()
        ctrl.trace.clear()
    irq = {"channel0": 0x64, "neighbor": 0x65}.get(variant, CHANNEL)
    n = len(m.out)
    ctrl.invoke(irq)
    sent = [t[0] for t in m.out[n:]]
    expected = {
        "channel0": [0x1540],
        "neighbor": [0x1541],
        "inhibit": [],
        "empty_list": [],
        "null_callback": [],
        "task_byte": [],
    }.get(variant, [0x153F])
    assert sent == expected and ctrl.eoi == [irq] and ctrl.depth == [1]
    if irq == CHANNEL:
        assert not ctrl.reads and ctrl.writes == [(ACK, 3), (0x2010, CHANNEL)]
        assert (0x024D4638 in ctrl.calls) == (
            variant not in ("inhibit", "empty_list", "null_callback")
        )
        assert (0x024B8D4C in ctrl.calls) == bool(sent)
    return dict(
        mode=hex(mode),
        variant=variant,
        registrations=reg,
        c140=m.get(ACK - 4)[0],
        sent=list(map(hex, sent)),
        reads=list(map(hex, ctrl.reads)),
        trace=ctrl.trace,
    )


def trial(fw, mode, stop, flag, late):
    m = start(fw, mode)
    rx = Receiver(m)
    registrations(m)
    ctrl = Controller(m)
    n = len(m.out)
    if flag == 2:
        ctrl.invoke(CAPTURE, flag=1)
        assert not m.out[n:] and state(m, 0) == (2, 0, 0)
    ctrl.invoke(CHANNEL, stop=stop, flag=flag)
    assert ctrl.depth == ([1] if flag == 2 else []) + [1, 2]
    assert ctrl.eoi == ([CAPTURE] if flag == 2 else []) + [CAPTURE, CHANNEL]
    assert state(m, 0) == (3, 0, 0)
    incoming = m.out[n:]
    codes = [0x154B if flag == 4 else 0x1549, 0x153F]
    if stop == AFTER:
        codes.reverse()
    assert [p[0] for p in incoming] == codes
    emitted = []
    intake = []
    task = []
    for code, src, dst, body in incoming:
        assert src == dst == 0x4F
        k = len(m.out)
        assert m.deliver(code, body, src) == 5
        issued = m.out[k:]
        emitted.extend(issued)
        task.append(
            dict(
                message=hex(code),
                mask=m.get(B + 0x5F4, "B")[0],
                slot=state(m, 0),
                event_address=hex(m.get(EVENT + 8, "Q")[0]),
                sent=[hex(t[0]) for t in issued],
            )
        )
        if not late:
            intake.extend(rx.accept(t) for t in issued)
    if late:
        intake.extend(rx.accept(t) for t in emitted)
    early = stop == AFTER or flag == 4
    assert [x[0] for x in emitted] == ([0x14DE] if early else [])
    assert (
        any(row[:3] == ("write", "0x24d8894", hex(B + 0x5F4)) for row in ctrl.trace)
        == early
    )
    if early:
        (desc,) = intake
        if late and flag != 4:
            assert desc["receiver"] == "descriptor" and desc["base"] == "0xbb020080"
            assert desc["span"] == 8192 * (2912 if mode == 0xA1 else 2204)
        else:
            assert (
                desc["receiver"] == "empty_event_not_followed" and desc["base"] == "0x0"
            )
            assert desc["span"] == desc["pitch"] == 0
    assert [row["mask"] for row in task] == (
        [0, 0] if flag == 4 else [0, 1] if early else [1, 5]
    )
    return dict(
        mode=hex(mode),
        suspend=hex(stop),
        status=[1, 2] if flag == 2 else [flag],
        delay_14de=late,
        task=task,
        recorder=intake,
        eoi=list(map(hex, ctrl.eoi)),
        trace=ctrl.trace,
    )


def replay(fw):
    return dict(
        scope=__doc__,
        controls=[
            control(fw, mode, v)
            for mode in (0x5E, 0xA1)
            for v in (
                "normal",
                "inhibit",
                "empty_list",
                "null_callback",
                "task_byte",
                "zero_c140",
                "off",
                "channel0",
                "neighbor",
            )
        ],
        cases=[
            trial(fw, mode, stop, flag, late)
            for mode in (0x5E, 0xA1)
            for stop in (BEFORE, AFTER)
            for flag in (2, 3, 4)
            for late in (False, True)
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
