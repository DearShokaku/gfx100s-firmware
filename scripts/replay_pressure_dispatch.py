"""Replay the GFX100S 2.13 recmovie loop and native task 0x21 to 0x23 queues.

The host supplies initial state (2, 2), group 3, setting 1, heap locations,
task scheduling, device IRQs and the result of 0x0233250C. The latter supplies
a distinct job per 0x126E with the observed slot and address. Two workers use
modeled image services. Withhold task 0x23 and all returns. This isolates the
outer dispatch and queue limits, without measuring the job allocator, ISP,
physical pixel reads, throughput or elapsed time.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP as SP

from ispjoin_bridge import Capture, VIDEO, MAIL, SEND
from replay_ispjoin_loop import capture
from replay_join_rotation import reserve
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile
from replay_order_raw import EVENT, SLOT
from replay_fault_queue import SIZE
from join_mailbox import IRQ_DEPTH
from replay_transition_start import LR, PC, R0, RAM, PACKET

CONTROL = 0x73000000
JOBS = 0x73100000
VS = 0x02A37E58
GUARD = 0x02A449F4
OUTER = 0x02A449F8
INNER = 0x02A449FC
TASKS = (0x21, 0x22, 0x23, 0x24, 0x25, 0x26)
SERVICES = {
    0x02338310: 0,
    0x02337E4C: 0,
    0x022918AC: 1,
    0x022A9490: 0,
    0x02294CDC: 1,
    0x02294ED0: 1,
    0x022AB2C4: 0,
}


class Dispatch(Capture):
    def __init__(self, fw, mode):
        super().__init__(fw, mode)
        m = self.m
        u = m.cpu
        self.control = CONTROL
        self.worker_active = False
        self.jobs = []
        self.routes = []
        self.serviced = []
        u.mem_map(CONTROL, 0x30000)
        u.mem_map(JOBS, 60 * 0x10000)
        self.rx.run(0x0234061C, 0x02340630)
        assert m.get(GUARD, "B") == (0,)
        self.init_workers()
        base = m.native_service
        m.native_service = lambda pc: base(pc) or (
            self.in_video and pc == SEND and u.reg_read(R0) in TASKS
        )
        m.put(OUTER, "B", 2)
        m.put(INNER, "B", 2)
        m.put(0x02F3BDEC, "I", self.control)
        m.put(MAIL + 0x85, "B", 3)
        m.put(self.control + 0xF48, "B", 3)
        m.put(0x01B1DADC + 0x416, "B", 1)
        self.route = m.call(0x0232CB30, 1)
        assert self.route == 1, self.route
        m.put(self.control + 0xF49, "B", self.route)
        for pc in (
            0x0234065C,
            0x02345C0C,
            0x02342CD4,
            0x0233250C,
            0x02343384,
            0x0232F768,
            0x02345B3C,
            0x02340698,
            0x02335DF0,
            0x023386BC,
            *SERVICES,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.route_probe, begin=pc, end=pc)
        u.ctl_flush_tb()

    def init_vs(self):
        """Model the first bytes of session allocation and start the VS table."""
        m = self.m
        self.rx.run(0x0232CCF4, 0x0232CD08)
        group = m.cpu.reg_read(R0 + 5)
        self.rx.run(0x0232CD90, 0x02294B90, r5=group)
        assert m.get(0x02FECD64, "B") == (group,)
        self.rx.run(0x023306CC, 0x023306D8)
        assert m.get(VS, "2B") == (int(3 <= group <= 8), group)
        if 3 <= group <= 8:
            assert m.get(VS + 4, "15i") == m.get(0x02746318 + 60 * group, "15i")
        return group

    def timing(self):
        """Supply one independent recorder callback V_TIMING event."""
        self.m.call(0x0232EB68, 0x1B, 0)
        return self.m.get(VS + 4, "15i")

    def queue(self, task):
        return self.m.get(0x5D768 + 4 * (task - 1))[0]

    def worker_pool(self, task):
        return self.m.get(0x5DB50 + 4 * (task - 1))[0]

    def pending_worker(self, task):
        assert task in TASKS
        n = self.m.get(self.queue(task) + 24)[0]
        assert self.m.get(self.worker_pool(task) + 8) == (48 - n,)
        return n

    def init_workers(self):
        m = self.m
        u = m.cpu
        allocated = []

        def heap(cpu, pc, n, data):
            size = cpu.reg_read(R0 + 1)
            assert size == (192, 1728, 5120)[len(allocated) % 3], size
            area = CONTROL + 0x2000 + len(allocated) * 0x2000
            allocated.append(area)
            m.put(cpu.reg_read(R0 + 2), "I", area)
            cpu.reg_write(R0, 0)
            cpu.reg_write(PC, cpu.reg_read(LR))

        h = u.hook_add(uc.UC_HOOK_CODE, heap, begin=0x4F568, end=0x4F568)
        u.ctl_flush_tb()
        try:
            self.rx.run(0x02217B9C, 0x02217C34)
        finally:
            u.hook_del(h)
        assert u.reg_read(R0) == u.reg_read(R0 + 4) == 0 and len(allocated) == 18
        for i, task in enumerate(TASKS):
            table, pool = allocated[3 * i : 3 * i + 2]
            assert m.get(self.queue(task), "9I") == (0, 48, table, table, 0, 0, 0, 0, 0)
            assert m.get(self.worker_pool(task) + 8, "6I") == (
                48,
                48,
                pool,
                pool,
                1728,
                32,
            )
            assert self.pending_worker(task) == 0
            tcb = m.get(0x7C670 + 4 * (task - 1))[0]
            assert m.get(tcb + 0xE4) == (0x02338674,)

    def prepare(self):
        m = self.m
        u = m.cpu
        ctx = JOBS + len(self.jobs) * 0x10000
        m.put(ctx + 0x7670, "I", self.control + 8)
        m.put(ctx + 0xCDA, "B", 1)
        m.put(ctx + 0x7A04, "I", self.slot)
        m.put(ctx + 0x40, "Q", m.get(self.ev + 8, "Q")[0])
        u.reg_write(R0, ctx)
        u.reg_write(PC, u.reg_read(LR))

    def prepared(self, ctx):
        assert self.m.get(ctx + 0x7A04) == (self.slot,)
        self.jobs.append(ctx)

    def route_probe(self, u, pc, n, data):
        if not self.in_video or self.m.task == 0x4A:
            return
        m = self.m
        if pc in SERVICES:
            if self.worker_active:
                if pc == 0x02294CDC:
                    assert u.reg_read(R0) == 0x1E
                    m.put(u.reg_read(R0 + 3), "H", 1)
                self.serviced.append(hex(pc))
                u.reg_write(R0, SERVICES[pc])
                u.reg_write(PC, u.reg_read(LR))
            return
        if pc == 0x0234065C:
            assert u.reg_read(R0) == 0 and m.get(MAIL, "HBBII") == (
                0x126E,
                0x4A,
                VIDEO,
                48,
                MAIL + 16,
            )
            assert bytes(u.mem_read(MAIL + 16, 48)) == self.video_posts[self.taken][1]
            self.taken += 1
            self.depth()
        elif pc == 0x0233250C:
            assert u.reg_read(LR) == 0x02343384
            header = struct.pack("<4I", *(u.reg_read(R0 + i) for i in range(4)))
            body = bytes(u.mem_read(u.reg_read(SP), 48))
            assert header + body == bytes(u.mem_read(MAIL, 64))
            assert m.get(MAIL + 16) == (self.ev,)
            assert m.get(self.ev) == (self.slot,)
            self.prepare()
        elif pc == 0x02343384:
            self.prepared(u.reg_read(R0))
        elif pc == 0x02335DF0:
            assert u.reg_read(R0) == 0, hex(u.reg_read(R0))
        elif pc in (0x02345B3C, 0x02340698):
            assert u.reg_read(R0) == 0
        elif pc == 0x023386BC:
            p = u.reg_read(R0 + 11) - 0x30
            msg, src, dst, size, ptr = m.get(p, "HBBII")
            assert (msg, src, dst, size) == (
                0x1298 + m.task - 0x21,
                m.task - 1,
                m.task,
                24,
            )
            assert m.get(ptr) == (self.context,)
        self.routes.append(hex(pc))

    def video_step(self):
        assert self.depth()
        m = self.m
        self.slot = self.video_posts[self.taken][0]
        self.ev = EVENT + self.slot * SIZE
        m.task = VIDEO
        self.in_video = True
        start = self.taken
        n = self.pending_worker(0x21)
        self.rx.run(0x02340630, 0x02340634, sp=CONTROL + 0x2E000)
        self.in_video = False
        assert self.taken == start + 1 and self.pending_worker(0x21) == n + 1
        assert m.get(OUTER, "B") == m.get(INNER, "B") == (2,)
        return self.jobs[-1]

    def peek(self, task):
        assert self.pending_worker(task)
        table, head = (
            self.m.get(self.queue(task) + 12)[0],
            self.m.get(self.queue(task) + 20)[0],
        )
        p = self.m.get(table + 4 * head)[0]
        assert self.m.get(p, "HBBI") == (0x1298 + task - 0x21, task - 1, task, 24)
        return self.m.get(p + 8)[0]

    def worker_step(self, task):
        assert task in (0x21, 0x22)
        self.context = self.peek(task)
        m = self.m
        m.task = task
        n = self.pending_worker(task)
        out = self.pending_worker(task + 1)
        self.in_video = self.worker_active = True
        self.rx.run(0x02338674, 0x023386AC, r0=task, sp=CONTROL + 0x2E000)
        self.rx.run(0x023386AC, 0x023386B8, sp=m.cpu.reg_read(SP))
        u = m.cpu
        u.emu_start(0x023386B8, 0x023386AC, count=200000)
        assert u.reg_read(PC) == 0x023386AC
        self.in_video = self.worker_active = False
        assert (
            self.pending_worker(task) == n - 1
            and self.pending_worker(task + 1) == out + 1
        )
        return self.context


SCENE = 0x0350F9B8 + 0xAA2
TIMER = 0x035179B8 + 0xEC4
CALLBACK = 0x03515BB0
VS_HANDLER = 0x02267E84
STATS = CONTROL + 8 + 0xED0
WORKER = 0x21
PREEMPT = 0x5BB0C
CURRENT = 0x5BB10


class Pulse:
    """Use a modeled registration and trigger timer 0x35 from IRQ 0x65."""

    def __init__(self, j):
        self.j = j
        m = j.m
        u = m.cpu
        self.arms = []
        self.callbacks = []
        self.stages = []
        self.sent = []
        self.writes = []
        scene = m.get(SCENE, "H")[0]
        assert m.get(PACKET + 0x4C, "H") == (scene,)
        data = CONTROL + 0x2F100
        m.call(0x02505B84, scene, 0, data)
        self.fraction = m.get(data, "IIH")
        self.nominal = m.call(0x025095B0, scene, 0)
        self.parameter = m.call(0x0129D568, 0x8ED0)
        assert self.fraction == (1001, 24000, 1) and (self.nominal, self.parameter) == (
            41708,
            133,
        )

        assert m.get(CALLBACK) == (0,)
        assert m.get(0x05C13C + 8 * 0x65) == (0x011E837C,)
        for pc in (0x01329A80, 0x024D9174, 0x023368F4, 0x012B65AC):
            u.hook_add(uc.UC_HOOK_CODE, self.probe, begin=pc, end=pc)
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.write, begin=STATS, end=STATS + 15)
        u.ctl_flush_tb()

    def probe(self, u, pc, n, data):
        r0 = u.reg_read(R0)
        r1 = u.reg_read(R0 + 1)
        if pc == 0x01329A80:
            assert (r0, r1, u.reg_read(R0 + 3)) == (0x35, 1, 1)
            assert self.j.m.get(u.reg_read(SP)) == (0x024D9120,)
            assert u.reg_read(R0 + 2) == self.nominal - 10 * self.parameter
            self.arms.append(u.reg_read(R0 + 2))
        elif pc == 0x024D9174:
            assert (r0, r1, u.reg_read(R0 + 3)) == (0x1B, 0, VS_HANDLER)
            self.callbacks.append(hex(pc))
        elif pc == 0x023368F4:
            self.stages.append(r0)
        elif pc == 0x012B65AC:
            self.sent.append([hex(r0), hex(r1)])

    def write(self, u, op, address, size, value, data):
        self.writes.append([hex(u.reg_read(PC)), hex(address - STATS + 0xED0), value])

    def register(self):
        j = self.j
        m = j.m
        u = m.cpu
        # Give the 0x1448 constructor empty optional inputs and the original
        # callback addresses. Only the timer callback is used here.
        m.task = VIDEO
        u.mem_write(CONTROL + 0x2E000, bytes(24))
        j.rx.run(0x02268090, 0x022680AC, sp=CONTROL + 0x2E000, r3=0)
        packet = m.out[-1]
        assert packet[:3] == (0x1448, VIDEO, 0x4A) and len(packet[3]) == 96
        assert struct.unpack_from("<I", packet[3], 8) == (VS_HANDLER,)
        j.rx.send(*packet, 0x023AADE4)
        assert m.get(0x02D78098) == (VS_HANDLER,)
        # Use the standby task's settings handle for the timer setter.
        session = 0x02C46BE8
        key = 0x01A2F3DC + 0x18 + 0x22
        old_handle = m.get(session + 16)[0]
        old_field = m.get(key, "B")[0]
        m.put(session + 16, "I", 0xFE0000)
        m.put(key, "B", 3)
        j.rx.run(0x02405148, 0x0240514C)
        j.rx.run(0x0240516C, 0x0240518C, r5=u.reg_read(R0))
        assert m.get(0x01BE1488) == (VS_HANDLER,)
        j.rx.run(0x02408264, 0x02408270, r4=PACKET, r5=session)
        assert m.get(PACKET + 0x14) == (VS_HANDLER,)
        m.put(session + 16, "I", old_handle)
        m.put(key, "B", old_field)
        # Replay the packet import with a temporary envelope. Preserve the
        # current outer task and the other pointer in the capture context.
        p = CONTROL + 0x2F000
        m.put(p + 0x14, "I", PACKET)
        j.rx.run(
            0x024D62FC,
            0x024D6358,
            r12=p,
            r5=0x035059B8,
            r3=m.get(0x035159B8 + 0x1D0)[0],
        )
        assert m.get(CALLBACK) == (VS_HANDLER,)

    def fire(self, registered=True):
        """Model one timer expiry after the ISR. Neither edge is clocked."""
        j = self.j
        m = j.m
        cut = len(self.arms)
        before = len(self.stages)
        assert not j.pending()
        m.task = 0x4F
        m.put(IRQ_DEPTH, "I", 1)
        j.rx.run(0x0004C54C, RAM, r0=0x65, sp=RAM + 0x5F000)
        m.put(IRQ_DEPTH, "I", 0)
        assert len(self.arms) == cut + 1
        assert m.get(TIMER, "BBxxI") == (1, 1, self.arms[-1])
        assert j.take() == 0x1541 and not j.pending()
        m.put(IRQ_DEPTH, "I", 1)
        m.call(0x024D9120)
        m.put(IRQ_DEPTH, "I", 0)
        assert m.get(TIMER, "BB") == (1, 0)
        assert self.stages[before:] == (list(range(5)) if registered else [])
        return m.get(VS + 4, "15i")


def dispatch(fw, mode, late):
    """Hold the first worker at its VS wait or let the first two drain."""
    j = Dispatch(fw, mode)
    m = j.m
    u = m.cpu
    p = Pulse(j)
    assert j.init_vs() == 3
    table = m.get(VS + 4, "15i")
    assert table == (1, 2, 0, 1, 4, 0, 1, 5, 0, 1, 6, 0, 0, 0, 0)
    assert p.fire(False) == table
    p.register()
    first = p.fire()
    assert first[1::3] == (1, 3, 4, 5, 0)
    assert first[2::3] == (0,) * 5
    result = []
    waiter = {}
    event = m.get(0x631F0 + (WORKER - 1) * 4)[0]
    tcb = m.get(0x7C670 + (WORKER - 1) * 4)[0]

    def probe(u, pc, n, data):
        if pc in (0x48EB4, 0x48F38, 0x44FF4):
            # Context switching, scheduler lock, and readiness are modeled.
            if pc == 0x44FF4:
                assert m.get(event + 12) == (0,) and m.get(waiter["word"]) == (0x40,)
                waiter["ready"] = True
            u.reg_write(R0, 0)
            u.reg_write(PC, u.reg_read(LR))
        elif pc == 0x02336884:
            assert late and not waiter and u.reg_read(R0) == 0x40
            assert u.reg_read(R0 + 2) == 0xFFFFFFFF
            waiter["word"] = u.reg_read(R0 + 1)
        elif pc == 0x02336888:
            assert u.reg_read(R0) == 0 and m.get(waiter["word"]) == (0x40,)
            waiter["resumed"] = True

    if late:
        base = m.native_service
        m.native_service = lambda pc: pc == 0x012B64BC or base(pc)
    for pc in (0x02336884, 0x02336888):
        u.hook_add(uc.UC_HOOK_CODE, probe, begin=pc, end=pc)
    u.ctl_flush_tb()
    for i in range(m.count + 1):
        if not late:
            assert p.fire()[2] == 1
        capture(j)
        if i == 0:
            # Force only the dispatch gate. Both the queued item and the
            # receiver's previous copied payload must remain untouched.
            saved = bytes(u.mem_read(MAIL, 64))
            m.put(GUARD, "B", 1)
            j.rx.run(0x02340630, 0x02340634)
            assert j.depth() == 1 and saved == u.mem_read(MAIL, 64)
            m.call(0x023406A0)
            assert m.get(GUARD, "B") == (0,)
        ctx = j.video_step()
        assert ctx == JOBS + i * 0x10000 and j.slot == i % m.count
        assert m.get(ctx + 0x40, "Q") == m.get(SLOT + j.slot * 64 + 24, "Q")
        if late:
            if i == 0:
                # The first worker has consumed the message. Run its real
                # wait until the scheduler would deschedule it.
                m.task = WORKER
                j.in_video = j.worker_active = True
                j.context = j.peek(WORKER)
                m.put(CURRENT, "I", tcb)
                m.put(0x5B5EC, "2I", 0, 0)
                switches = [
                    u.hook_add(uc.UC_HOOK_CODE, probe, begin=a, end=a)
                    for a in (0x48EB4, 0x48F38)
                ]
                u.ctl_flush_tb()
                j.rx.run(0x02338674, 0x0004541C, sp=CONTROL + 0x2A000, r0=WORKER)
                assert u.reg_read(LR) == 0x54EEC
                assert m.get(PREEMPT) == (1,) and m.get(VS + 12, "i") == (-1,)
                sleeping = u.context_save()
                m.put(CURRENT, "I", 0)
                m.put(PREEMPT, "I", 0)
                j.in_video = j.worker_active = False
                for hook in switches:
                    u.hook_del(hook)
                u.ctl_flush_tb()
            assert m.get(event + 12) == (tcb + 0x124,) and m.get(tcb + 0x4C) == (
                0xFFFFFFFF,
            )
            assert j.pending_worker(0x21) == i and not j.pending_worker(0x22)
        else:
            assert j.worker_step(0x21) == ctx and j.worker_step(0x22) == ctx
            assert j.pending_worker(0x23) == i + 1 and j.peek(0x23) == JOBS
        assert m.get(STATS, "4I") == (i + 1, i + 1, 0, 0)
        assert m.get(CONTROL + 0xAE8) == (i + 1,)
        assert not j.pending() and not j.depth() and not j.returns
        if i < m.count:
            reserve(j, (i + 2) % m.count)
        result.append(
            dict(
                frame=i + 1,
                slot=j.slot,
                job=hex(ctx),
                queue_depths_21_22_23=[j.pending_worker(t) for t in TASKS[:3]],
                stats=m.get(STATS, "4I"),
                control_ae8=m.get(CONTROL + 0xAE8)[0],
                slot_zero=state(m, 0),
                vs=m.get(VS + 4, "15i"),
            )
        )
    assert state(m, 0) == (3, 0x10, 2)
    assert j.video_posts[0][1][:4] == j.video_posts[-1][1][:4]
    if late:
        for pc in (0x48EB4, 0x48F38, 0x44FF4):
            u.hook_add(uc.UC_HOOK_CODE, probe, begin=pc, end=pc)
        u.ctl_flush_tb()
        assert p.fire()[2] == 0 and p.sent == [["0x21", "0x40"]]
        assert waiter["ready"] and m.get(PREEMPT) == (1,)
        j.in_video = j.worker_active = True
        m.task = WORKER
        m.put(CURRENT, "I", tcb)
        u.context_restore(sleeping)
        u.emu_start(0x54EEC, 0x023386AC, count=200000)
        assert u.reg_read(PC) == 0x023386AC and waiter["resumed"]
        assert j.peek(0x22) == JOBS
        assert j.pending_worker(0x21) == m.count
        waiter["word"] = hex(waiter["word"])
    else:
        assert not p.sent and not waiter
    assert len(p.callbacks) == len(p.arms) - 1
    assert p.writes == [
        [pc, off, n]
        for n in range(1, m.count + 2)
        for pc, off in (("0x2332380", "0xed0"), ("0x2332398", "0xed4"))
    ]
    return dict(
        mode=hex(mode),
        pause_at_21=late,
        route=j.route,
        scene=hex(m.get(SCENE, "H")[0]),
        period_inputs=p.fraction,
        period_us=p.nominal,
        setting_8ed0=p.parameter,
        timer_35_arguments=p.arms,
        registered_pulses=len(p.callbacks),
        worker_posts=p.sent,
        waiter=waiter,
        frames=result,
        stats_writes=p.writes,
        worker_services=sorted(set(j.serviced)),
        trace=j.routes,
    )


def backlog(fw, mode):
    """No worker consumes 0x1298. Stop at the first kernel allocation error."""
    j = Dispatch(fw, mode)
    m = j.m
    u = m.cpu
    assert j.init_vs() == 3
    for i in range(48):
        capture(j)
        j.video_step()
        assert j.pending_worker(0x21) == i + 1
        reserve(j, (i + 2) % m.count)
    assert m.get(j.worker_pool(0x21) + 8) == (0,)
    capture(j)
    j.slot = j.video_posts[j.taken][0]
    j.ev = EVENT + j.slot * SIZE
    m.task = VIDEO
    j.in_video = True
    j.rx.run(0x02340630, 0x012B6D08, sp=CONTROL + 0x2E000)
    rc = u.reg_read(R0 + 4) - 2**32
    assert rc == -50 and u.reg_read(R0 + 6) == 0x21
    assert j.pending_worker(0x21) == 48 and j.taken == 49 and not j.depth()
    assert m.get(STATS, "4I") == (49, 49, 0, 0)
    return dict(
        mode=hex(mode),
        consumed_126e=j.taken,
        enqueued_1298=48,
        failed_slot=j.slot,
        stop_pc=hex(u.reg_read(PC)),
        allocation_result=rc,
        stats=m.get(STATS, "4I"),
    )


def controls(fw):
    """Check the session completion predicate and native VS table selection."""
    j = Dispatch(fw, 0x5E)
    m = j.m
    table = {}
    for group in range(1, 9):
        m.put(MAIL + 0x85, "B", group)
        key = j.init_vs()
        assert key == (0, 1, 3, 4, 5, 6, 7, 8)[group - 1]
        before = m.get(VS + 4, "15i")
        snapshots = [j.timing()[2::3] for _ in range(6)]
        table[group] = dict(
            key=key,
            active=bool(m.get(VS, "B")[0]),
            initial=before,
            timing_1b_0232eb68=snapshots,
        )
    assert table[3]["timing_1b_0232eb68"][-1] == (5, 3, 2, 1, 0)
    assert table[4]["initial"] == table[3]["initial"]
    # The tested offsets are relative to *0x02F3BDEC. ED0 etc. above are
    # relative to the worker statistics pointer at ctx+0x7670.
    tests = []
    for mask in (0, 0x490, 0x488, 0x418, 0x98, 0x498, 0x499):
        for nonzero in (None, 0xAE8, 0xAEC, 0xFCC, 0xAF0, 0xAF4):
            m.put(CONTROL + 0xEFC, "I", mask)
            if nonzero:
                m.put(CONTROL + nonzero, "I", 1)
            value = m.call(0x0232F768)
            assert value == int(not nonzero and mask & 0x498 == 0x498)
            after = m.get(CONTROL + 0xEFC)[0]
            assert after == (0 if value else mask)
            if nonzero:
                m.put(CONTROL + nonzero, "I", 0)
            tests.append(
                dict(
                    initial=hex(mask),
                    nonzero=hex(nonzero) if nonzero else None,
                    result=value,
                    after=hex(after),
                )
            )
    return dict(groups=table, predicate_0232f768=tests)


def replay(fw):
    result = dict(scope=__doc__, dispatch_cases=[], saturated_worker=[])
    for mode in (0x5E, 0xA1):
        for late in (False, True):
            result["dispatch_cases"].append(dispatch(fw, mode, late))
            gc.collect()
        result["saturated_worker"].append(backlog(fw, mode))
        gc.collect()
    result.update(controls(fw))
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable the checks")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
