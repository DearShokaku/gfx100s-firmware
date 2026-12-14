"""Follow the 2.13 recorder queue into native jobs and workers 0x21..0x26.

The host schedules tasks and device IRQs, supplies memory, session settings,
V_TIMING opportunities and status reads, and skips parts of metadata, tuning,
mutex and scheduler services. Only job A may finish its ISP wait. Stop its
last worker after sending 0x158F. No pixel DMA, sensor cadence or time model.
"""

import argparse
import gc
import json
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP as SP

from pressure_checks import account, address_reuse
from pressure_jobs import Jobs, JOBS, OWNER, WORKER
from replay_pressure_dispatch import Dispatch, Pulse, TASKS, VS
from replay_ispjoin_loop import capture
from replay_join_rotation import reserve
from replay_latch_slots import state
from replay_transition_start import R0, PC, LR, RAM
from ispjoin_wait import COUNTER, CALLBACK, WAIT, SLEEP, WAKE
from ispjoin_checks import verify_source
from replay_isp_card import MMIO, STOCK_CAPACITY
from ready_pool import STARTS
from join_mailbox import Mailbox
from replay_movie_events import read_segments_and_profile

LOOP = 0x023386AC
RECEIVE = 0x023386B8
IIFP = 0xFFF6F000
SUSPEND = {0x22: (0x022B765C, 0x30), 0x23: (0x02294E48, 0x10), 0x24: (0x022B7D68, 0x30)}
IRQ = {0x22: 0x021E2DA4, 0x24: 0x021E922C}


class Stream(Jobs, Dispatch):
    defer_first_irq = False

    def __init__(self, fw, mode):
        super().__init__(fw, mode)
        self.install_jobs()
        self.saved = {}
        self.waits = []
        self.retries = []
        self.iifp = []
        self.commands = []
        self.wakeups = []
        self.gates = []
        self.isp_reads = []
        self.active_writes = []
        assert self.init_vs() == 3
        self.pulse = Pulse(self)
        self.pulse.register()
        # Stage 2 needs the fifth callback. No physical interval is assumed.
        for _ in range(4):
            self.pulse.fire()
        m = self.m
        u = m.cpu
        for i in range(m.count):
            if m.model:
                base, capacity = self.plan["regions"][i]
            else:
                capacity = STOCK_CAPACITY
                base = STARTS[i % 2] + (i // 2) * capacity
            address = base if not i % 2 else 0xD3000000 + base - STARTS[1]
            u.mem_map(address, capacity)
        # Let the native wait run, overriding the transition fixture's shortcut.
        orig = m.native_service
        m.native_service = lambda pc: orig(pc) or pc == WAIT
        for pc in (
            WAIT,
            0x023367D0,
            0x022AB2C4,
            0x022AE54C,
            0x022B76A0,
            0x0229C960,
            0x023392B4,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.observe, begin=pc, end=pc)
        for base in (IIFP, MMIO):
            u.hook_add(uc.UC_HOOK_MEM_READ, self.status, begin=base, end=base + 0x97)
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.command, begin=IIFP, end=IIFP + 3)
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.onwrite, begin=MMIO, end=MMIO + 0x97)
        for pc in (WAKE, 0x02294B08, 0x02294AC8):
            u.hook_add(uc.UC_HOOK_CODE, self.notify, begin=pc, end=pc)
        u.ctl_flush_tb()

    def notify(self, u, pc, n, data):
        if pc == WAKE and self.m.task in IRQ:
            # The same address also runs from the pool notification path.
            # Stop explicitly even if a translated block has already run.
            assert u.reg_read(R0) == self.tcb(self.m.task)
            u.emu_stop()
            return
        if self.m.task != 0x21 or 0x23 not in self.saved:
            return
        m = self.m
        if pc == 0x02294AC8:
            assert u.reg_read(R0) == 0x1E and m.get(0x2FECD65, "BB") == (0x1B, 0x23)
        elif pc == 0x02294B08:
            assert u.reg_read(R0) == 0x23 and u.reg_read(R0 + 1) == 0x10
        else:
            assert u.reg_read(LR) == 0x5168C and u.reg_read(R0) == self.tcb(0x23)
            assert m.get(self.saved[0x23][1]) == (0x10,) and not self.waiter(0x23)
            self.retries.append(len(self.jobs))
            # The test schedules the unlinked waiter after the current message.
            u.reg_write(PC, u.reg_read(LR))

    def retry(self):
        m = self.m
        u = m.cpu
        t = 0x23
        blocked, word, ctx = self.saved.pop(t)
        assert m.get(word) == (16,) and not self.waiter(t)
        assert m.get(ctx + 0xC8E8) == (9,) and self.usage(0x1B) == (8, 8)
        saved = u.context_save()
        self.in_video = True
        m.task = t
        u.context_restore(blocked)
        assert m.get(0x5BB0C) == (1,)
        m.put(0x5BB0C, "I", 0)
        m.put(0x5BB10, "I", self.tcb(t))
        m.put(0x5B5EC, "2I", 0, 0)
        u.emu_start(0x54EEC, SLEEP, count=250000)
        assert u.reg_read(PC) == SLEEP and m.get(0x5BB0C) == (1,)
        assert self.waiter(t) == self.tcb(t) + 0x124 and self.usage(0x1B) == (8, 8)
        self.saved[t] = (u.context_save(), self.word, ctx)
        m.put(0x5BB0C, "I", 0)
        m.put(0x5BB10, "I", 0)
        m.put(0x5B5EC, "2I", 0, 1)
        u.context_restore(saved)
        self.in_video = False

    def observe(self, u, pc, n, data):
        m = self.m
        if pc == WAIT:
            t = m.task
            lr, mask = SUSPEND[t]
            assert u.reg_read(LR) == lr and u.reg_read(R0) == mask
            assert u.reg_read(R0 + 2) == 0xFFFFFFFF
            self.word = u.reg_read(R0 + 1)
            self.waits.append(
                dict(
                    task=hex(t), frame=len(self.jobs), call=hex(lr - 4), mask=hex(mask)
                )
            )
            # The guest has already created the workers, TCBs and flag groups.
            assert m.get(0x5BB10)[0] in (0, self.tcb(t))
            m.put(0x5BB10, "I", self.tcb(t))
            m.put(0x5B5EC, "2I", 0, 0)
        elif pc == 0x023367D0:
            stage = u.reg_read(R0)
            self.gates.append(
                (
                    len(self.jobs),
                    hex(m.task),
                    stage,
                    m.get(VS + 12 + stage * 12, "i")[0],
                )
            )
        elif pc == 0x022AB2C4:
            assert u.reg_read(R0) == self.context
            assert m.get(self.context + 0xE8C) == (3 if m.model else 4,)
        elif pc == 0x022AE54C:
            assert m.task == 0x22 and m.model
            assert u.reg_read(R0 + 1) == u.reg_read(R0 + 2) == self.context + 0x38
        elif pc == 0x022B76A0:
            assert u.reg_read(R0 + 4) == 16
        elif pc == 0x0229C960:
            assert m.task == 0x24 and u.reg_read(R0) == 1
        elif pc == 0x023392B4:
            assert m.task == 0x26 and u.reg_read(R0 + 9) == JOBS and u.reg_read(R0) == 0

    def tcb(self, t):
        return self.m.get(0x7C670 + (t - 1) * 4)[0]

    def waiter(self, t):
        m = self.m
        event = m.get(0x631F0 + (t - 1) * 4)[0]
        return m.get(event + 12)[0]

    def status(self, u, op, addr, size, val, data):
        m = self.m
        pc = u.reg_read(PC)
        if addr == IIFP and pc == 0x021E314C:
            m.put(addr, "I", 0x80000000)
        if addr == IIFP + 0x78 and pc in (0x021E3AC4, 0x021E3BB8):
            m.put(addr, "I", m.get(addr)[0] | 0x1000100)
        if addr == MMIO:
            m.put(addr, "I", 1)
        if addr == MMIO + 0x94:
            self.isp_reads.append(
                (hex(u.reg_read(LR)), len(self.starts), len(self.jobs))
            )
            m.put(addr, "I", 0x111)

    def command(self, u, op, addr, size, value, data):
        # 0x021E3144 can also write bit 0 high. Count only the submit site.
        if u.reg_read(LR) != 0x021E3B24:
            return
        m = self.m
        assert m.task == 0x22 and m.model and value & 0x80000001 == 0x80000001
        pair = m.get(IIFP + 0x10, "QQ")
        ctx = self.context
        assert pair == m.get(ctx + 0x40, "Q") * 2
        frame = m.get(ctx + 0xC8E8)[0]
        assert frame == len(self.commands) + 1
        waiting = None
        if 0x24 in self.saved:
            waiting = self.saved[0x24][2]
            assert waiting == JOBS and m.get(COUNTER) == (len(self.starts) - 1,)
            assert m.get(CALLBACK) == (0x022B6CD0,)
            assert self.waiter(0x24) == self.tcb(0x24) + 0x124
        self.commands.append(
            dict(
                frame=frame,
                ctx=hex(ctx),
                slot=m.get(ctx + 0x7A04)[0],
                command=hex(value),
                addresses=list(map(hex, pair)),
                isp_waiter=hex(waiting) if waiting else None,
                same_address_as_waiter=waiting is not None
                and pair[0] == m.get(waiting + 0x40, "Q")[0],
            )
        )

    def onwrite(self, u, op, addr, size, val, data):
        if addr == MMIO + 4 and val == 1:
            r = self.m.get(MMIO, "35I")
            self.starts.append(
                dict(
                    source=hex(r[3] | (r[4] & 3) << 32),
                    pitch=r[5],
                    x=r[7] & 0x3FFF,
                    y=r[7] >> 16 & 0x3FFF,
                    width=r[8] & 0x3FFF,
                    height=r[9] >> 16 & 0x3FFF,
                )
            )
        if 0x24 in self.saved and self.m.task != 0x24:
            self.active_writes.append((hex(u.reg_read(PC)), hex(addr), val))

    def code(self, u, pc, n, data):
        # The 0x26 worker posts directly to the capture FIFO in this CPU.
        if self.in_video and pc == 0x00054860 and self.m.task == 0x26:
            return Mailbox.code(self, u, pc, n, data)
        return super().code(u, pc, n, data)

    def expects_iifp(self):
        """Which task-0x22 exit to verify, without controlling its guest branch."""
        return self.m.model

    def worker(self, t):
        m = self.m
        u = m.cpu
        assert t not in self.saved
        self.context = self.peek(t)
        self.in_video = True
        m.task = t
        saved = u.context_save()
        u.reg_write(R0, t)
        u.reg_write(SP, OWNER + 0x38000 + 0x3000 * (t - 0x21))
        u.reg_write(LR, RAM)
        u.emu_start(WORKER, RECEIVE, count=100)
        assert u.reg_read(PC) == RECEIVE
        blocks = (
            t == 0x24
            or (t == 0x23 and self.usage(27)[0] == 8)
            or (t == 0x22 and self.expects_iifp())
        )
        stop = SLEEP if blocks else (0x023392B8 if t == 0x26 else LOOP)
        u.emu_start(RECEIVE, stop, count=2500000)
        assert u.reg_read(PC) == stop, hex(u.reg_read(PC))
        if blocks:
            tcb = self.tcb(t)
            assert u.reg_read(LR) == 0x54EEC and self.waiter(t) == tcb + 0x124
            assert m.get(tcb + 0x4C) == (0xFFFFFFFF,) and m.get(0x5BB0C) == (1,)
            self.saved[t] = (u.context_save(), self.word, self.context)
            # Switch back to the host-selected scheduler context.
            m.put(0x5BB0C, "I", 0)
            m.put(0x5BB10, "I", 0)
            m.put(0x5B5EC, "2I", 0, 1)
        u.context_restore(saved)
        if t == 0x22 and self.expects_iifp():
            raw = m.get(self.context + 0x40, "Q")[0]
            assert m.get(IIFP + 0x18, "Q") == (raw,) and m.get(0x029545D8) == (
                0x022B6C68,
            )
            self.iifp.append(
                dict(
                    frame=len(self.jobs),
                    raw=hex(raw),
                    registers=[hex(x) for x in m.get(IIFP + 0x4C, "3I")],
                )
            )
        if t == 0x24 and not self.defer_first_irq:
            self.start_second_segment()
        self.in_video = False

    def start_second_segment(self):
        m = self.m
        t = 0x24
        assert m.task == t and len(self.starts) == 1 and m.get(COUNTER) == (0,)
        m.put(0x5BA98, "I", 1)
        m.call(IRQ[t])
        m.put(0x5BA98, "I", 0)
        assert m.get(COUNTER) == (1,) and m.get(CALLBACK) == (0x022B6CD0,)
        assert self.waiter(t) == self.tcb(t) + 0x124 and len(self.starts) == 2

    def wakeup(self, t):
        m = self.m
        u = m.cpu
        saved = u.context_save()
        self.in_video = True
        m.task = t
        blocked, word, self.context = self.saved.pop(t)
        m.put(0x5BA98, "I", 1)
        u.reg_write(SP, OWNER + 0x35000)
        u.reg_write(LR, RAM)
        u.emu_start(IRQ[t], RAM, count=250000)
        assert u.reg_read(PC) == WAKE and m.get(word) == (16,) and not self.waiter(t)
        self.wakeups.append((len(self.jobs), hex(t), hex(IRQ[t]), hex(self.context)))
        assert m.get(0x5BB0C) == (2,)
        u.context_restore(blocked)
        m.put(0x5BA98, "I", 0)
        m.put(0x5BB0C, "I", 0)
        u.emu_start(0x54EEC, LOOP, count=500000)
        assert u.reg_read(PC) == LOOP
        u.context_restore(saved)
        self.in_video = False

    def outstanding(self, t):
        # Check every live pointer in the kernel ring, including its job ID.
        m = self.m
        table, _, head, count = m.get(self.queue(t) + 12, "4I")
        assert count == self.pending_worker(t)
        result = []
        for i in range(count):
            ptr = m.get(table + 4 * ((head + i) % 48))[0]
            mid, src, dst, size, ctx = m.get(ptr, "HBBII")
            assert (mid, src, dst, size) == (0x1298 + t - 0x21, t - 1, t, 24)
            job = m.get(ctx + 0xC8E8)[0]
            assert job >= 1 and self.jobs[job - 1] == ctx
            result.append(job)
        return result

    def finish(self):
        m = self.m
        self.wakeup(0x24)
        assert self.context == JOBS and m.get(COUNTER) == m.get(CALLBACK) == (0,)
        for t in (0x25, 0x26):
            assert self.peek(t) == JOBS
            self.worker(t)
        assert self.pending() == 1 and self.posts[-1][:3] == (0x158F, 0x26, bytes(4))
        before = state(m, 0)
        m.task = 0x4F
        assert self.take() == 0x158F and self.returns == [0]
        return dict(frame=len(self.jobs), before=before, after=state(m, 0))


def trial(fw, mode, scenario):
    j = Stream(fw, mode)
    m = j.m
    n = m.count
    freeze = scenario == "hold_iifp"
    release = {"early": 2, "late": n + 1}.get(scenario)
    report = dict(mode=hex(mode), scenario=scenario, frames=[], receipt=None)
    for number in range(1, 13):
        if number > 1:
            before = state(m, 0)
            scheduled = reserve(j, number % n)
            if number == n:
                assert scheduled["addresses"][1] == "0xbb020080"
                report["requeue"] = dict(
                    after=number - 1,
                    before=before,
                    addresses=scheduled["addresses"],
                    state=state(m, 0),
                )
        j.pulse.fire()
        capture(j)
        ctx = j.video_step()
        assert j.worker_active is False
        j.worker(0x21)
        if 0x23 in j.saved:
            j.retry()
        if not freeze or number == 1:
            j.worker(0x22)
            if m.model and not freeze:
                j.wakeup(0x22)
        if not freeze:
            if number <= 9:
                j.worker(0x23)
            if number == 1:
                j.worker(0x24)
                d = bytes(m.cpu.mem_read(ctx + 0x38, 48))
                report["source"] = verify_source(mode, j.recorder[0], d, j.starts)
                assert int(report["source"]["first"], 16) == j.submitted
        if release == number:
            report["receipt"] = j.finish()
        slots = state(m, 0)
        depths = [j.pending_worker(t) for t in TASKS]
        prepared = 0 if freeze else min(number, 8)
        done = int(bool(report["receipt"]))
        assert depths == [
            0,
            number - 1 if freeze else 0,
            0 if freeze else max(0, number - 9),
            max(0, prepared - 1),
            0,
            0,
        ], depths
        assert j.usage(0) == (number, 60) and j.usage(0x1B) == (prepared, 8)
        assert m.get(j.control + 8 + 0xED0, "4I") == (
            number - done,
            number if not done else max(release, number - 1),
            prepared,
            prepared,
        )
        assert j.depth() == 0 and not j.pending()
        for t, (_, _, p) in j.saved.items():
            assert j.waiter(t) == j.tcb(t) + 0x124
            assert m.get(p + 0xC8E8) == (9 if t == 0x23 else 1,)
        if 0x24 in j.saved:
            assert m.get(COUNTER) == (1,) and m.get(CALLBACK) == (0x022B6CD0,)
        if number == n + 1:
            assert ctx != JOBS and m.get(ctx + 0x40, "Q") == m.get(JOBS + 0x40, "Q")
            assert m.get(ctx + 0x7A04) == m.get(JOBS + 0x7A04) == (0,)
            report["same_raw"] = hex(m.get(ctx + 0x40, "Q")[0])
        queues = [j.outstanding(t) for t in TASKS]
        sleeping = {t: m.get(p + 0xC8E8)[0] for t, (_, _, p) in j.saved.items()}
        totals = account(
            number, queues, sleeping, [1] if done else [], j.usage(0x1B)[0]
        )
        report["frames"].append(
            dict(
                frame=number,
                ctx=hex(ctx),
                slot=j.slot,
                raw=hex(m.get(ctx + 0x40, "Q")[0]),
                a=slots,
                depths=depths,
                queued_jobs=queues,
                waiting_jobs={hex(t): job for t, job in sleeping.items()},
                totals=totals,
                blocked=list(map(hex, sorted(j.saved))),
                held_1b=prepared,
                stats=m.get(j.control + 8 + 0xED0, "4I"),
                credits=m.get(VS + 4, "15i")[2::3],
            )
        )
    assert address_reuse(report["frames"][0], report["frames"][n]) == n
    assert j.pulse.stages == list(range(5)) * 16
    assert j.retries == ([] if freeze else [10, 11, 12])
    assert j.active_writes == [] and not j.serviced
    assert len(j.iifp) == (1 if freeze else len(j.jobs)) * int(m.model)
    assert len(j.commands) == len(j.iifp)
    overlap = [x["frame"] for x in j.commands if x["same_address_as_waiter"]]
    assert overlap == ([7] if m.model and scenario in ("late", "hold_isp") else [])
    assert len(j.diagnostics) == len(j.jobs) * int(m.model)
    assert all(pc == "0x22967bc" for pc, _ in j.diagnostics)
    assert len(j.starts) == (0 if freeze else 2)
    after = report["frames"][n + 1]["a"]
    assert (
        after
        == {
            "early": (4, 16, 1),
            "late": (0, 0, 1),
            "hold_isp": (4, 16, 2),
            "hold_iifp": (4, 16, 2),
        }[scenario]
    ), after
    report.update(
        waits=j.waits,
        retries=j.retries,
        timer_parameters=j.pulse.arms,
        timer_stages=j.pulse.stages,
        wakes=j.wakeups,
        iifp=j.iifp,
        iifp_commands=j.commands,
        starts=j.starts,
        reads_2094=j.isp_reads,
        other_writes_while_waiting=j.active_writes,
        gates=j.gates,
        allocations=j.allocations,
        diagnostics=j.diagnostics,
    )
    return report


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        for scenario in ("early", "hold_isp", "late", "hold_iifp"):
            if mode == 0x5E and scenario == "hold_iifp":
                continue
            cases.append(trial(fw, mode, scenario))
            gc.collect()
    return dict(scope=__doc__, depth_order=list(map(hex, TASKS)), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
