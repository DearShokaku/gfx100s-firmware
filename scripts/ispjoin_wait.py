"""Run the ISP worker's RTOS wait and wake logic between scheduler boundaries.

The host supplies a single event object, task identity, IRQ depth, the
interrupt opportunities and scheduling. The event bits and waiter linkage
are written by firmware. Stop before context switching and ready-list insertion.
No physical DMA or device completion times are inferred.
"""

import unicorn as uc
from replay_isp_card import Card, WAIT
from replay_worker_returns import RECV, STACK, STOP

TASK = 0x24
EVENT = 0x76300000
TCB = EVENT + 0x1000
SLEEP = 0x0004541C
WAKE = 0x00044FF4
COUNTER = 0x02954B00
CALLBACK = 0x029549A8
SPLIT = 0x02954A52


class Waiting(Exception):
    """Reached the selected IRQ limit with the ISP worker still blocked."""


class NativeWait(Card):
    """Use as the second base after a Card specialization, e.g. MovieCard.

    Only the 0x129B route runs the native event wait. Each 0- or 1-IRQ
    control terminates its instance with Waiting and leaves the task blocked.
    """

    irq_limit = 2
    host_post_20 = False  # Counterfactual control in replay_ispjoin_wake only.

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.wait_log = []
        u = self.cpu
        u.mem_map(0x60000, 0x20000)
        u.mem_map(EVENT, 0x2000)
        # The worker emulator does not boot the kernel. Provide a minimal
        # task and an initially empty attribute-4 flag group for task 0x24.
        self.put(0x631F0 + (TASK - 1) * 4, "I", EVENT)
        self.put(EVENT, "I", 4)
        self.put(TCB + 0x130, "I", TCB)
        self.put(TCB + 0xCC, "I", TASK)
        self.put(0x7C670 + (TASK - 1) * 4, "I", TCB)
        # Model a task permitted to sleep, in non-interrupt context.
        self.put(0x5B5EC, "2I", 0, 0)
        self.put(0x5BB10, "I", TCB)
        for pc in (0x48EB4, 0x48F38, 0x12B65AC, 0x022B7D68):
            u.hook_add(uc.UC_HOOK_CODE, self.event_probe, begin=pc, end=pc)
        u.ctl_flush_tb()

    def event_probe(self, u, pc, n, data):
        if pc in (0x48EB4, 0x48F38):
            # The scheduler lock spans the actual kernel context switch.
            return self.ret(0)
        if self.current_message != 0x129B:
            return
        if pc == 0x12B65AC:
            assert (
                self.read("lr") == (STOP if self.host_post_20 else 0x022B6D00)
                and self.read("r0") == TASK
                and self.read("r1") == (32 if self.host_post_20 else 16)
            )
            self.wait_log[-1]["posted"] = self.read("r1")
        elif pc == 0x022B7D68:
            assert self.read("r0") == 0
            self.wait_log[-1]["resumed"] = True

    def device(self, u, pc, n, data):
        if pc == WAIT and self.current_message == 0x129B:
            assert self.read("r0") == 0x30 and self.read("r2") == 0xFFFFFFFF
            self.word = self.read("r1")
            self.put(self.word, "I", 0xBAD00BAD)
            return
        if pc == 0x022B6CD0:
            self.fired += 1
            return
        return super().device(u, pc, n, data)

    def call(self, addr, end=STOP, **regs):
        if addr != 0x02338674 or not self.inbox or self.inbox[0] != 0x129B:
            return super().call(addr, end, **regs)
        u = self.cpu
        assert self.task == TASK and self.irq_limit in (0, 1, 2)
        for k, v in dict(sp=STACK, lr=STOP, **regs).items():
            u.reg_write(self.reg(k), v)
        assert not self.host_post_20 or self.irq_limit == 2
        u.emu_start(addr, SLEEP, count=2500000)
        assert self.read("pc") == SLEEP and self.read("lr") == 0x54EEC
        assert self.get(TCB + 0x4C, "I") == (0xFFFFFFFF,)
        assert self.get(EVENT + 12, "I") == (TCB + 0x124,) and self.get(SPLIT, "B") == (
            1,
        )
        assert self.get(self.word, "I") == (0xBAD00BAD,)
        assert self.get(COUNTER, "I") == (0,) and self.get(CALLBACK, "I") == (
            0x022B6CD0,
        )
        assert len(self.starts) == 1
        saved = u.context_save()
        resume = self.read("lr")
        row = dict(task=TASK, blocked=True, posted=0, irqs=[], resumed=False)
        self.wait_log.append(row)
        for i in range(self.irq_limit):
            self.put(0x5BA98, "I", 1)
            u.reg_write(self.reg("sp"), STACK - 0x6000)
            u.reg_write(self.reg("lr"), STOP)
            stop = WAKE if i else STOP
            if i and self.host_post_20:
                # Replace IRQ2 with a direct call to the real event API. No
                # claim that any firmware code would make this call here.
                u.reg_write(self.reg("r0"), TASK)
                u.reg_write(self.reg("r1"), 0x20)
                u.emu_start(0x012B65AC, stop, count=250000)
            else:
                u.emu_start(self.irq, stop, count=250000)
            assert self.read("pc") == stop and self.fired == (
                0 if self.host_post_20 else i
            )
            self.put(0x5BA98, "I", 0)
            waiter = self.get(EVENT + 12, "I")[0]
            counter = self.get(COUNTER, "I")[0]
            callback = self.get(CALLBACK, "I")[0]
            word = self.get(self.word, "I")[0]
            if i and self.host_post_20:
                assert (counter, callback, waiter, word) == (1, 0x022B6CD0, 0, 32)
                row["host_post"] = dict(
                    counter=counter, callback=hex(callback), result=word
                )
                continue
            assert (counter, callback, waiter, word) == (
                (0, 0, 0, 16) if i else (1, 0x022B6CD0, TCB + 0x124, 0xBAD00BAD)
            )
            row["irqs"].append(
                dict(
                    starts=len(self.starts),
                    counter=counter,
                    callback=hex(callback),
                    blocked=bool(waiter),
                    result=word if i else None,
                )
            )
        if self.irq_limit < 2:
            assert not row["posted"] and self.get(EVENT + 12, "I") == (TCB + 0x124,)
            raise Waiting
        assert row["posted"] == (32 if self.host_post_20 else 16) and self.get(
            TCB + 0x11C, "I"
        ) == (0,)
        u.context_restore(saved)
        # Model the two skipped scheduler operations dropping their
        # preemption guards. Preserve the kernel's event result in RAM.
        assert self.get(0x5BB0C, "I") == (3,)
        self.put(0x5BB0C, "I", 0)
        u.emu_start(resume, end, count=500000)
        assert self.read("pc") == RECV and row["resumed"]
