"""Cooperative type-0x1C allocation waits for the 2.13 ARM recorder replays.

Use YcWaitMixin before Card or MovieCard in the MRO. Implement on_yc_wait()
to deliver a single pending completion using release_yc(holder). These methods
run outside Unicorn hooks. Event flags and scheduling are host controls; the
wait registration, release, signal target, retry and allocation execute ARM.
"""

import unicorn

from replay_encoder_pool import CLEAR, RELEASE, SIGNAL, TYPE, WAIT
from replay_worker_returns import STACK, STOP, RECV

WAIT_RETURN = 0x02294E48
ALLOCATED = 0x02294EBC
WAIT_COUNT = 0x02FECECC
WAIT_ENTRY = 0x02FECD65


class _Suspended(Exception):
    """Leave emu_start before running another task on this ARM instance."""


class YcWaitMixin:
    def __init__(self, *args, **kwargs):
        self.yc_waits = []
        self._retry = None
        self._releasing = False
        super().__init__(*args, **kwargs)
        for pc in (SIGNAL, CLEAR, ALLOCATED):
            self.cpu.hook_add(
                unicorn.UC_HOOK_CODE, self._observe_pool, begin=pc, end=pc
            )

    def _yc_slots(self):
        pool = self.get(0x02D88A6C + TYPE * 4, "I")[0]
        held, total = self.get(pool + 12, "II")
        flags = bytes(self.cpu.mem_read(pool + 20, total))
        assert sum(flags) == held <= total == 22
        return {i + 1 for i, b in enumerate(flags) if b}

    def hook(self, cpu, pc, n, data):
        if pc == RELEASE and self._releasing:
            return  # retain the native release; other resources keep their own stubs
        return super().hook(cpu, pc, n, data)

    def release_yc(self, holder):
        """Consume a saved 64-byte holder in this CPU's current pool."""
        slot, kind = self.get(holder, "HB")
        address = self.get(holder + 16, "Q")[0]
        before = self._yc_slots()
        assert not self._releasing and kind == TYPE and slot in before and address
        saved = self.cpu.context_save()
        task = self.task
        self._releasing = True
        self.task = 0x20
        try:
            for reg, value in (("sp", STACK - 0x6000), ("lr", STOP), ("r0", holder)):
                self.cpu.reg_write(self.reg(reg), value)
            self.cpu.emu_start(RELEASE, STOP, count=50000)
            assert self.read("pc") == STOP
            assert self.read("r0") == 1
            assert self.get(holder, "HB") == (0, 0x21)
            assert self.get(holder + 16, "Q") == (0,)
            assert self._yc_slots() == before - {slot}
        finally:
            self._releasing = False
            self.task = task
            self.cpu.context_restore(saved)
        if self._retry is not None:
            assert "released" not in self._retry
            self._retry.update(released=slot, address=hex(address))
        return slot

    def _observe_pool(self, cpu, pc, n, data):
        event = self._retry
        if pc == ALLOCATED:
            if event is None or self.read("r4") != TYPE:
                return
            p = self.read("r5")
            slot, kind = self.get(p, "HB")
            assert kind == TYPE and self.read("r6") == 1
            assert slot == event["released"]
            assert hex(self.get(p + 16, "Q")[0]) == event["address"]
            assert self.get(WAIT_COUNT, "I") == (0,) and len(self._yc_slots()) == 22
            assert event["cleared"]
            event.update(reacquired=slot, waiters_after=0)
            self._retry = None
        elif pc == SIGNAL:
            assert event is not None and self._releasing
            task, mask = self.read("r0"), self.read("r1")
            assert "signal" not in event
            event["signal"] = [hex(task), hex(mask)]
            self.ret(0)
        else:
            assert event is not None and self.read("lr") == 0x02294E54
            event["cleared"] = True
            self.ret(0)

    def device(self, cpu, pc, n, data):
        if pc == WAIT and self.read("lr") == WAIT_RETURN and self.read("r4") == TYPE:
            raise _Suspended
        return super().device(cpu, pc, n, data)

    def on_yc_wait(self):
        raise NotImplementedError("Provide one pending YC completion")

    def call(self, addr, end=STOP, **regs):
        try:
            return super().call(addr, end, **regs)
        except _Suspended:
            pass
        assert self.read("pc") == WAIT and self._retry is None
        mask, ptr, timeout = (self.read(k) for k in ("r0", "r1", "r2"))
        assert (mask, timeout) == (0x10, 0xFFFFFFFF)
        assert self.get(WAIT_COUNT, "I") == (1,)
        assert self.get(WAIT_ENTRY, "BB") == (TYPE, self.task)
        assert len(self._yc_slots()) == 22
        event = dict(
            task=hex(self.task),
            message=hex(self.current_message or 0),
            mask=hex(mask),
            timeout=hex(timeout),
            cleared=False,
        )
        self._retry = event
        self.yc_waits.append(event)
        context = self.cpu.context_save()
        try:
            self.on_yc_wait()
        finally:
            self.cpu.context_restore(context)
        assert event.get("signal") == [hex(self.task), hex(mask)]
        assert len(self._yc_slots()) == 21 and "released" in event
        self.put(ptr, "I", mask)
        self.ret(0)
        self.cpu.emu_start(WAIT_RETURN, end, count=2500000)
        assert self.read("pc") in (RECV, end)
        assert self._retry is None
