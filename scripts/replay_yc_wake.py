"""GFX100S 2.13 allocator control: a type-0x1B release can wake a YC waiter.

Use the stock 0x5E pool setup. Fill YC and hold one 0x1B via ARM calls,
then resume the same blocked type-0x1C request twice. Task scheduling, locks
and event delivery are host controls. No encoder, DMA or hardware timing.
"""

import argparse
import json
from pathlib import Path

import unicorn

from replay_encoder_pool import (
    ALLOC,
    CLEAR,
    HOLDERS,
    RELEASE,
    SIGNAL,
    TYPE,
    WAIT,
    PoolRun,
)
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import inputs
from replay_worker_returns import STACK, STOP
from yc_wait import WAIT_COUNT, WAIT_ENTRY, WAIT_RETURN

SHARED_WAKE = 0x02294B4C
OTHER = 0x1B
WAITER = 0x25
PENDING = HOLDERS + 23 * 64


class WakeControl(PoolRun):
    def hook(self, cpu, pc, n, data):
        if pc == SHARED_WAKE:
            assert (self.read("r6"), self.read("r3")) == (OTHER, TYPE)
            self.shared += 1
            return
        if pc == SIGNAL:
            assert self.read("lr") == 0x02294B0C
        if pc == CLEAR:
            assert self.read("lr") == 0x02294E54
            self.cleared += 1
        return super().hook(cpu, pc, n, data)

    def check_wait(self):
        assert self.read("pc") == WAIT and self.read("lr") == WAIT_RETURN
        assert self.read("r0") == 0x10 and self.read("r2") == 0xFFFFFFFF
        assert self.get(WAIT_COUNT, "I") == (1,)
        assert self.get(WAIT_ENTRY, "BB") == (TYPE, WAITER)
        assert self.get(PENDING, "HB") == (0, 0x21)

    def release_and_retry(self, holder, end):
        self.check_wait()
        released = self.holder(holder)
        self.shared = self.cleared = 0
        self.notifications.clear()
        suspended = self.cpu.context_save()
        self.task = 0x20
        for reg, value in dict(sp=STACK - 0x6000, lr=STOP, r0=holder).items():
            self.cpu.reg_write(self.reg(reg), value)
        self.cpu.emu_start(RELEASE, STOP, count=50000)
        assert self.read("pc") == STOP and self.read("r0") == 1
        assert self.holder(holder) == dict(id=0, type="0x21", address="0x0")
        assert self.notifications == [[WAITER, 0x10]]
        assert self.shared == int(released["type"] == hex(OTHER))
        after = self.state()
        expected = set(range(1, 23))
        if released["type"] == hex(TYPE):
            expected.remove(released["id"])
        assert set(after["occupied"]) == expected

        self.task = WAITER
        self.cpu.context_restore(suspended)
        task, mask = self.notifications[0]
        self.put(self.read("r1"), "I", mask)
        self.ret(0)
        self.cpu.emu_start(WAIT_RETURN, end, count=50000)
        assert self.read("pc") == end and self.cleared == 1
        return dict(
            released=released,
            shared_branch=bool(self.shared),
            signal=dict(task=hex(task), mask=hex(mask), site="0x2294b08"),
            yc_held_after_release=after["held"],
            yc_held_after_retry=self.state()["held"],
            pending_after_retry=self.holder(PENDING),
            waiting_again=self.read("pc") == WAIT,
            waiters_after_retry=self.get(WAIT_COUNT, "I")[0],
        )


def replay(segments, profile):
    _, geometry, kind = inputs(segments, profile, True)[0]
    run = WakeControl(segments, profile, 2, geometry, kind)
    run.start_pool_check()
    run.cpu.hook_add(unicorn.UC_HOOK_CODE, run.hook, begin=SHARED_WAKE, end=SHARED_WAKE)
    run.task = WAITER
    for i in range(22):
        holder = HOLDERS + 64 * i
        result = run.request(holder)
        assert result == 1
        assert run.get(holder, "HB") == (i + 1, TYPE)
    other = HOLDERS + 22 * 64
    run.call(ALLOC, r0=OTHER, r1=0, r2=0, r3=other)
    assert run.read("r0") == 1 and run.get(other, "HB") == (1, OTHER)
    other_pool = run.get(0x02D88A6C + OTHER * 4, "I")[0]
    assert run.get(other_pool + 12, "II") == (1, 8)
    full = run.state()
    assert full["total"] == 22 and full["occupied"] == list(range(1, 23))
    run.request(PENDING, end=WAIT)

    wrong = run.release_and_retry(other, WAIT)
    assert run.get(other_pool + 12, "II") == (0, 8)
    assert wrong["yc_held_after_release"] == 22 and run.state() == full
    assert wrong["pending_after_retry"]["address"] == "0x0"
    correct = run.release_and_retry(HOLDERS + 4 * 64, STOP)
    assert correct["yc_held_after_release"] == 21 and run.read("r0") == 1
    assert correct["pending_after_retry"] == correct["released"]
    assert correct["released"]["id"] == 5 and correct["released"]["address"] != "0x0"
    assert (
        correct["waiters_after_retry"] == 0
        and run.state()["occupied"] == full["occupied"]
    )
    assert not run.diag
    return dict(
        scope=__doc__, yc_capacity=full["total"], other_pool=wrong, yc_pool=correct
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
