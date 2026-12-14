"""Test an old 0x158F crossing the next use of RAW slot zero on GFX100S 2.13.

Pause the original recorder release fragment just before its send, with its
own stack. No posted imgdc message is held out of FIFO order. Hold subsequent
0x126E payloads on the host so the single recorder context cannot overwrite
the pending sender. Supply IRQs, scheduling and release opportunities. This
does not measure queue latency, device reads, ISP completion or physical time.
The A1 movie lookup, flags, geometry and six-slot layout are modeled.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from join_mailbox import Mailbox, TASK, LOCK
from replay_fault_queue import MSG, RECORD, SIZE
from replay_join_rotation import check, reserve
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile
from replay_order_raw import EVENT, SLOT
from replay_transition_start import PC, RAM, R0

CALL = 0x024B8C2C
RETURN = 0x023392B8
OLD_STACK = RAM + 0x6F000
TRIALS = (
    "prompt",
    "ahead_of_1540",
    "ahead_of_1549",
    "behind_1549",
    "after_14de",
    "after_b_prime",
)


class RecorderBacklog:
    """Dispatch 0x14DE now but delay all subsequent recording task intake."""

    def __init__(self, rx):
        self.rx = rx
        self.run = rx.run
        self.items = []

    def accept(self, packet, *, limit):
        m = self.rx.m
        assert packet[:3] == (0x14DE, TASK, 0x4A) and len(packet[3]) == 8
        i, code = struct.unpack_from("<IB", packet[3])
        assert i < limit and code == 0
        m.cpu.ctl_flush_tb()
        self.rx.send(*packet, 0x012B6C9C)
        msg, src, dst, n, ptr = m.get(m.cpu.reg_read(R0 + 1), "HBBII")
        assert (msg, src, dst, n) == (0x126E, 0x4A, 0x20, 48)
        ev = m.get(ptr)[0]
        assert ev == EVENT + i * SIZE
        self.items.append(
            (i, bytes(m.cpu.mem_read(ptr, n)), bytes(m.cpu.mem_read(ev, 32)))
        )
        m.task = TASK
        return dict(slot=i, event_126e=hex(ev), receiver="deferred")

    def resume(self, j):
        # Read all queued descriptors before B prime's pending 0x1549 can
        # rebuild B's event. Pending imgdc messages stay in the original ring.
        m = self.rx.m
        assert [i for i, _, _ in self.items] == [*range(1, m.count), 0]
        for i, body, event in self.items:
            m.task = 0x20
            assert m.cpu.mem_read(EVENT + i * SIZE, 32) == event
            m.put(MSG, "H", 0x126E)
            m.cpu.mem_write(MSG + 16, body)
            self.run(0x0232DF88, 0x0232E048, r0=RECORD, r1=MSG, r2=0, sp=RAM + 0x4C000)
            assert m.get(RECORD + 0x7A04) == (i,)
            self.run(0x023392AC, RETURN, r9=RECORD)
            assert j.posts[-1][:3] == (0x158F, 0x20, struct.pack("<I", i))
            j.mark("release", slot=i)


def case(fw, mode, name):
    j = Mailbox(fw, mode)
    m = j.m
    u = m.cpu
    count = m.count
    writes = []

    def watch(cpu, op, addr, n, value, data):
        pc = cpu.reg_read(PC)
        held = m.get(LOCK)[0]
        assert held == int(pc != 0x024D8468)
        writes.append(
            dict(pc=hex(pc), offset=hex(addr - SLOT), value=value, lock8=held)
        )

    u.hook_add(uc.UC_HOOK_MEM_WRITE, watch, begin=SLOT + 0x30, end=SLOT + 0x38)
    u.ctl_flush_tb()
    j.irq(0x61, 3)
    j.drain()
    check(j, 0x6A)
    check(j, 0x66)
    assert state(m, 0) == (3, 16, 1) and j.recorder[0]["slot"] == 0
    m.task = 0x20
    j.rx.run(0x023392AC, CALL, r9=RECORD, sp=OLD_STACK)
    ptr = u.reg_read(R0 + 1)
    msg, src, dst, n, slot = m.get(ptr, "HBBII")
    assert (msg, src, dst, n) == (0x158F, 0x20, TASK, 4)
    assert OLD_STACK - 256 <= slot < OLD_STACK and m.get(slot) == (0,)
    sender = u.context_save()
    j.rx = RecorderBacklog(j.rx)
    old = None
    stages = {}

    def send_old(when):
        if when != name:
            return
        nonlocal old
        assert old is None and m.get(RECORD + 0x7A04) == (0,) and m.get(slot) == (0,)
        m.task = 0x20
        current = u.context_save()
        u.context_restore(sender)
        assert u.reg_read(PC) == CALL
        pos = len(j.posts)
        u.emu_start(CALL, RETURN, count=500000)
        assert u.reg_read(PC) == RETURN
        u.context_restore(current)
        m.task = TASK
        assert len(j.posts) == pos + 1 and j.posts[pos][:3] == (0x158F, 0x20, bytes(4))
        old = pos
        j.mark("release", slot=0, generation="A")

    send_old("prompt")
    j.drain()
    reserve(j, 2)
    for i in range(1, count):
        j.irq(0x61, 3)
        j.drain()
        check(j, 0x6A)
        check(j, 0x66)
        index = (i + 2) % count
        if not index:
            send_old("ahead_of_1540")
        scheduled = reserve(j, index)
        if not index:
            assert scheduled["addresses"] == [
                j.slots[0][k] for k in ("primary", "secondary")
            ]
            stages["requeued"] = state(m, 0)
    assert m.get(RECORD + 0x7A04) == (0,)
    send_old("ahead_of_1549")
    prime = len(j.posts)
    j.irq(0x61, 3)
    assert j.posts[prime][0] == 0x1549
    send_old("behind_1549")
    stages["before_selection_drain"] = state(m, 0)
    j.drain()
    stages["after_selection_drain"] = state(m, 0)
    check(j, 0x6A)
    check(j, 0x66)
    stages["forwarded"] = state(m, 0)
    send_old("after_14de")
    j.drain()
    stages["before_b_prime"] = state(m, 0)
    reserve(j, 2)
    j.irq(0x61, 3)
    stages["b_prime_advanced"] = state(m, 0)
    send_old("after_b_prime")
    assert j.pending() == 1 + int(name == "after_b_prime")
    j.rx.resume(j)
    assert j.take() == 0x1549
    if name == "after_b_prime":
        assert j.take() == 0x158F
    stages["before_new_returns_consumed"] = state(m, 0)
    assert j.returns == [0]
    j.drain()
    assert state(m, 0) == (0, 0, 0)
    result = j.result()
    assert result["forwarded"] == result["returned"] == [*range(count), 0]
    assert result["selected"] == [*range(count), 0, 1]
    assert old is not None and j.posts[-1][:3] == j.posts[old][:3]
    if name == "ahead_of_1540":
        assert j.posts[old + 1][0] == 0x1540
    if name == "ahead_of_1549":
        assert old + 1 == prime
    if name == "behind_1549":
        assert old == prime + 1
    stale = name in ("behind_1549", "after_14de")
    expected = (0, 0, 1) if stale else (4, 0 if name == "after_b_prime" else 16, 1)
    assert stages["before_new_returns_consumed"] == expected
    assert stages["b_prime_advanced"] == (
        (4, 16, 2) if name == "after_b_prime" else expected
    )
    assert stages["before_b_prime"] == (
        (3, 16, 2) if name == "after_b_prime" else (3, 0 if stale else 16, 1)
    )
    assert sum(w["pc"] == "0x24d04ac" for w in writes) == 2
    assert sum(w["pc"] == "0x24d3734" for w in writes) == 2
    return dict(
        scenario=name,
        old_return_position=old,
        prime_1549_position=prime,
        body=j.posts[-1][2].hex(),
        states=stages,
        slot_zero_writes=writes,
        **result,
    )


def replay(fw):
    return dict(
        scope=__doc__,
        cases=[case(fw, mode, name) for mode in (0x5E, 0xA1) for name in TRIALS],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
