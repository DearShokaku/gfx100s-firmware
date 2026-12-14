"""GFX100S 2.13 native FIFO to ISP wait, actual worker send and slot reuse.

Run 20 stock and 12 modeled A1 submissions. In separate trials withhold IRQs
or let capture advance a full ring before completing the second ISP interrupt.
Host controls order, IRQ inputs, inter-CPU copies, task states and synthetic
row tags. No elapsed time, physical writes, ISP reads or pixel output.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn as uc

from ispjoin_bridge import Capture
from ispjoin_checks import verify_source, check_handoff
from ispjoin_stock import StockWorker
from ispjoin_wait import NativeWait, Waiting
from replay_class_card import MovieCard
from replay_isp_card import MMIO
from replay_join_rotation import reserve
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile
from replay_worker_returns import CTX


class Stock(StockWorker, NativeWait):
    pass


class Full(MovieCard, NativeWait):
    pass


def capture(j):
    j.irq(0x61, 3)
    j.irq(0x6A)
    j.irq(0x66)
    j.drain()


class Loop:
    def __init__(self, fw, mode, scenario):
        j = self.j = Capture(fw, mode)
        self.mode = mode
        self.scenario = scenario
        self.delayed = scenario in ("old_first", "new_first")
        w = self.w = Full(*fw, j.geom, j.plan, False, True) if j.m.model else Stock(*fw)
        self.delay = {}
        w.irq_limit = {"no_irq": 0, "first_irq": 1}.get(scenario, 2)
        for pc in (
            0x021E922C,
            0x021E929C,
            0x0229C960,
            0x023392B4,
            0x024B8C2C,
            0x022B7FD8,
        ):
            w.cpu.hook_add(uc.UC_HOOK_CODE, self.visit, begin=pc, end=pc)
        w.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, self.mmio, begin=MMIO + 4, end=MMIO + 4)
        w.cpu.ctl_flush_tb()

    def mmio(self, u, op, addr, n, value, data):
        if value == 1:
            self.order.append("start")

    def visit(self, u, pc, n, data):
        w, j = self.w, self.j
        if pc == 0x021E922C:
            if self.delayed and self.order.count("irq") == 1:
                self.advance_capture()
            self.order.append("irq")
        elif pc == 0x021E929C:
            assert w.read("r1") == 0x022B6CD0
            self.order.append("callback")
        elif pc == 0x0229C960:
            assert w.read("r0") == 1
            self.order.append("isp_success")
        elif pc == 0x023392B4:
            assert w.current_message == 0x129D and w.read("r9") == CTX
            assert w.read("r0") == self.slot
            self.order.append("slot_load")
        elif pc == 0x024B8C2C:
            assert self.receipt is None
            self.receipt = j.enqueue_return(w)
            self.order.append("enqueue")
            if self.scenario == "old_first":
                j.irq(0x61, 3)
                self.order.append("new_ready")
        else:
            assert pc == 0x022B7FD8 and w.current_message == 0x129D
            self.order.append("scale_boundary")

    def advance_capture(self):
        # The worker has started both halves, but not entered the second IRQ.
        j = self.j
        m = j.m
        count = m.count
        assert (
            self.slot == 0
            and self.receipt is None
            and self.order == ["start", "irq", "start"]
        )
        assert self.w.wait_log[-1]["irqs"][0]["blocked"]
        reserve(j, 2)
        for i in range(1, count):
            capture(j)
            assert j.depth() == i
            assert state(m, 0) == ((4, 16, 1) if i < count - 1 else (2, 16, 1))
            nxt = (i + 2) % count
            frame = reserve(j, nxt)
            if not nxt:
                assert state(m, 0) == (1, 16, 1)
                assert frame["addresses"] == [
                    j.slots[0][k] for k in ("primary", "secondary")
                ]
                self.delay.update(
                    reprogrammed=frame, after_frames=i + 1, pending_video=j.depth()
                )
                self.order.append("requeue")
        assert state(m, 0) == (2, 16, 1) and not j.pending() and not j.returns
        self.order.append("current_again")
        if self.scenario == "new_first":
            j.irq(0x61, 3)
            self.order.append("new_ready")

    def finish_delay(self):
        j = self.j
        m = j.m
        posted = [p[0] for p in j.posts[-2:]]
        assert j.pending() == 2 and state(m, 0) == (3, 16, 1)
        snapshots = []
        for _ in range(2):
            msg = j.take()
            snapshots.append(dict(message=hex(msg), state=state(m, 0)))
        identity = check_handoff(self.slot, posted, j.consumed[-2:])
        old = identity["return_first"]
        assert old == (self.scenario == "old_first")
        j.irq(0x6A)
        j.irq(0x66)
        j.drain()
        delivered = state(m, 0)
        assert delivered == (3, 16 if old else 0, 1)
        assert j.depth() == m.count
        assert [i for i, _ in j.video_posts[j.taken :]] == list(range(1, m.count)) + [0]
        # Verify queue contents including the wrap without converting stale events.
        for i, (_, body) in enumerate(j.video_posts[j.taken :]):
            table = m.get(j.q + 12)[0]
            ptr = m.get(table + 4 * ((j.taken + i) % 48))[0]
            assert m.get(ptr, "HBBI") == (0x126E, 0x4A, 0x20, 48)
            assert bytes(m.cpu.mem_read(ptr + 8, 48)) == body
        assert j.video_posts[0][1][:4] == j.video_posts[-1][1][:4]
        reserve(j, 2)
        j.irq(0x61, 3)
        after = state(m, 0)
        assert after == ((4, 16, 1) if old else (0, 0, 1))
        j.drain()
        self.delay.update(
            queue_order=snapshots,
            delivery=delivered,
            after_b_prime=after,
            unconsumed_video=j.depth(),
            same_event_pointer=True,
        )
        self.order.append("late_pair_processed")

    def step(self, number):
        j, w = self.j, self.w
        m = j.m
        self.slot = i = (number - 1) % m.count
        self.receipt = None
        self.order = []
        capture(j)
        assert j.depth() == 1 and j.selected[-1] == i
        args = j.receive()
        assert args[4] == i and not j.depth()
        item = j.recorder[-1]
        cut = len(w.timeline)
        try:
            receipt, job = w.step(*args)
        except Waiting:
            assert (
                w.irq_limit < 2 and self.receipt is None and state(m, i) == (3, 16, 1)
            )
            assert not j.returns and not j.pending()
            assert self.order == (
                ["start"] if w.irq_limit == 0 else ["start", "irq", "start"]
            )
            return dict(
                order=self.order, wait=w.wait_log[-1], starts=w.starts, blocked=True
            )
        assert receipt == self.receipt == (0x158F, 0x26, 0x4F, struct.pack("<I", i))
        path = [e["msg"] for e in w.timeline[cut:] if e["event"] == "send"]
        assert path[:5] == ["0x129a", "0x129b", "0x129c", "0x129d", "0x158f"]
        summary = verify_source(self.mode, item, args[0], job["starts"])
        assert int(job["bottom_start"], 16) == int(summary["last_line"], 16) + (
            6 if m.model else 0
        )
        assert w.wait_log[-1]["posted"] == 16 and w.wait_log[-1]["resumed"]
        if self.delayed:
            self.finish_delay()
        else:
            assert self.order == [
                "start",
                "irq",
                "start",
                "irq",
                "callback",
                "isp_success",
                "slot_load",
                "enqueue",
                "scale_boundary",
            ]
            assert j.pending() == 1 and state(m, i) == (3, 16, 1)
            assert (
                j.take() == 0x158F and j.returns[-1] == i and state(m, i) == (3, 0, 0)
            )
            self.order.append("return_taken")
            nxt = (i + 2) % m.count
            assert state(m, nxt) == (0, 0, 0)
            programmed = reserve(j, nxt)
            if not nxt:
                assert programmed["addresses"][1] == j.slots[0]["secondary"]
            self.order.append("next_address")
        return dict(
            frame=number,
            slot=i,
            mode_fields=args[1],
            order=self.order,
            send_path=path,
            source=summary,
            descriptor=args[0].hex(),
            wait=w.wait_log[-1],
            starts=job["starts"],
            bottom_probe=job["bottom_start"],
            bottom_tag=job["bottom_tag"],
            target=job["target"],
            crop=job["crop"],
            diagnostics=job["worker_diagnostics"],
            address_request=None if self.delayed else programmed,
        )

    def run(self):
        j = self.j
        size = j.m.count
        continuous = self.scenario == "continuous"
        frames = [self.step(n + 1) for n in range(2 * size if continuous else 1)]
        if continuous:
            for a, b in zip(frames[:size], frames[size:]):
                assert a["slot"] == b["slot"] and a["descriptor"] == b["descriptor"]
                assert a["bottom_tag"] != b["bottom_tag"]
            assert j.returns == list(range(size)) * 2 and not j.depth()
        result = j.result()
        result.update(
            scenario=self.scenario,
            frames=frames,
            delay=self.delay,
            video_taken=j.taken,
            video_pending=j.depth(),
            index_diagnostics=j.diags,
        )
        return result


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        for scenario in ("continuous", "no_irq", "first_irq", "old_first", "new_first"):
            cases.append(Loop(fw, mode, scenario).run())
            gc.collect()
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
