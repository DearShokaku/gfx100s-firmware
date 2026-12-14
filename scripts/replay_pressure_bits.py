"""GFX100S 2.13 ISP 0xFFF82094 reads across initialization and cleanup.

Reuse the split-ISP worker, synthetic RAW frames, native queues and host IRQs.
The host supplies all MMIO replies. Separate negative controls shorten the
second rectangle, change a private type selector, or call cleanup directly
while the task is blocked. They only test firmware control flow. There is
no model of what drives the status bits, DMA completion or elapsed time.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_isp_card import MMIO, CFG
from replay_ispjoin_loop import Loop
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile
from replay_worker_returns import STACK, STOP, CTX
from replay_encoder_surfaces import PROFILE


DRIVER = 0x02954968
STATE = DRIVER - 8
PORTS = (0x88, 0x8C, 0x90)
# All eight projections of bits 8,4,0, with the other bits held high.
MASKS = (0, 1, 0x10, 0x100, 0x11, 0x101, 0x110, 0x111)
CONTROL = ((1, 1, 1), (1, 0, 1), (0, 1, 1), (1, 1, 1))


def references(segments):
    """Find A32 direct branches and adjacent MOVW/MOVT pairs in the three segments.

    No coverage of computed addresses, indirect calls or other instruction sets.
    """
    calls = {x: [] for x in (0x021EA8E4, 0x021EAE14, 0x021EAFA0, 0x021EB03C)}
    uses = {MMIO + i: [] for i in (*PORTS, 0x94)}
    for base, image in segments.items():
        for i, (w,) in enumerate(struct.iter_unpack("<I", image)):
            assert w not in uses
            if (w >> 25) & 7 == 5 and w >> 28 != 15:
                pc = base + i * 4
                target = pc + 8 + 4 * ((w & 0x7FFFFF) - (w & 0x800000))
                if target in calls:
                    calls[target].append(pc)
            if w & 0x0FFF0FFF != 0x034F0FF8 or not i:
                continue
            prev = struct.unpack_from("<I", image, 4 * i - 4)[0]
            if prev & 0x0FF00000 != 0x03000000 or (prev ^ w) & 0xF000:
                continue
            addr = 0xFFF80000 | ((prev >> 4) & 0xF000) | (prev & 0xFFF)
            if addr in uses:
                uses[addr].append(base + i * 4 - 4)
    assert uses[MMIO + 0x94] == [0x021EB018, 0x021EB290]
    assert all(len(uses[MMIO + i]) == 4 for i in PORTS)
    assert calls == {
        0x021EA8E4: [0x021EA224],
        0x021EAE14: [0x021EA510],
        0x021EAFA0: [0x021E94AC, 0x021EA570],
        0x021EB03C: [0x021EA84C],
    }
    return dict(
        scope=references.__doc__,
        aligned_literal_hits=0,
        movw={hex(k): list(map(hex, v)) for k, v in uses.items()},
        callers={hex(k): list(map(hex, v)) for k, v in calls.items()},
    )


class BeforeScale(Exception):
    """Stop after the worker posts the return, before scaling."""


class Ports(Loop):
    def __init__(self, fw, mode, *, short=False, selector=None):
        super().__init__(fw, mode, "no_irq" if selector is not None else "continuous")
        self.short = short
        self.selector = selector
        self.changes = []
        self.setup = []
        self.polls = []
        self.commits = []
        self.writes = []
        self.snapshot = None
        u = self.w.cpu
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.config, begin=CFG + 0x3A, end=CFG + 0x45)
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.store, begin=MMIO, end=MMIO + 0x97)
        u.hook_add(
            uc.UC_HOOK_MEM_READ, self.respond, begin=MMIO + 0x94, end=MMIO + 0x97
        )
        for pc in (
            0x021EA198,
            0x021EA314,
            0x021EAFA0,
            0x021EB02C,
            0x021EB034,
            0x021EA8C4,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.driver, begin=pc, end=pc)
        u.ctl_flush_tb()

    def config(self, u, op, addr, n, value, data):
        pc = self.w.read("pc")
        if 0x022B34F8 <= pc <= 0x022B3510:
            self.setup.append((addr - CFG, n, value, pc))

    def store(self, u, op, addr, n, value, data):
        w = self.w
        off = addr - MMIO
        assert off != 0x94
        if off in PORTS:
            self.writes.append((off, value, w.read("lr") - 4))
        elif off == 0:
            assert value == 0 and w.read("lr") == 0x021EA8B4
            self.commits.append(dict(after_starts=len(w.starts), command=0))

    def respond(self, u, op, addr, n, value, data):
        w = self.w
        assert n == 4 and w.read("pc") == 0x0005AFE0
        if w.read("lr") == 0x021EB29C:
            assert self.snapshot is not None
            w.put(addr, "I", self.snapshot)
            return
        assert w.read("lr") == 0x021EB02C
        index = len(self.polls[-1]["readback"])
        w.put(addr, "I", 0xFFFFFEEE | MASKS[index])

    def driver(self, u, pc, n, data):
        w = self.w
        if pc == 0x021EA198:
            assert self.setup == [
                (0x3A, 2, 0, 0x022B34F8),
                (0x3C, 1, 5, 0x022B3500),
                (0x3E, 2, 0, 0x022B3504),
                (0x40, 1, 5, 0x022B3508),
                (0x42, 2, 0, 0x022B350C),
                (0x44, 1, 5, 0x022B3510),
            ]
            assert w.get(CFG, "B") == w.get(DRIVER + 0x48, "B") == (4,)
            assert (
                w.get(CFG + 0x3A, "3I") == w.get(DRIVER + 0x82, "3I") == (0x50000,) * 3
            )
            assert w.read("r2") == 0
        elif pc == 0x021EA314:
            assert w.get(DRIVER + 0x48, "B") == (0,)
            self.addresses = w.get(DRIVER + 0x18, "5Q")
            assert self.addresses == (w.source, 0, 0, 0x2E6C5000, 0)
            if self.selector is not None:
                # Override only the type selection inside the submit routine.
                w.put(DRIVER + 0x48, "B", self.selector)
        elif pc == 0x021EAFA0:
            assert w.get(w.read("r0"), "3B") == (0, 0, 0)
            self.polls.append(
                dict(
                    caller=hex(w.read("lr") - 4),
                    starts=len(w.starts),
                    irq_count=self.order.count("irq"),
                    state=w.get(STATE, "B")[0],
                    readback=[],
                )
            )
        elif pc == 0x021EB02C:
            row = self.polls[-1]
            assert w.get(MMIO + 0x88, "3I") == ((0x50000 if row["starts"] else 0),) * 3
            assert w.read("r0") == 0xFFFFFEEE | MASKS[len(row["readback"])]
            assert not self.receipt
            row["readback"].append(hex(w.read("r0")))
        elif pc == 0x021EB034:
            assert len(self.polls[-1]["readback"]) == 8
        else:
            assert pc == 0x021EA8C4 and w.read("r0") == 1
            self.commits[-1]["readback"] = 1

    def visit(self, u, pc, n, data):
        super().visit(u, pc, n, data)
        if pc == 0x021E922C and self.short and self.order.count("irq") == 1:
            # Preserve the descriptor and first start, shortening all four
            # second-segment height arguments by the same multiple of four.
            heights = self.w.get(DRIVER + 0xDE, "4H")
            assert heights == ((1092 if self.mode == 0x5E else 1456),) * 4
            self.w.put(DRIVER + 0xDE, "4H", *(h - 4 for h in heights))
            self.changes = [heights[0], heights[0] - 4]
        if pc == 0x022B7FD8 and self.short:
            raise BeforeScale

    def audit(self):
        w, j = self.w, self.j
        manual = self.selector is not None
        try:
            f = self.step(1)
            assert not self.short
            if manual:
                assert f["blocked"] and not self.receipt and w.get(STATE, "B") == (2,)
                # No IRQ. Enter the cleanup routine from the host.
                # This does not resume the waiting task or synthesize a return.
                w.call(0x021EA534)
                assert w.read("r0") == 0 and w.get(STATE, "B") == (4,)
                assert not j.returns and not w.fired
            else:
                assert f["source"]["last_y"] == (2203 if self.mode == 0x5E else 2911)
        except BeforeScale:
            assert self.short and self.receipt == (0x158F, 0x26, 0x4F, bytes(4))
            assert j.take() == 0x158F
            self.order.append("return_taken")
        if not manual:
            assert w.fired == 1 and w.wait_log[-1]["posted"] == 16
            assert j.returns == [0] and state(j.m, 0) == (3, 0, 0)
            assert len(w.starts) == 2 and "isp_success" in self.order
            assert w.starts[1]["y"] == w.starts[0]["height"]
            assert (
                w.starts[1]["height"]
                == (1092 if self.mode == 0x5E else 1456) - 4 * self.short
            )
        assert [
            (r["caller"], r["starts"], r["irq_count"], r["state"]) for r in self.polls
        ] == [
            ("0x21e94ac", 0, 0, 0),
            ("0x21ea570", 1, 0, 2) if manual else ("0x21ea570", 2, 2, 3),
        ]
        assert [c["after_starts"] for c in self.commits] == (
            [0, 0, 1] if manual else [0, 0, 1, 2]
        )
        enable = CONTROL[self.selector or 0]
        assert w.get(DRIVER + 0x158, "3B") == enable
        expected = [
            (i, v + (b << 24))
            for v, gates in (
                (0, (0,) * 3),
                (0x50000, (0,) * 3),
                (0x50000, enable),
                (0x50000, (0,) * 3),
            )
            for i, b in zip(PORTS, gates)
        ]
        assert [(i, v) for i, v, _ in self.writes] == expected
        # Direct snapshot-helper call with only bit 4 set among mask bits.
        self.snapshot = 0x5A5A0010
        w.call(0x021EB03C, r0=STACK - 0x8000)
        assert w.read("pc") == STOP and w.get(STACK - 0x8000 + 0x94, "I") == (
            self.snapshot,
        )
        return dict(
            mode=hex(self.mode),
            host_selector=self.selector,
            host_cleanup=manual,
            host_shortened=self.changes,
            addresses=list(map(hex, self.addresses)),
            enable=enable,
            setup=[
                dict(offset=hex(i), size=n, value=v, pc=hex(pc))
                for i, n, v, pc in self.setup
            ],
            commands=[
                dict(mmio=hex(MMIO + i), value=hex(v), call=hex(pc))
                for i, v, pc in self.writes
            ],
            reads_2094=self.polls,
            handshakes_2000=self.commits,
            starts=w.starts,
            last_programmed_row=sum(s["height"] for s in w.starts) - 1,
            order=self.order,
            posted=w.wait_log[-1]["posted"],
            returned=j.returns,
            snapshot_94=hex(self.snapshot),
        )


def snapshot_trial(fw, mode, bit, pointer):
    """Enable only in worker RAM. Give four different post-cleanup readbacks."""
    q = Loop(fw, mode, "continuous")
    w = q.w
    u = w.cpu
    base = 0x78000000
    index = base + 0x1CD2E04
    dest = base + 0x1CD2BA4
    u.mem_map(base + 0x1CBD000, 0x130000)
    assert w.get(PROFILE + 0xA8, "B") == w.get(CTX + 0x3FD4, "I") == (0,)
    w.put(PROFILE + 0xA8, "B", bit)
    w.put(CTX + 0x3FD4, "I", base if pointer else 0)
    replies = (0, 1, 0x10, 0x100)
    data = []
    active = bool(bit and pointer)

    def inspect(cpu, pc, size, extra):
        i = prior
        assert w.get(STATE, "B") == (4,) and q.order[-1] == "callback"
        if pc == 0x022B7AA8:
            assert w.read("r0") == bit
            assert w.get(CTX + 0x3FD4, "I") == (base if pointer else 0,)
            assert w.get(index, "I") == (i,)
            events.append("flag")
        elif pc == 0x021EA824:
            assert active and i < 4
            assert w.read("lr") == 0x022B7B64
            assert w.read("r0") == dest + i * 0x98
            assert w.read("r1") == base + 0x1CC4D14 + i * 0x37A4
            assert w.read("r2") == base + 0x1CC83CC + i * 0x37A4
            events.append("snapshot")
        else:
            assert pc == 0x022B7DC0
            events.append("close")

    def read(cpu, op, addr, size, v, extra):
        if w.read("lr") == 0x021EB29C:
            assert events == ["flag", "snapshot"]
            w.put(addr, "I", replies[prior])
            events.append("2094")
        else:
            assert w.read("lr") == 0x021EB02C

    for pc in (0x022B7AA8, 0x021EA824, 0x022B7DC0):
        u.hook_add(uc.UC_HOOK_CODE, inspect, begin=pc, end=pc)
    u.hook_add(uc.UC_HOOK_MEM_READ, read, begin=MMIO + 0x94, end=MMIO + 0x97)
    u.ctl_flush_tb()
    for frame in range(1, 7 if active else 2):
        events = []
        prior = w.get(index, "I")[0]
        saved = bytes(u.mem_read(dest, 4 * 0x98))
        f = q.step(frame)
        after = w.get(index, "I")[0]
        assert after == (min(frame, 4) if active else 0)
        assert f["slot"] == q.j.returns[-1] == frame - 1
        row = dict(
            frame=frame,
            slot=f["slot"],
            index_before=prior,
            index_after=after,
            events=events,
        )
        if after > prior:
            assert events == ["flag", "snapshot", "2094", "close"]
            address = dest + prior * 0x98
            regs = w.get(address, "38I")
            src = regs[3] | (regs[4] << 32)
            y = (regs[7] >> 16) & 0x3FFF
            height = (regs[9] >> 16) & 0x3FFF
            assert regs[1] == 0 and regs[34:37] == (0x50000,) * 3
            assert regs[37] == replies[prior]
            assert hex(src) == f["source"]["first"] and regs[5] == 8192
            assert y == f["starts"][1]["y"] and height == f["starts"][1]["height"]
            row.update(
                dump_offset=hex(address - base),
                source=hex(src),
                pitch=regs[5],
                y=y,
                height=height,
                raw_2094=hex(regs[37]),
            )
        else:
            assert (
                events == ["flag", "close"]
                and bytes(u.mem_read(dest, 4 * 0x98)) == saved
            )
        data.append(row)
    return dict(mode=hex(mode), profile_a8=hex(bit), host_buffer=pointer, frames=data)


def replay(fw):
    result = dict(scope=__doc__, references=references(fw[0]), cases=[])
    for mode in (0x5E, 0xA1):
        start = len(result["cases"])
        for cfg in ({}, {"short": True}, *({"selector": n} for n in range(4))):
            result["cases"].append(Ports(fw, mode, **cfg).audit())
            gc.collect()
        normal, short = result["cases"][start : start + 2]
        for key in (
            "addresses",
            "commands",
            "reads_2094",
            "handshakes_2000",
            "returned",
            "posted",
        ):
            assert normal[key] == short[key]
        assert normal["order"][:-1] == short["order"]
        assert normal["last_programmed_row"] - short["last_programmed_row"] == 4
    result["snapshot_cases"] = []
    for mode in (0x5E, 0xA1):
        for bit, pointer in ((0x80, True), (0, True), (0x80, False)):
            result["snapshot_cases"].append(snapshot_trial(fw, mode, bit, pointer))
            gc.collect()
    return result


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable firmware assertions")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
