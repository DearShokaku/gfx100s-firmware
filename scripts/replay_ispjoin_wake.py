"""Compare stock 5E and controlled class-3 A1 through consumption of the first 158F.

Vary the two post-wake cleanup registers before giving ready values. Replace IRQ2 in
one negative control with a HOST call posting 0x20 to task 0x24. No natural
source of that post is assumed. This tests a software wait and dispatch path.
Device timing and pixel transfers are outside this model. The card models
provide synthetic inputs, service stubs and RTOS scheduling boundaries.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn

from ispjoin_wait import NativeWait, TASK, WAIT, Waiting, CALLBACK, COUNTER
from replay_isp_card import MMIO
from ispjoin_bridge import Capture
from ispjoin_checks import verify_source
from ispjoin_stock import StockWorker
from replay_class_card import MovieCard
from replay_ispjoin_loop import capture
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile


def immediate_posts(segments):
    """Unconditional A32 BL, unrotated MOV R1 with bit 5 in either preceding instruction.

    The main count excludes indirect calls, computed masks and other
    encodings. Audit a second direct API separately. Record the task fields
    so the worker can check their values at the wait.
    """
    fields, both, other = {}, {}, {}
    callbacks = set()
    calls = 0
    routes = {0x51780: [], 0x4F040: [], 0x012B809C: [], 0x01209474: []}
    for base, data in segments.items():
        for i, (insn,) in enumerate(struct.iter_unpack("<I", data)):
            if (insn >> 25) & 7 != 5 or insn >> 28 == 15:
                continue
            pc = base + 4 * i
            target_pc = pc + 8 + 4 * ((insn & 0x7FFFFF) - (insn & 0x800000))
            if target_pc in routes:
                assert insn >> 24 == 0xEB
                routes[target_pc].append(pc)
                continue
            if target_pc != 0x012B65AC:
                continue
            assert insn >> 24 == 0xEB
            calls += 1
            prev, mov = struct.unpack_from("<II", data, 4 * i - 8)
            if pc in range(0x022B6C60, 0x022B710D, 0x34):
                assert mov == 0xE3A01010
                callbacks.add(pc)
            if prev & 0x0FFFFF20 == 0x03A01020:
                # One instruction separates MOV R1 and BL. Decode the
                # destination operand of that intervening R0 instruction.
                assert prev == 0xE3A01020
                if mov & 0xFFFFFF00 == 0xE3A00000:
                    target = "immediate " + hex(mov & 0xFF)
                    assert mov & 0xFF != TASK
                elif mov == 0xE5D30000:
                    assert struct.unpack_from("<II", data, 4 * i - 16) == (
                        0xE30C3868,
                        0xE3403354,
                    )
                    target = "byte 0x354c868"
                elif mov == 0xE5D400FC:
                    assert pc == 0x01242264 and struct.unpack_from(
                        "<II", data, 4 * i - 24
                    ) == (0xE3084F68, 0xE34041CA)
                    target = "byte 0x1ca9064"
                else:
                    assert pc == 0x0124D880 and mov == 0xE1A00002
                    assert struct.unpack_from("<3I", data, 4 * i - 56) == (
                        0xE3043048,
                        0xE340318A,
                        0xE5932008,
                    )
                    target = "word 0x18a4050 via R2"
                other.setdefault(target, []).append(hex(pc))
            if mov & 0x0FFFFF20 != 0x03A01020:
                continue
            assert mov in (0x13A01020, 0xE3A01020, 0x13A01030)
            conditional = mov >> 28 == 1
            lo, hi, load = struct.unpack_from(
                "<3I", data, 4 * i - (20 if conditional else 16)
            )
            if conditional:
                assert prev == 0x03A01010
            assert lo & 0xFFF0F000 == 0xE3003000
            assert hi & 0xFFF0F000 == 0xE3403000
            assert load & 0xFFFFF000 == 0xE5D30000
            addr = ((hi >> 4 & 0xF000 | hi & 0xFFF) << 16) | (
                lo >> 4 & 0xF000 | lo & 0xFFF
            )
            records = both if mov == 0x13A01030 else fields
            records.setdefault(addr + (load & 0xFFF), []).append(hex(pc))
    assert len(callbacks) == 24 and sum(map(len, fields.values())) == 11
    assert len(fields) == 5 and 0x039A6EAB not in fields
    assert calls == 280 and sum(map(len, other.values())) == 14
    assert list(both) == [0x02C46C10] and len(both[0x02C46C10]) == 5
    # The other two kernel callers belong to a second event API. For its
    # forwarding wrapper, check the MOV supplying R1 at each direct call.
    assert routes[0x51780] == [0x012B65D0, 0x012B80C0]
    assert routes[0x4F040] == [0x012B65F0, 0x012B80E0]
    assert routes[0x012B809C] == [0x011F444C, 0x0120947C]

    def word(pc):
        return struct.unpack_from("<I", segments[0x01021000], pc - 0x01021000)[0]

    assert (word(0x011F4430), word(0x011F4434)) == (0x03A01001, 0x13A01010)
    masks = {}
    via_r4 = {0x01204954: 0x0120492C, 0x01204D1C: 0x01204CE8, 0x01204F78: 0x01204F44}
    for pc in routes[0x01209474]:
        mov = word(pc - 8)
        if mov == 0xE1A01004:
            assert word(via_r4[pc]) == 0xE3A04001
            mask = 1
        else:
            if mov == 0xE3403187:
                mov = word(pc - 20)
            assert mov in (0xE3A01001, 0xE3A01002, 0xE3A01004, 0xE3A01008)
            mask = mov & 0xFF
        masks[hex(pc)] = hex(mask)
    assert len(masks) == 15
    alternate = dict(
        direct_branches={hex(k): list(map(hex, v)) for k, v in routes.items()},
        masks_011f444c=["0x1", "0x10"],
        local_movs_01209474=masks,
    )
    return fields, both, other, calls, alternate


class Collected(Exception):
    """Stop the worker before encoder submission, then drain the capture FIFO."""


class Probe(NativeWait):
    isp_result = None
    status_bit = None

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.gates = []
        self.cpu.hook_add(
            unicorn.UC_HOOK_CODE, self.result_probe, begin=0x022B7DF0, end=0x022B7DF8
        )

    def status(self, cpu, op, address, size, value, data):
        if (
            address not in (MMIO, MMIO + 0x94)
            or not self.wait_log
            or not self.wait_log[-1]["resumed"]
            or self.isp_result is not None
        ):
            return super().status(cpu, op, address, size, value, data)
        # Drop each ready bit in turn, then present all three on a single read.
        # A second poll follows callback removal. Keep bit 0 low temporarily.
        seq = [(0x94, v, 0x021EB02C) for v in (0x110, 0x101, 0x011, 0x111)]
        seq += [(0, v, 0x021EA8C4) for v in (0, 0, 1)]
        offset, response, caller = seq[len(self.gates)]
        assert address == MMIO + offset and self.read("lr") == caller
        assert self.current_message == 0x129B and not self.receipts
        callback = self.get(CALLBACK, "I")[0]
        assert callback == (0x022B6CD0 if self.host_post_20 and offset else 0)
        assert self.get(COUNTER, "I")[0] == int(self.host_post_20)
        self.gates.append(
            dict(
                offset=hex(offset),
                value=hex(response),
                callback=hex(callback),
                counter=self.get(COUNTER, "I")[0],
                caller=hex(caller),
            )
        )
        self.put(address, "I", response)

    def result_probe(self, u, pc, n, data):
        if pc == 0x022B7DF0:
            assert self.read("r6") == self.wait_log[-1]["posted"]
        elif pc == 0x022B7DF8:
            self.status_bit = self.read("r5")
            assert self.status_bit == ((self.read("r6") ^ 0x20) >> 5) & 1

    def device(self, u, pc, n, data):
        if pc == WAIT and self.current_message == 0x129B:
            assert self.get(0x039A6EAB, "B") == (TASK,)
            self.tasks = {hex(k): self.get(k, "B")[0] for k in self.fields}
            self.task_word = self.get(0x018A4050, "I")[0]
        elif pc == 0x0229C960:
            # Observe the real register. Card's normal success assertion
            # would stop before dispatch on the counterfactual zero result.
            self.isp_result = self.read("r0")
            if self.host_post_20:
                assert self.isp_result == 0
                return
        return super().device(u, pc, n, data)

    def dispatch(self, msg):
        replies = super().dispatch(msg)
        if msg[0] == 0x129D:
            assert [x[0] for x in replies] == [0x158F]
            raise Collected
        return replies


class MovieProbe(MovieCard, Probe):
    pass


class StockProbe(StockWorker, Probe):
    pass


def run(segments, profile, fields, stock, limit, inject):
    mode = 0x5E if stock else 0xA1
    j = Capture((segments, profile), mode)
    capture(j)
    args = j.receive()
    assert args[4] == 0 and not j.depth()
    if stock:
        worker = StockProbe(segments, profile)
    else:
        worker = MovieProbe(segments, profile, j.geom, j.plan, False, True)
    worker.irq_limit, worker.host_post_20, worker.fields = limit, inject, fields
    receipts = []

    def sent(u, pc, size, data):
        receipts.append(j.enqueue_return(worker))

    worker.cpu.hook_add(unicorn.UC_HOOK_CODE, sent, begin=0x024B8C2C, end=0x024B8C2C)
    worker.cpu.ctl_flush_tb()
    try:
        worker.step(*args)
    except Collected:
        assert limit == 2 and j.pending() == 1
        assert receipts == [(0x158F, 0x26, 0x4F, bytes(4))]
        assert state(j.m, 0) == (3, 16, 1)
        assert j.take() == 0x158F and j.returns == [0]
        assert state(j.m, 0) == (3, 0, 0)
    except Waiting:
        assert limit == 1 and not receipts and not j.pending() and not j.returns
        assert state(j.m, 0) == (3, 16, 1)
    else:
        raise AssertionError("Unexpectedly completed full replay")
    source = verify_source(mode, j.recorder[0], args[0], worker.starts)
    (row,) = worker.wait_log
    assert not j.pending() and not j.depth()
    assert len(row["irqs"]) == limit - int(inject)
    assert worker.fired == int(limit == 2 and not inject)
    assert len(worker.starts) == 2
    assert len(worker.gates) == (7 if limit == 2 else 0)
    sends = [d for d in worker.timeline if d["event"] == "send"]
    ids = [d["msg"] for d in sends]
    assert ids == ["0x129a", "0x129b"] + (
        ["0x129c", "0x129d", "0x158f"] if limit == 2 else []
    )
    if limit == 2:
        assert worker.isp_result == int(not inject)
        assert worker.isp_result == worker.status_bit
        assert sends[-1] == dict(
            event="send",
            pc="0x24b8c2c",
            from_task="0x26",
            to_task="0x4f",
            msg="0x158f",
            slot=0,
        )
    else:
        assert worker.isp_result is None and worker.status_bit is None
    return dict(
        wait=row,
        task_bytes_at_wait=worker.tasks,
        task_word_018a4050_at_wait=worker.task_word,
        callback_count=worker.fired,
        r5_after_ubfx=worker.status_bit,
        isp_return=worker.isp_result,
        starts=worker.starts,
        messages=ids,
        source=source,
        cleanup_reads=worker.gates,
        slot_after=state(j.m, 0),
        returned=j.returns,
    )


def replay(segments, profile):
    fields, both, other, calls, alternate = immediate_posts(segments)
    observe = (*fields, *both, 0x0354C868, 0x01CA9064)
    result = dict(
        scope=__doc__,
        direct_mov20_bl_by_task_byte={hex(k): v for k, v in fields.items()},
        direct_mov30_bl_by_task_byte={hex(k): v for k, v in both.items()},
        mov20_then_load_r0_bl=other,
        direct_bl_count=calls,
        isp_callbacks_with_mov10=24,
        scan_limits=immediate_posts.__doc__,
        alternate_api=alternate,
    )
    for name, stock in (("stock_5E", True), ("controlled_A1", False)):
        result[name] = {}
        for case, limit, inject in (
            ("two_irqs", 2, False),
            ("first_irq_only", 1, False),
            ("first_irq_then_host_20", 2, True),
        ):
            result[name][case] = run(segments, profile, observe, stock, limit, inject)
            gc.collect()
    return result


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
