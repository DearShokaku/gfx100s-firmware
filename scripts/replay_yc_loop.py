"""GFX100S 2.13 RAW to YC to encoder callback and back to the same YC pool.

Use the 0x5E recorder and the class-3 A1 offline experiment. Three ARM instances
exchange events, descriptors and holders. Host supplies task scheduling, ISP
completion, VPU packets, JPEG services and nominal timestamps. Model
the YC lifetime only, without recycling job storage. No hardware or pixel timing.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn
from replay_worker_returns import STACK
from replay_encoder_completion import MAIN, STATS, CALLBACK
from outer_rows import OUTER, marker_words, VIEW_X
from ready_pool import layout, PREFIX
from replay_class_card import Bridge, MovieCard, PREVIOUS
from replay_class_map import G4
from replay_encoder_pool import RELEASE
from replay_isp_card import Card, CTX
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import register, POOL_PITCH, UHD, TARGET
from replay_ready_movie import CTX as RECEIVER, FP, trial
from replay_yc_queue import Queue, JOBS
from yc_wait import YcWaitMixin
from yc_trace import verify

TRANSFER = 0x77000000
COUNTERS = 0x78000000
LIMITS = COUNTERS + 0x20000


class Codec(Queue):
    first_serial = 0

    def __init__(self, segments, frames, codec, fields, regions, worker, pressure):
        super().__init__(segments, frames, codec, fields[1])
        assert tuple(addr for addr, span in self.regions) == regions
        self.configure(*fields[:3])
        self.worker = worker
        self.pressure = pressure
        self.active = {}
        self.entries = []
        self.release_order = []
        self.completions = []
        self.replies = []
        self.timeline_yc = []
        self.displayed = []
        self.cpu.hook_add(
            unicorn.UC_HOOK_CODE, self.observe_display, begin=0x0232E728, end=0x0232E728
        )
        self.reports = {}
        self.hdmi = {}
        self.cpu.mem_map(COUNTERS, 0x30000)
        # The success branch checks an aligned compressed length against
        # two budgets. Provide ample room; do not emulate file writes.
        self.put(LIMITS + 0xA0, "I", 0x10000)
        self.put(LIMITS + 0xE8, "I", 0x50)
        self.put(COUNTERS + 0x123B8, "Q", 0x100000)
        self.put(0x02FDCFC8, "2I", 0xFFFFFFFF, 0xFFFFFFFF)
        self.call(0x0232F518, 0x0232F5F4, r4=MAIN - 8, r7=MAIN)
        assert self.get(MAIN + 0xAF8, "B") == (0x1C,)
        self.call(0x0232F110)
        assert self.get(0x02FDCFD8, "I") == (11,)
        # Timer, lock/unlock and three JPEG services.
        for pc in (
            0x01296C04,
            0x012B8F14,
            0x012B8F60,
            0x0233C1EC,
            0x0233C3A0,
            0x0233C470,
        ):
            self.simple[pc] = 0
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.hook, begin=pc, end=pc)

    def observe_display(self, cpu, pc, size, data):
        assert self.read("lr") == 0x025207A8 and self.read("r0") == 0
        self.displayed.append(self.read("r1"))

    def mark(self, event, i):
        p = self.entries[i]
        self.timeline_yc.append((event, i + 1, p["yc_index"], p["address"]))

    def provide(self, i):
        f = self.frames[i]
        ctx = self.create_job(i, f)
        assert self.get(ctx + 0x7A04, "I") == (f["returned"],)
        self.cpu.mem_write(ctx + 0x128, bytes.fromhex(f["encoder_descriptor_hex"]))
        self.cpu.mem_write(ctx + 0x7900, bytes.fromhex(f["encoder_pool_holder_hex"]))
        slot, kind = self.get(ctx + 0x7900, "HB")
        addr = self.get(ctx + 0x7910, "Q")[0]
        assert kind == 0x1C and 1 <= slot <= len(self.regions)
        assert (
            self.get(ctx + 0x130, "Q") == (addr,) and addr == self.regions[slot - 1][0]
        )
        self.put(ctx + 0x7674, "2I", COUNTERS, LIMITS)
        self.call(0x02330F24, r0=ctx)
        assert self.read("r0") == 1
        self.call(0x02330448, r0=ctx)
        assert self.get(ctx + 0x7A0C, "I") == (i,)
        assert slot not in self.active
        self.active[slot] = i
        assert self.worker._yc_slots() == set(self.active)
        return ctx, addr

    def hook(self, cpu, pc, size, data):
        # The temporary JPEG resource is outside the YC allocator.
        if pc == RELEASE and self.read("lr") == 0x02337F0C:
            assert self.read("r0") == COUNTERS + 0x12320
            cpu.reg_write(self.reg("r0"), 1)
            cpu.reg_write(self.reg("pc"), self.read("lr"))
            return
        if pc == RELEASE:
            holder = self.read("r0")
            assert self.read("lr") == 0x02332E24
            slot, kind = self.get(holder, "HB")
            i = self.active[slot]
            assert kind == 0x1C and holder == JOBS[i] + 0x7900
            payload = bytes(cpu.mem_read(holder, 64))
            assert payload.hex() == self.frames[i]["encoder_pool_holder_hex"]
            assert self.mask(i) == 0x61
            # The job CPU hands the complete return record to the original allocator.
            w = self.worker
            w.cpu.mem_write(TRANSFER, payload)
            released = w.release_yc(TRANSFER)
            assert released == slot
            cpu.mem_write(holder, bytes(w.cpu.mem_read(TRANSFER, 64)))
            self.active.pop(slot)
            assert w._yc_slots() == set(self.active)
            self.timeline_yc.append(
                ("release", i + 1, slot, hex(struct.unpack_from("<Q", payload, 16)[0]))
            )
            self.release_order.append(i + 1)
            self.entries[i].update(
                released_during=w.number, held_after_release=len(self.active)
            )
            cpu.reg_write(self.reg("r0"), 1)
            cpu.reg_write(self.reg("pc"), self.read("lr"))
            return
        super().hook(cpu, pc, size, data)

    def mask(self, i):
        return self.get(0x02FDB768 + i * 0x68, "I")[0]

    def finish(self, message, ctx, ok):
        result = super().finish(message, ctx, ok)
        (report,) = self.outgoing
        assert report[:3] == (0x1273, 0x29, 0x20)
        self.reports[ctx] = report
        return result

    def receive(self, msg):
        code, _, dst, payload = msg
        assert dst == 0x20 and len(payload) <= 48
        self.task = dst
        self.outgoing.clear()
        # The outer RTOS receiver supplies a state-2 message envelope.
        self.put(0x02A449FC, "B", 2)
        self.cpu.mem_write(STACK, bytes(8) + payload)
        self.call(0x02342CD4, 0x02345B18, r0=1, r1=0, r2=code, r3=0)

    def thumbnail(self, i):
        ctx = JOBS[i]
        self.task = 0x20
        self.outgoing.clear()
        self.call(0x02343D8C, 0x02343DA4, r5=ctx)
        if i == 0:
            (thumb,) = self.outgoing
            assert thumb[:3] == (0x12AB, 0x20, 0x2A)
            job, _, cb = struct.unpack_from("<3I", thumb[3])
            assert (job, cb) == (ctx, 0x0232E4FC) and self.mask(i) == 0
            assert self.get(STATS + 0xAE8, "I") == (1,)
            (reply,) = self.dispatch(thumb)
            assert reply[:3] == (0x1274, 0x2A, 0x20)
            self.receive(reply)
        assert not self.outgoing and self.get(STATS + 0xAE8, "I") == (0,)
        self.mark("thumbnail" if i == 0 else "skip", i)
        self.check_mask(i, 0x20)

    def display(self, i):
        self.task = 0x20
        self.outgoing.clear()
        ctx = JOBS[i]
        self.put(STACK, "I", ctx)
        self.call(0x02332B38, r0=0x1271, r1=0, r2=0, r3=0)
        (request,) = self.outgoing
        assert request[:3] == (0x12A1, 0x20, 0x28)
        job, _, _, addr, cb = struct.unpack_from("<5I", request[3])
        assert (job, addr, cb) == (ctx, ctx + 0x128, 0x0232E728)
        (reply,) = self.dispatch(request)
        assert reply[:3] == (0x1276, 0x28, 0x20)
        assert struct.unpack_from("<I", reply[3])[0] == ctx
        self.hdmi[i] = reply

    def return_display(self, i):
        prior = self.mask(i)
        assert prior in (0x20, 0x21)
        reply = self.hdmi.pop(i)
        self.mark("display", i)
        self.receive(reply)
        self.check_mask(i, prior | 0x40)

    def check_mask(self, i, value):
        self.entries[i]["masks"].append(hex(value))
        assert self.mask(i) == (0 if value == 0x61 else value)
        assert (i + 1 in self.release_order) == (value == 0x61)

    def complete(self, number, expected):
        done = self.reply(number - 1, 0x7D6)
        assert done == expected
        self.replies.append(
            dict(frame=number, during=self.worker.number, callbacks=done)
        )
        for n in done:
            i = n - 1
            assert n == len(self.completions) + 1
            self.completions.append(n)
            ctx = JOBS[i]
            prior = self.mask(i)
            assert prior in (0x20, 0x60)
            assert self.state()[i % 4] == (0, 0)
            self.entries[i]["callback_during"] = self.worker.number
            self.mark("encode", i)
            self.receive(self.reports.pop(ctx))
            (sent,) = self.outgoing
            assert sent[:3] == (0x12AC, 0x20, 0x2B)
            assert struct.unpack_from("<3I", sent[3])[::2] == (ctx, 0x0232E554)
            self.check_mask(i, prior | 1)

    def accept(self):
        n = self.worker.number
        i = n - 1
        self.now_ms = i * 1001 * 1000 // 24000
        packet = self.submit(i)
        assert packet["accepted"] and packet["ring_slot"] == i % 4
        f = self.frames[i]
        desc = f["encoder_surface"]
        assert packet["address"] == desc["address"]
        assert (desc["row_bytes"], desc["rows"], desc["pitch"]) == (
            self.width * 2,
            self.height,
            POOL_PITCH,
        )
        cmd = self.submit_records[JOBS[i]]
        end = self.translate(
            cmd[7] + (self.height // 2 - 1) * cmd[13] + 4 * self.width - 1
        )
        assert (
            end
            == int(packet["address"], 16)
            + (self.height - 2) * POOL_PITCH
            + self.width * 4
            - 1
        )
        packet.update(
            job=hex(JOBS[i]),
            movie_index=self.get(JOBS[i] + 0x7A0C, "I")[0],
            raw_slot=f["returned"],
            raw=f["source"]["address"],
            vpu=hex(cmd[7]),
            last_pair_end=hex(end),
            held_at_submit=len(self.active),
            masks=[],
        )
        self.entries.append(packet)
        self.mark("submit", i)
        early = self.reply(i, 0x7D5)
        assert early == [] and self.state()[i % 4] == (1, 1)
        assert self.mask(i) == 0
        self.thumbnail(i)
        self.display(i)
        if not self.pressure or n > 21:
            self.return_display(i)
        # Delaying 4 or 22 has no effect on input replies. Output replies
        # are supplied only after the following job enters the ring, if it can.
        if n in (4, 22):
            return
        if n == 5 or (n == 23 and not self.pressure):
            self.complete(n, [])
            assert self.state()[i % 4] == (1, 2) and self.state()[(i - 1) % 4] == (1, 1)
            self.complete(n - 1, [n - 1, n])
        else:
            self.complete(n, [n])
        if self.pressure and n == 23:
            assert len(self.active) == 21
            for k in range(21):
                self.return_display(k)


class Connected(YcWaitMixin):
    def connect(self, segments, profile, codec, target, pressure):
        self.cpu.mem_map(TRANSFER, 4096)
        self.session = register(segments, profile, codec, target, POOL_PITCH)
        self.encoder = None
        self.setup = (segments, codec, pressure)

    def expected_yc(self):
        return 1 + (len(self.encoder.active) if self.encoder else 0)

    def on_yc_wait(self):
        enc = self.encoder
        assert enc.pressure and self.number == 23 and len(enc.active) == 22
        assert enc.completions == list(range(1, 22)) and not enc.release_order
        assert enc.mask(21) == 0x60 and enc.state()[1] == (1, 1)
        enc.now_ms = 22 * 1001 * 1000 // 24000
        enc.timeline_yc.append(("wait", self.number, None, None))
        enc.complete(22, [22])

    def encode(self):
        if self.encoder is None:
            segments, codec, pressure = self.setup
            self.encoder = Codec(
                segments, self.frames, codec, *self.session, self, pressure
            )
        self.encoder.accept()


class FullHeight(Connected, MovieCard):
    pass


class Stock(Connected, Card):
    def __init__(self, segments, profile, geom):
        super().__init__(
            segments, profile, (None, geom, 4), False, None, map_slots=False
        )
        self.cpu.mem_map(PREVIOUS, 0x10000)
        self.regions = []
        self.frames = []

    def hook(self, cpu, pc, n, data):
        # The temporary JPEG resource is outside the YC allocator.
        if pc == RELEASE and self.get(self.read("r0") + 2, "B") == (0x1B,):
            assert self.read("r0") == PREVIOUS + 0x7880
            assert self.read("lr") == 0x023393C0 and not self.released
            self.released = True
            return
        super().hook(cpu, pc, n, data)

    def dispatch(self, msg):
        replies = super().dispatch(msg)
        self.receipts.extend(m for m in replies if m[0] == 0x158F)
        return replies

    def step(self, desc, result):
        slot = result["slot"]
        base, src, physical = struct.unpack_from("<IQQ", desc, 4)
        assert src == int(result["address"], 16) and physical == int(
            result["region"], 16
        )
        assert slot == len(self.frames) % 10
        assert base == (
            physical if physical < 2**32 else 0xD3000000 + physical - 0x101000000
        )
        if len(self.regions) < 10:
            assert all(abs(base - r) >= self.capacity for r in self.regions)
            self.map_slot(base)
            self.regions.append(base)
        assert self.regions[slot] == base
        self.receipts = []
        self.released = False
        if self.frames:
            self.cpu.mem_write(PREVIOUS, bytes(self.cpu.mem_read(CTX, 0xC960)))
            self.put(CTX + 0xC954, "I", PREVIOUS)
        frame, details = self.audit_slot(
            desc, len(self.frames) + 1, slot, base, physical
        )
        assert self.released == bool(self.frames)
        assert details["meta"]["fields"] == (4, 0x5E, 12)
        assert result["isp"] == [1112, 1092]
        assert len(self._yc_slots()) == self.expected_yc()
        self.frames.append(frame)
        (receipt,) = self.receipts
        return receipt


class Recorder(Bridge):
    worker_type = FullHeight

    def __init__(self, segments, profile, mode, codec, pressure):
        self.stock = mode == 0x5E
        self.codec, self.pressure = codec, pressure
        super().__init__(
            segments, profile, None if self.stock else layout(OUTER, PREFIX), True, True
        )

    def install(self, cpu):
        if self.stock:
            cpu.mem_map(0x0399B000, 4096)
            self.worker = Stock(
                self.segments, self.profile, bytes(cpu.mem_read(G4, 0x120))
            )
        else:
            super().install(cpu)
        self.worker.connect(
            self.segments,
            self.profile,
            self.codec,
            UHD if self.stock else TARGET,
            self.pressure,
        )

    def process(self, u, run, put, get, ev, fp, result):
        if self.stock:
            put(FP + 8, "I", ev + 0xBC)
            run(0x02314F24, 0x02314F64, R4=RECEIVER, R6=RECEIVER + 0x4000, R11=FP)
            put(RECEIVER + 0x8DA, "B", 2)
            run(0x0232E104, 0x0232E1A0, R4=RECEIVER, R6=0, R8=1, R11=fp, SP=fp - 0x100)
            receipt = self.worker.step(bytes(u.mem_read(RECEIVER + 0x38, 48)), result)
        else:
            receipt = super().process(u, run, put, get, ev, fp, result)
        self.worker.frames[-1]["capture_event"] = bytes(u.mem_read(ev, 48))
        if not self.stock:
            job = result["job"]
            offset = int(job["bottom_start"], 16) - int(result["region"], 16)
            result["tag_pair"] = self.worker.get(self.worker.base + offset, "2H")
        self.worker.encode()
        return receipt


def exercise(segments, profile, mode, codec, pressure):
    recorder = Recorder(segments, profile, mode, codec, pressure)
    options = (
        dict(rotations=3)
        if recorder.stock
        else dict(
            kind=3,
            nibble=6,
            plane=(0, 16, 28, 3968, 0, 0, OUTER, 3882),
            proposal=recorder.plan,
            limit_events=True,
            rotations=5,
        )
    )
    output = trial(segments, profile, mode, cycle=True, consumer=recorder, **options)
    w = recorder.worker
    m = w.encoder
    assert len(w.frames) == len(output["events"]) == 30
    assert all(e["returned"] == "0x158f" for e in output["events"])
    assert not m.active and not w._yc_slots() and not m.hdmi and not m.reports
    assert m.get(MAIN + 0xFCC, "I") == (0,)
    assert m.state() == [(0, 0)] * 4 and m.completions == list(range(1, 31))
    assert len(w.yc_waits) == int(pressure)
    assert len(m.callback_path) == 30 and all(
        c["handler"] == hex(CALLBACK[codec]) and c["status"] == 0
        for c in m.callback_path
    )
    assert m.displayed == list(JOBS[:30])
    peak, order = verify(m.timeline_yc, [hex(a) for a, span in m.regions])
    assert peak == (22 if pressure else 2) and order == m.release_order
    assert sorted(m.release_order) == m.completions
    assert len(set(p["yc_index"] for p in m.entries)) == 22
    for e, p in zip(output["events"], m.entries):
        event = w.frames[p["frame"] - 1]["capture_event"]
        assert struct.unpack_from("<I", event)[0] == e["slot"] == p["raw_slot"]
        assert hex(struct.unpack_from("<Q", event, 8)[0]) == e["address"]
        p["capture_start"] = e["address"]
        assert int(p["raw"], 16) - int(e["address"], 16) == (
            0 if recorder.stock else 44 * 8192 + 32
        )
        if not recorder.stock:
            assert e["job"]["raw_match"] == 2912
            p["bottom_tag"] = e["tag_pair"]
            assert p["bottom_tag"] == marker_words(p["frame"], OUTER - 1, VIEW_X)
    return dict(
        mode=hex(mode),
        codec=codec,
        pressure=pressure,
        target=[m.width, m.height],
        input_pitch=POOL_PITCH,
        row_pair_pitch=m.stride_units * 4,
        raw_returns=len(w.frames),
        waits=w.yc_waits,
        peak_held=peak,
        regions=[hex(a) for a, span in m.regions],
        operations=m.timeline_yc,
        callback=hex(CALLBACK[codec]),
        release_order=m.release_order,
        replies=m.replies,
        frames=m.entries,
        remaining_yc=len(w._yc_slots()),
    )


def replay(segments, profile):
    cases = []
    for mode in (0x5E, 0xA1):
        for codec in ("AVC", "HEVC"):
            for pressure in (False, True):
                case = exercise(segments, profile, mode, codec, pressure)
                rows = case["frames"]
                assert [r["yc_index"] for r in rows[:22]] == list(range(1, 23))
                assert rows[22]["yc_index"] == (22 if pressure else 1)
                assert rows[22]["address"] == rows[21 if pressure else 0]["address"]
                assert [
                    r["frame"] for r in rows if r["released_during"] > r["frame"]
                ] == (list(range(1, 23)) if pressure else [4, 22])
                cases.append(case)
                gc.collect()
    return dict(
        scope=__doc__,
        schedule="30 frames at nominal 24000/1001. Reply 5 before 4. Delay 22 until 23. Under pressure hold display receipts 1..21 until 23 has finished.",
        operations="Event, 1-based frame, 1-based YC slot, address. submit when bound. skip means no JPEG required. display is delivery to recorder. release is native allocator return.",
        cases=cases,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
