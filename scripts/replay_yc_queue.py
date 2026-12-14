"""Exercise the GFX100S 2.13 host encoder queue under synthetic VPU reply schedules.

The native 0x126E receiver allocates job records backed by supplied RAM. Skip
image processing and give each job one distinct registered YC descriptor, using
the 0x5E layout or a controlled 2880x2160 session with the same pitch. VPU
responses, RTOS dispatch order and session setup are supplied. The test stops
at recorder messages 0x1273. It neither releases the YC pool nor tests physical
reads, bitstream content, live camera scheduling or recovery from an error.
"""

import argparse
import json
import struct
from pathlib import Path

import unicorn

from replay_encoder_completion import (
    CALLBACK,
    INPUT_FIFO,
    INPUT_SEND,
    OUTPUT_FIFO,
    RING,
    STATS,
    STATUS_FIFO,
    WRITE_IDX,
    Completion,
)
from replay_encoder_surfaces import exercise as read_surfaces
from replay_movie_events import read_segments_and_profile
from replay_worker_returns import EVENTS, STACK

JOBS = tuple(0x75000000 + i * 0x10000 for i in range(60))
RESULTS = (0x01204C7C, 0x01202160, 0x0233D828, 0x02339D64)


class Queue(Completion):
    first_serial = 1

    def __init__(self, segments, frames, codec, width):
        super().__init__(segments, frames, codec)
        self.cpu.mem_map(JOBS[0], len(JOBS) * 0x10000)
        self.contexts.update(JOBS)
        if width != self.width:
            self.configure(self.height, width, self.stride_units)
        self.results = {}
        for pc in RESULTS:
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, cpu, pc, size, data):
        self.results[hex(pc)] = self.read("r0")

    def hook(self, cpu, pc, size, data):
        # Supply disjoint job blocks for the native 60-entry table.
        if pc == 0x02294CDC and self.read("r0") == 0:
            p = self.read("r3")
            index, offset = divmod(p - 0x02FDB778, 0x68)
            assert offset == 0 and 0 <= index < len(JOBS)
            self.put(p, "H", 1)
            self.put(p + 0x10, "Q", JOBS[index])
            cpu.reg_write(self.reg("r0"), 1)
            cpu.reg_write(self.reg("pc"), self.read("lr"))
            return
        super().hook(cpu, pc, size, data)

    def state(self):
        return [self.get(RING + 0x90 * i, "2I") for i in range(4)]

    def create_job(self, i, frame):
        self.task = 0x20
        self.outgoing.clear()
        event = EVENTS + 0x1000
        if "capture_event" in frame:
            self.cpu.mem_write(event, frame["capture_event"])
        else:
            self.put(event, "I", frame["returned"])
            self.put(event + 8, "Q", int(frame["source"]["address"], 16))
        self.put(STACK, "I", event)
        self.call(0x02343380, 0x02343388, r0=0x126E, r1=0, r2=0, r3=0)
        (msg,) = self.outgoing
        (ctx,) = struct.unpack_from("<I", msg[3])
        assert msg[0] == 0x1298 and ctx == JOBS[i]
        assert self.get(ctx + 0xC8E8, "I") == (i + 1,)
        self.put(ctx + 0x7670, "I", STATS)
        self.put(ctx + 0x8E2, "B", 1)
        return ctx

    def provide(self, i):
        frame = self.frames[i % len(self.frames)]
        ctx = self.create_job(i, frame)
        self.put(ctx + 0x7A0C, "I", i + self.first_serial)
        addr = self.regions[i][0]
        self.cpu.mem_write(ctx + 0x128, bytes.fromhex(frame["encoder_descriptor_hex"]))
        self.put(ctx + 0x130, "2Q", addr, addr)
        self.put(ctx + 0x148, "2I", self.width * 2, self.height)
        self.cpu.mem_write(
            ctx + 0x7900, bytes.fromhex(frame["encoder_pool_holder_hex"])
        )
        self.put(ctx + 0x7900, "H", i + 1)
        self.cpu.mem_write(ctx + 0x7908, bytes(self.cpu.mem_read(ctx + 0x128, 48)))
        return ctx, addr

    def submit(self, i):
        ctx, addr = self.provide(i)
        before = bytes(self.cpu.mem_read(RING, 0x90 * 4))
        (start,) = self.get(WRITE_IDX + 2, "H")
        self.results = {}
        self.outgoing.clear()
        self.call(0x02330CFC, r0=ctx)
        (msg,) = self.outgoing
        assert msg[0] == 0x12A4
        response = self.dispatch(msg)
        if response:
            (failure,) = response
            assert failure[:3] == (0x1273, 0x29, 0x20)
            assert struct.unpack_from("<4I", failure[3]) == (ctx, i + 1, 0, 0x700F7)
            assert list(self.results.values()) == [1, 0xFFFFFFFE, 0xFFFFFF01, 1]
            assert before == self.cpu.mem_read(RING, 0x90 * 4)
            self.call(0x01203754)
            assert self.get(WRITE_IDX + 2, "H") == (start,)
            return dict(
                frame=i + 1,
                yc_index=self.get(ctx + 0x7900, "H")[0],
                accepted=False,
                dispatch_results=self.results,
                recorder_message="0x1273",
                status_word="0x000700f7",
                new_input_words=0,
            )
        assert list(self.results.values()) == [0] * 4
        slot = len(self.submit_records) % 4
        record = RING + 0x90 * slot
        assert self.state()[slot] == (1, 0)
        assert self.get(record + 0x10, "I") == (ctx,)
        assert self.get(record + 0x18, "Q") == (addr,)
        assert self.get(record + 0x20, "I") == (CALLBACK[self.codec],)
        self.call(0x01203754)
        assert self.state()[slot] == (1, 1)
        assert self.get(WRITE_IDX + 2, "H") == (start + 19,)
        header, *words = self.get(INPUT_SEND + 4 * start, "19I")
        assert header == 0x480BB9 and words[0] == words[2] == ctx
        assert self.translate(words[7]) == addr
        assert (
            words[5] == self.width << 16 | self.height
            and words[13] == self.stride_units * 4
        )
        self.submit_records[ctx] = words
        return dict(
            frame=i + 1,
            yc_index=self.get(ctx + 0x7900, "H")[0],
            accepted=True,
            ring_slot=slot,
            address=hex(addr),
            new_input_words=19,
        )

    def reply(self, i, opcode):
        ctx = JOBS[i]
        self.outgoing.clear()
        self.fifo(STATUS_FIFO, 0, opcode, ())
        if opcode == 0x7D6:
            self.fifo(
                OUTPUT_FIFO,
                16,
                0,
                (
                    ctx,
                    0,
                    ctx,
                    0,
                    1,
                    0,
                    0x10,
                    0x600 + i * 0x20,
                    0x1000 + (i % 2) * 0x1000,
                ),
            )
        else:
            assert opcode == 0x7D5
            self.fifo(INPUT_FIFO, 8, 0, self.submit_records[ctx])
        self.call(0x012078AC)
        self.call(0x01203970)
        done = []
        for msg in self.outgoing.copy():
            (job,) = struct.unpack_from("<I", msg[3])
            result = self.finish(msg, job, True)
            serial = result["message_field_job_plus_7A0C"]
            index = JOBS.index(job)
            assert serial == index + self.first_serial
            assert result["frame_seq_job_plus_C8E8"] == index + 1
            assert result["compressed_bytes"] == 0x600 + index * 0x20
            done.append(index + 1)
        return done


def exercise(segments, frames, codec, width, schedule):
    m = Queue(segments, frames, codec, width)
    packets = [m.submit(i) for i in range(4)]
    assert m.state() == [(1, 1)] * 4
    for i in range(4):
        assert m.reply(i, 0x7D5) == []
    after_inputs = m.state()
    assert after_inputs == [(1, 1)] * 4
    delayed = schedule == "delayed_head"
    control = schedule == "head_before_fifth"
    early = (1, 2, 3) if delayed else (0,) if control else ()
    replies = []

    def complete(i):
        callbacks = m.reply(i, 0x7D6)
        replies.append(dict(frame=i + 1, callbacks_12a5=callbacks, ring=m.state()))
        return callbacks

    for i in early:
        assert complete(i) == ([1] if control else [])
    before_fifth = m.state()
    if delayed:
        assert before_fifth == [(1, 1)] + [(1, 2)] * 3
    elif control:
        assert before_fifth == [(0, 0)] + [(1, 1)] * 3
    else:
        assert before_fifth == [(1, 1)] * 4
    assert len(m.callback_path) == int(control)
    fifth = m.submit(4)
    packets.append(fifth)
    assert fifth["accepted"] == control
    if control:
        reused = 4
    else:
        assert m.state() == before_fifth and not m.callback_path
        assert complete(0) == ([1, 2, 3, 4] if delayed else [1])
        assert m.state()[0] == (0, 0)
        # Explicit follow-up job. The test does not drive the recorder's
        # error branch, nor assume that it automatically resubmits frame 5.
        packets.append(m.submit(5))
        reused = 5
    assert packets[-1]["ring_slot"] == 0
    assert m.reply(reused, 0x7D5) == []
    if not delayed:
        for i in (1, 2, 3):
            assert complete(i) == [i + 1]
    assert complete(reused) == [reused + 1]
    assert m.state() == [(0, 0)] * 4
    assert [c["job"] for c in m.callback_path] == [
        hex(JOBS[i]) for i in (0, 1, 2, 3, reused)
    ]
    assert all(
        c["handler"] == hex(CALLBACK[codec]) and c["status"] == 0
        for c in m.callback_path
    )
    assert not m.free_requests
    return dict(
        codec=codec,
        width=width,
        height=m.height,
        row_pair_bytes=4 * m.stride_units,
        schedule=schedule,
        registered_yc_surfaces=len(m.regions),
        after_7d5_for_frames_1_to_4=after_inputs,
        before_submit_5=before_fifth,
        first_refused_frame=None if control else 5,
        ring_zero_reused_by_frame=reused + 1,
        submissions=packets,
        injected_7d6_and_native_callbacks=replies,
        yc_releases_before_consuming_1273=len(m.free_requests),
    )


def replay(segments, profile):
    frames = read_surfaces(segments, profile, "stock_5E", 2)["result"]
    return dict(
        scope=__doc__,
        ring="Four host job entries from 0x01B08FD8, 0x90 bytes apart. States are the first two u32s.",
        fixtures="1-based frame and YC indices, 0-based ring slots. Stock 3840x2160 or controlled 2880x2160, no sensor-mode switch.",
        comparison="No further 0x7D6, only the head delayed, or head retired before submit 5. All four 0x7D5 responses supplied first.",
        experiments=[
            exercise(segments, frames, codec, width, schedule)
            for width in (3840, 2880)
            for codec in CALLBACK
            for schedule in (
                "no_output_before_fifth",
                "delayed_head",
                "head_before_fifth",
            )
        ],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", required=True, type=Path)
    if not __debug__:
        parser.error("Enable Python assertions for the replay")
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
