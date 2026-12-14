"""Check GFX100S 2.13 host-side identity for modeled H.264/H.265 final replies.

The VPU replies, job reuse and co-consumer bits are deliberate controls. The
native host code processes them. Neither delayed packets on hardware nor the
time of a YC read can be inferred from this experiment.
"""

import argparse
import gc
import json
from pathlib import Path

import unicorn
from replay_encoder_completion import (
    CALLBACK,
    JOB,
    OUTPUT_FIFO,
    RING,
    VPU,
    YC,
    Completion,
    read_surfaces,
)
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import POOL_PITCH, TARGET, Scaler, register
from replay_outer_card import WINDOW, prepare


SERIAL = (15, 161)
LENGTH = (0x612, 0x721)


def signed(word):
    return word - (1 << 32) if word & (1 << 31) else word


class Identity(Completion):
    def __init__(self, segments, frames, codec, session):
        super().__init__(segments, frames, codec)
        if session is not None:
            self.configure(*session)
        self.lookups = []
        self.before_retirement = []
        for pc in (0x0120806C, 0x01203970):
            self.cpu.hook_add(
                unicorn.UC_HOOK_CODE, self.observe_queue, begin=pc, end=pc
            )

    def observe_queue(self, cpu, pc, size, data):
        if pc == 0x0120806C:
            self.lookups.append(self.read("r0"))
        else:
            entries = [self.get(RING + i * 0x90, "3I") for i in range(4)]
            self.before_retirement.append(
                [(a, b, signed(status)) for a, b, status in entries]
            )

    def output(self, index, size, second=None):
        messages = self.feed(0x7D6, index, size=size, second_cookie=second)
        assert len(self.before_retirement) == len(self.lookups)
        if self.lookups[-1] == 5:
            assert all(entry[1:] == (2, -10) for entry in self.before_retirement[-1])
        return messages

    def rebind(self):
        # Change RAW slot, serial and YC binding while retaining the job pointer.
        # This is a forced reuse, not a prediction of the job allocator.
        ctx = JOB[0]
        self.frames = [self.frames[1]]
        self.put(ctx + 0x7A04, "I", self.frames[0]["returned"])
        self.register(0, SERIAL[1], address=YC[1])
        self.start_vpu_jobs(0, addresses=(YC[1],))
        record = self.submit_records[ctx]
        assert self.get(RING + 0x90, "2I") == (1, 1)
        assert record[:4] == [ctx, 0, ctx, 0] and record[7] == VPU[1]
        return record


def two_jobs(m, scenario):
    for i in (0, 1):
        m.register(i, SERIAL[i])
    m.start_vpu_jobs(0, 1)
    if scenario == "crossed_cookies":
        messages = m.output(0, LENGTH[0], JOB[1])
        messages += m.output(1, LENGTH[1])
        expected = ([0, 1], [-11, 0])
    elif scenario == "duplicate_after_retirement":
        messages = m.output(0, LENGTH[0])
        assert len(messages) == 1 and m.get(RING, "2I") == (0, 0)
        messages += m.output(0, LENGTH[0])
        expected = ([0, 5], [0, -10])
    else:
        pending = m.output(1, LENGTH[1])
        assert not pending and m.before_retirement[-1][:2] == [(1, 1, 0), (1, 2, 0)]
        if scenario == "duplicate_before_retirement":
            messages = m.output(1, LENGTH[1])
            expected = ([1, 5], [-10, -10])
        else:
            assert scenario == "reverse_order"
            messages = m.output(0, LENGTH[0])
            expected = ([1, 0], [0, 0])
    status = [signed(cb["status"]) for cb in m.callback_path]
    assert (m.lookups, status) == expected
    assert [cb["job"] for cb in m.callback_path] == list(map(hex, JOB))
    assert len(messages) == 2
    results = [m.finish(msg, JOB[i], status[i] == 0) for i, msg in enumerate(messages)]
    assert tuple(r["message_field_job_plus_7A0C"] for r in results) == SERIAL
    for i, result in enumerate(results):
        if result["success"]:
            assert result["compressed_bytes"] == LENGTH[i]
    return dict(
        lookup_indices=m.lookups,
        active_state_status_before_retirement=m.before_retirement,
        callback_status_in_job_order=status,
        message_1273_success=[r["success"] for r in results],
    )


def same_job(m, stale):
    ctx = JOB[0]
    m.register(0, SERIAL[0])
    m.start_vpu_jobs(0)
    record = m.submit_records[ctx]
    payloads, results = [], []
    for i in (0, 1):
        if i:
            record = m.rebind()
        length = LENGTH[0 if stale else i]
        (msg,) = m.output(0, length)
        payloads.append(m.get(OUTPUT_FIFO + 40 * i, "10I"))
        assert payloads[-1][1:5] == (ctx, 0, ctx, 0)
        assert m.callback_path[-1]["status"] == 0
        result = m.finish(msg, ctx, True)
        assert (
            result["message_field_job_plus_7A0C"]
            == result["frame_seq_job_plus_C8E8"]
            == SERIAL[i]
        )
        assert result["compressed_bytes"] == length
        # Run the success call site with the other two consumers marked done.
        m.put(0x02FDB768, "I", 0x60)
        m.task = 0x20
        m.call(0x023441EC, 0x02344200, r5=ctx)
        assert len(m.free_records) == i + 1
        free = m.free_records[-1]
        assert free["physical_address"] == hex(YC[i]) and free["index"] == i + 1
        results.append(
            dict(
                raw_slot=m.get(ctx + 0x7A04, "I")[0],
                submitted_vpu_address=hex(record[7]),
                submitted_yc=hex(m.translate(record[7])),
                lookup_index=m.lookups[-1],
                message_1273=result,
                release_request=free,
            )
        )
    same = payloads[0] == payloads[1]
    assert same == stale and m.lookups == [0, 1]
    assert results[0]["raw_slot"] != results[1]["raw_slot"]
    return dict(identical_output_packets=same, bindings=results)


def exercise(segments, profile, frames, codec, scaled):
    session = None
    if scaled:
        fields, _ = register(segments, profile, codec, TARGET, POOL_PITCH)
        session = fields[:3]
    results = {}
    for case in (
        "reverse_order",
        "crossed_cookies",
        "duplicate_before_retirement",
        "duplicate_after_retirement",
        "fresh_after_rebind",
        "duplicate_after_rebind",
    ):
        m = Identity(segments, frames, codec, session)
        if case.endswith("_rebind"):
            results[case] = same_job(m, case == "duplicate_after_rebind")
        else:
            results[case] = two_jobs(m, case)
        del m
        gc.collect()
    return results


def scaled_pair(segments, profile):
    event = dict(pitch=8192, span=2956 * 8192, split=(1456, 1456))
    _, _, pair = prepare(segments, profile, 2956, 3, 0, event=event)
    run = Scaler(segments, profile, pair[0], WINDOW, TARGET, POOL_PITCH)
    return [
        run.inspect(sample, i, WINDOW, TARGET, POOL_PITCH)[0]
        for i, sample in enumerate(pair)
    ]


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    segments, profile = read_segments_and_profile(cli.parse_args().dat)
    runs = {}
    for mode in (
        "stock_5E",
        "A1_custom_crop_and_target_3882x2912",
        "A1_scaled_2880x2160",
    ):
        scaled = mode == "A1_scaled_2880x2160"
        frames = (
            scaled_pair(segments, profile)
            if scaled
            else read_surfaces(segments, profile, mode, 2)["result"]
        )
        runs[mode] = {
            codec: exercise(segments, profile, frames, codec, scaled)
            for codec in CALLBACK
        }
    print(
        json.dumps(
            dict(
                scope="Native 2.13 host path, modeled 0x7d6 flag 1 only. A1 descriptors and sessions controlled in RAM. No camera timing, YC DMA or allocator release.",
                reuse="Forced job pointer reuse after first release request with changed serial, RAW slot, descriptor and YC holder. Synthetic fresh reply differs only in output length. Other consumer bits pre-set to 0x60.",
                lookup="0x01208068 -> 0x01202d30 compares first cookie to ring +0x0c extended with zero. 5 indicates no match. 0x012082bc compares both cookies. 0x01208620 writes status -10 across all four entries.",
                jobs=list(map(hex, JOB)),
                serials=SERIAL,
                runs=runs,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
