"""Replay the GFX100S 2.13 recorder admission and waiting list before 0x12A4.

Supply RAM, route 1, pool group 3, successful timer setup and a burst of jobs
with no intervening completions. Exercise the native state-2 admission branch,
then the list operations used on a successful 0x1273. No YC allocations, ISP
or VPU execution, timer expiry, or camera timing are simulated here.
"""

import argparse
import json
from pathlib import Path

import unicorn

from replay_encoder_completion import MAIN
from replay_encoder_surfaces import exercise as read_surfaces
from replay_movie_events import read_segments_and_profile
from replay_worker_returns import STACK
from replay_yc_queue import JOBS, Queue

WAIT = 0x02FDCFC8
EMPTY = 0xFFFFFFFF


def waiting(m):
    head, _, count, peak, capacity = m.get(WAIT, "5I")
    rows = []
    while head != EMPTY:
        assert len(rows) < capacity
        node = head
        head, index, job = m.get(node, "3I")
        assert node == WAIT + 20 + index * 12
        rows.append(JOBS.index(job) + 1)
    assert len(rows) == count <= peak <= capacity
    return rows


def active(m):
    rows = []
    for i in range(4):
        flag, job = m.get(MAIN + 0xFAC + 8 * i, "2I")
        assert flag == int(bool(job))
        if flag:
            rows.append(JOBS.index(job) + 1)
    assert m.get(MAIN + 0xFCC, "I") == (len(rows),)
    return rows


def trial(segments, frames, width, codec, burst):
    m = Queue(segments, frames, codec, width)
    assert m.get(MAIN + 0xF49, "B") == (1,)
    assert m.get(0x02FECD64, "B") == (3,)
    m.put(WAIT, "2I", EMPTY, EMPTY)
    for pc in (0x01296C04, 0x01296E74):
        m.simple[pc] = 0
        m.cpu.hook_add(unicorn.UC_HOOK_CODE, m.hook, begin=pc, end=pc)
    # Execute route-to-pool selection and queue sizing from the 0x1268 handler.
    m.call(0x0232F518, 0x0232F5F4, r4=MAIN - 8, r7=MAIN)
    assert m.get(MAIN + 0xAF8, "B") == (0x1C,)
    m.call(0x0232F110)
    (capacity,) = m.get(WAIT + 16, "I")
    assert capacity == len(m.regions) - 11 == 11
    for i in range(burst):
        job = m.create_job(i, frames[i % 2])
        m.outgoing.clear()
        # Stop the active path just before job-specific media processing.
        # A saturated active table takes the real wait/evict path to its exit.
        m.call(0x02343D5C, 0x02343D6C if i < 4 else 0x02345B18, r5=job)
        assert active(m) == list(range(1, min(i + 1, 4) + 1))
        assert waiting(m) == list(range(max(5, i + 2 - capacity), i + 2))
        assert not m.outgoing
    before = waiting(m)
    (evictions,) = m.get(MAIN + 0xF78, "I")
    assert evictions == int(burst == 16)
    if evictions:
        assert m.read("r5") == JOBS[4]
        # Route-1 handler records 1, 0x20 and 2 for the displaced job.
        assert m.get(0x02FDB768 + 0x68 * 4, "2I") == (0x23, 0x23)
    # Supply successful admission checks on the return path. Run only the
    # native list calls made at 0x02344074 / 0x0234408C / 0x023440F0.
    m.call(0x02330FBC, r0=JOBS[0])
    assert active(m) == [2, 3, 4]
    m.call(0x02331220, r0=STACK + 0x100)
    (next_job,) = m.get(STACK + 0x100, "I")
    assert m.read("r0") == 1 and next_job == JOBS[before[0] - 1]
    m.call(0x02330F24, r0=next_job)
    assert m.read("r0") == 1 and active(m) == [before[0], 2, 3, 4]
    assert waiting(m) == before[1:]
    return dict(
        codec=codec,
        width=width,
        burst=burst,
        registered_yc=len(m.regions),
        active_before_return=[1, 2, 3, 4],
        waiting_capacity=capacity,
        waiting_before_return=before,
        displaced_frame=5 if evictions else None,
        promoted_after_frame_1=before[0],
        active_after_return=active(m),
        waiting_after_return=waiting(m),
    )


def replay(segments, profile):
    frames = read_surfaces(segments, profile, "stock_5E", 2)["result"]
    return dict(
        scope=__doc__,
        cases=[
            trial(segments, frames, width, codec, burst)
            for width in (3840, 2880)
            for codec in ("AVC", "HEVC")
            for burst in (5, 15, 16)
        ],
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        parser.error("Enable assertions")
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
