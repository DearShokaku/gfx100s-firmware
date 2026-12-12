"""Time the software samples by instruction boundary in the GFX100S 2.13 AVC worker.

Run consecutive same-core OUTPUT retirements with real dispatched mail and
controlled prefix, scan ends, counter levels, empty queues and wakeups. Move
a step in the input registers across individual loads. This tests which
software delta receives a value, not when the silicon counts a bus transfer.
"""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from replay_avc_handoff_mail import (
    drive,
    identity,
    origin_for,
    post,
    schedule,
    wait_wake,
)
from replay_avc_handoff_scan import resume, retry
from replay_avc_live_stripe_tail import PRIVATE, WORKER
from replay_avc_src_join import CREDIT, DONE, TAIL, READY, RAW
from replay_avc_src_reissue import arm_job, clone, experiment
from replay_avc_yc_group import CORE, ENGINE, SHARED, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

BUS_R, BUS_W = 0xFF02B020, 0xFF02B024
STRIPE, STAT = ENGINE + 0x1C0, ENGINE + 0x1A8
OLD_R, OLD_W = CORE + 0x128, CORE + 0x130
DELTA_R, DELTA_W = CORE + 0x124, CORE + 0x12C
MARKER = (13, 7, 59)
NAMES = ("previous", "blocked", "ready", "local", "tail", "between", "after", "none")


def sample(m, rr, ww, stat):
    m.put(BUS_R, 4, rr)
    m.put(BUS_W, 4, ww)
    m.put(STAT, 4, stat)


def snapshot(m, a, b):
    return [m.get(k, 4) for k in (a, b)]


def control_slot(m, seq):
    # Prefix groups on other cores have opened a statistics entry.
    m.put(SHARED + 0x109, 1, 0)
    m.put(READY, 1, 1)
    m.put(RAW, 68, seq)


def replay(m, count, g, packets, cap, name):
    # Prefix counters in bytes, then an independent step on the input side
    # of the three loads. Local baseline is already initialized.
    plus = False

    def levels(point, r, w, s):
        nonlocal plus
        if point == name:
            plus = True
        sample(m, r + MARKER[0] * plus, w + MARKER[1] * plus, s + MARKER[2] * plus)

    def account():
        return [*snapshot(m, DELTA_R, DELTA_W), m.get(WORKER + 0x58, 4)]

    control_slot(m, 0)
    for a, v in ((OLD_R, 8000), (OLD_W, 16000)):
        m.put(a, 4, v)
    # Trace loads by PC. Only the firmware uses these addresses through
    # m.get. No counter value is inferred from an instruction count.
    loads = []
    pc = None
    decode, get = m.decode, m.get

    def traced(pc0):
        nonlocal pc
        pc = pc0
        return decode(pc0)

    def read(a, n):
        v = get(a, n)
        if a in (STRIPE, STAT, BUS_R, BUS_W):
            assert n == 4
            loads.append((pc, a, v))
        return v

    m.decode, m.get = traced, read
    m.put(STRIPE, 4, 1)
    levels("previous", 1001, 2002, 31)
    post(m, packets[0, g], count + 1)
    assert drive(m, 0x389C8, 0x388E3) == [0x389CD, 0x385E6, 0x38616]
    assert identity(m) == [0, g - 4, 1, (g - 4) & 15]
    base = m.get(PRIVATE + 0x98, 4) << 5
    assert base == (7680 if cap == 68 else 7776)
    assert m.get(WORKER + 0x58, 4) == base
    # The next group's scan is deemed complete. First retire the old W.
    resume(m, 0x389C8, 0x389CD)
    assert m.get(TAIL, 1) == (g - 4) & 15 and m.get(DONE, 2) == count
    before = account()

    # Post B on the same core and poll A. Hold both credit and the previous
    # ticket after the first poll. No other lane's baseline is forwarded.
    b = g + 4 - cap
    post(m, packets[1, b], count + 2)
    m.put(STRIPE, 4, 0)
    levels("blocked", 1003, 2004, 71)
    assert drive(m, 0x389CD, 0x37E34) == [0x389CD, 0x385E6, 0x38616, 0x38ADA, 0x37D2D]
    assert identity(m) == [0, g, 1, g & 15] and m.get(WORKER + 0x58, 4) == base
    wait_wake(m)
    levels("ready", 1005, 2006, 83)
    m.put(STRIPE, 4, 1)
    m.put(TAIL, 1, (g - 2) & 15)
    assert resume(m, 0x37E6A, 0x37A7D) == [0x37D2D, 0x37D35, 0x37B22]
    assert identity(m) == [0, g, 0, g & 15]
    saved = m.get(WORKER + 0x58, 4)
    m.put(STRIPE, 4, 0)
    levels("local", 1007, 2008, 97)
    m.put(CREDIT, 1, count + 1)
    assert resume(m, retry(m, 0x3E815), 0x37A7D) == [0x37B5E]
    assert loads[-1][0] == 0x37D35
    assert m.get(WORKER + 0x58, 4) == saved
    levels("tail", 1011, 2012, 109)
    m.put(TAIL, 1, (g - 1) & 15)
    assert resume(m, retry(m, 0x6406), 0xB2BF) == [0x37E0C, 0x37B7C]
    m.run(0xB2BF, 0xB2C1)
    levels("between", 1011, 2012, 109)
    m.run(0xB2C1, 0xB2C3)
    levels("after", 1011, 2012, 109)
    hits = resume(m, 0xB2C3, 0x38B8F)
    assert (0x37DC3 in hits) == (g == cap - 1) and hits[-1] == 0x37D1A
    assert m.get(DONE, 2) == count + 1 and m.get(TAIL, 1) == g & 15
    now = account()
    assert now[2] == saved
    assert [m.get(RAW + o, 4) for o in (12, 20, 40)] == [
        x + y for x, y in zip(before, now)
    ]
    assert m.get(READY, 1) == 1 + int(g == cap - 1)
    assert snapshot(m, OLD_R, OLD_W) == [
        8000 + before[0] + now[0],
        16000 + before[1] + now[1],
    ]

    # The first B group for this core is group 2 or 3. Supply intervening
    # global completions (including B group zero), keep local counter state.
    regs = m.regs.copy()
    m.run(0xA5FF, 0xA857)
    m.regs = regs
    m.run(0x38B05, 0x388E3)
    m.run(0x389C8, 0x389CD)
    control_slot(m, 1)
    m.put(TAIL, 1, (g + 3) & 15)
    m.put(CREDIT, 1, count + 2)
    m.put(STRIPE, 4, 1)
    levels("new_frame", 1014, 2016, 127)
    assert drive(m, 0x389CD, 0x38969) == [0x389CD]
    assert identity(m) == [1, b, 1, (g + 4) & 15]
    assert resume(m, 0x38969, 0x38970)[-1] == 0x37D1A
    new = account()
    assert m.get(TAIL, 1) == (g + 4) & 15 and m.get(DONE, 2) == count + 2
    assert [m.get(RAW + o, 4) for o in (12, 20, 40)] == new
    one = [(0x37D2D, STRIPE), (0x37D35, STAT), (0xB2BF, BUS_R), (0xB2C1, BUS_W)]
    assert [(p, a) for p, a, v in loads] == one + [one[0]] + one + one
    assert [v for p, a, v in loads if a == STRIPE] == [1, 0, 1, 1]
    return [before, now, new], [[hex(p), hex(a), v] for p, a, v in loads]


def window(frames, packets, owners, cap, g):
    m, count = origin_for(frames, packets, g - 4, owners)
    assert owners[g - 4] == owners[g] == owners[g + 4]
    ref, loads = replay(clone(m), count, g, packets, cap, "none")
    base = 7680 if cap == 68 else 7776
    assert ref == [[8, 16, base + 31], [80, 80, base + 83], [24, 32, base + 127]], ref
    cases = {}
    for i, k in enumerate(NAMES[:-1]):
        out, _ = replay(clone(m), count, g, packets, cap, k)
        diff = [
            [a - b for a, b in zip(actual, target)] for actual, target in zip(out, ref)
        ]
        assert [sum(col) for col in zip(*diff)][:2] == [104, 56]
        first = int(i == 0)
        assert diff[0] == [104 * first, 56 * first, 59 * first]
        assert diff[1] == [
            104 * int(0 < i <= 4),
            56 * int(0 < i <= 5),
            59 * int(i <= 2),
        ], diff
        assert diff[2] == [104 * int(i >= 5), 56 * int(i >= 6), 59]
        cases[k] = diff
    return dict(
        core=owners[g],
        a_previous=g - 4,
        a_group=g,
        b_group=g + 4 - cap,
        reference=ref,
        reference_loads=loads,
        step_differences=cases,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument(
        "--rasc-src",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit",
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled.")
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    session = session_options(segments, profile, "H.264", 1, 1)
    assert session["fps_q16"] == 1571553 and session["bitrate_bps"] == 101711872
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ("stock_5E", "A1_custom_crop_and_target_3882x2912"):
            host, pics = arm_packets(segments, profile, mode)
            frames = [setup(program, decode, session, pics[i], i) for i in (0, 1)]
            owners = []
            packets = schedule(frames, job, owners=owners)
            cap = len(owners) - 4
            pred, info = frames[0]
            src = experiment(clone(pred), info, host.height, job)
            assert src["capacity"] == cap
            last = (host.height - 1) // 32
            early = next(k for k in src["selected"] if k["group"] == last - 4)
            final = next(k for k in src["selected"] if k["group"] == last)
            assert (
                early["early"]["prefetch"] == 1
                and early["early"]["registers_after"] == final["source"]
            )
            assert final["carried"] == 1 and final["late"]["prefetch"] == 0
            if last + 1 < cap:
                assert src["selected"][-1]["source"] is None
            cases[mode] = dict(
                prefetch_control_group=last - 4,
                source_group=last,
                command=final["source"],
                windows=[
                    window(frames, packets, owners, cap, g) for g in range(last, cap)
                ],
            )
    print(
        json.dumps(
            dict(
                scope=__doc__,
                order=["bus_read_delta", "bus_write_delta", "worker_58"],
                register_step=MARKER,
                rows=["A earlier", "A selected", "B first on lane"],
                cases=cases,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
