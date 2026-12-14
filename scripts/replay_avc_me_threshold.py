"""Trace GFX100S 2.13 AVC predecessor thresholds and terminal ME progress.

Reuses the stock packet, the controlled A1 crop/target and the scalar source
queue replay. Prior groups for ordinary columns are marked done. Only the 90
to 91 dependency carries the replayed software stores between lane snapshots.
Queue samples, other workers, optional statistics off, wakeups and ME status
are inputs. No CR side effects, bus responses or timing are simulated.
"""

import argparse
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import json
from unittest.mock import patch

from rasc_level_selection import LevelMachine
import replay_avc_sps_slot as slot
import replay_avc_cr14_source as source
from replay_avc_me_idle import take_drain, DISPATCH, DONE
from replay_avc_src_queue import ME, SDMA, diagnostic, restore_caller
from replay_avc_src_reissue import arm_job, clone
from replay_avc_yc_group import CONTEXT as C, SHARED, CORE, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options


MAX = 0xFFFFFFFF
COUNT = CORE + 0x1940

# Track the 0x190 immediate through the first slot and first mailbox. Check
# embedded halfwords on both wide copies, retaining the native producer.
CHAIN = {
    0x6A6F: ('r13', 0x10E, 0x4BD16, 'r4'),
    0x83B: ('r3', 0, 0x47290, 'r2'),
    0x4FA4: ('r11', 0x28, 0x47224, 'r2'),
    0x5CF5: ('r12', 0x15A, 0x47356, 'r0'),
    0x133C: ('r13', 0x24A, 0xFF0007BE, 'r1'),
    0x8B34: ('r3', 0, 0xFF010534, 'r8'),
}


class Producer(LevelMachine):
    def __init__(self, *args):
        super().__init__(*args)
        self.unit_path = []

    def run(self, start, stop, watch=(), budget=4096):
        hits = super().run(start, stop, set(watch) | CHAIN.keys() | {0x6A67}, budget)
        for pc, asm, r in hits:
            if pc == 0x6A67:
                assert asm.split() == ['mov', 'r4,0x190']
                self.unit_path.append([hex(pc), '400'])
            if pc in CHAIN:
                base, offset, addr, reg = CHAIN[pc]
                if r[base] + offset != addr:
                    continue
                shift = 16 if pc in (0x83B, 0x8B34) else 0
                assert (r[reg] >> shift) & 0xFFFF == 400
                self.unit_path.append([hex(pc), hex(addr + shift // 8)])
        return [h for h in hits if h[0] in watch]


class Group(source.Traced):
    def __init__(self, *args):
        super().__init__(*args)
        self.active = Counter()
        self.steps = []

    def run(self, start, stop, watch=(), budget=4096):
        hook = {
            0x2B57E,
            0x2B118,
            0x2B764,
            0x2B8C2,
            0x2AEDF,
            0x2AED2,
            0x2AFC3,
            0x2AEBF,
            0x2B202,
            0x29E32,
            0x2B62A,
            0x2B641,
            0x2B65C,
            0x2B66B,
            0x2AD65,
            0x2B207,
            0x2B218,
            0x2B23F,
            0x2AFAA,
        }
        hits = super().run(start, stop, set(watch) | hook, budget)
        for pc, _, r in hits:
            if pc not in hook:
                continue
            self.active[pc] += 1
            if pc == 0x2AEDF:
                self.steps.append((self.active[0x29E32], r['r9'] + 4, r['r3']))
            if pc == 0x2B57E:
                assert r['lr'] == 0
            if pc == 0x2B202:
                assert r['r3'] == 0
            if pc == 0x2B62A:
                assert r['r1'] == self.get(C + 0x50, 2)
            if pc == 0x2B641:
                assert r['r3'] == 0
            if pc == 0x2B65C:
                assert r['r0'] == 2 * self.get(C + 0x50, 2)
            if pc == 0x2B66B:
                assert r['r3'] == 16 * 400
        return [h for h in hits if h[0] in watch]


def shape(before, w, s):
    # Independent variations of macroblock width and the picture's scale.
    # These are local arithmetic controls, never submitted as host frames.
    x = clone(before)
    pic = x.get(C + 0x1A8, 4)
    x.put(pic + 0x10, 2, w)
    x.put(pic + 0x24A, 2, s)
    x.regs.update(r0=C, r1=pic, sp=STACK)
    hits = x.run(0x8320, 0x841A, watch={0x8331, 0x834A, 0x839E, 0x83A6, 0x840F, 0x8414, 0x8417})
    assert len(hits) == 7
    half = (w + 1) // 2
    cap = (2 * half + 16) * s
    step = 4 * s
    assert [x.get(C + p, 2) for p in (0x4A, 0x50, 0x5C, 0x5E)] == [w, half, 2 * half, s]
    assert [x.get(C + p, 4) for p in (0xAC, 0xA4, 0xA8)] == [2 * half + 16, cap, step]
    # Test the final increment, including actual clipping at +2AFC3.
    x.put(C + 0xF4, 4, SHARED + 0x204)
    x.put(C + 0xA0, 4, ((cap - 1) // step) * step)
    x.put(SHARED + 0x208, 4, (w + 16) * s)
    x.regs.update(r0=C, sp=STACK)
    hits = x.run(0x2AEBF, {0x2AEE5, 0x2AFB3}, watch={0x2AFC3})
    assert len(hits) == 1 and x.get(C + 0xA0, 4) == cap
    assert x.exit_pc == (0x2AEE5 if w & 1 else 0x2AFB3)
    return dict(
        w=w, scale=s, increment=step, cap=cap, finite=(w + 16) * s, finite_passes=x.exit_pc == 0x2AFB3
    )


def comparisons(x, g):
    n = 64 if g == 67 else 65
    prev = 0xFF000118 + 24 * ((g - 1) & 15)
    assert x.active[0x2AED2] == len(x.steps) == n and x.active[0x2AFC3] == 1
    assert [(p, v) for _, p, v in x.steps] == [(prev, i * 1600) for i in range(1, n + 1)]
    assert x.get(C + 0xA0, 4) == x.get(C + 0xA4, 4) == 1600 * n
    if g == 91:
        assert [x.active[p] for p in (0x2B202, 0x2B207, 0x2B218, 0x2B23F, 0x2AFAA)] == [1, 1, 1, 257, 1]
        assert x.active[0x2AEBF] == 259 and not x.active[0x29E32]
    else:
        assert all(x.active[p] == 1 for p in (0x2B57E, 0x2B764, 0x2B8C2, 0x2B62A, 0x2B641, 0x2B65C, 0x2B66B))
        assert x.active[0x2AEBF] == n + 2 and x.active[0x2B118] == n
        assert x.steps[-1][0] == x.active[0x29E32] - 5
    return dict(
        group=g,
        previous=hex(prev),
        calls=x.active[0x2AEBF],
        increments=n,
        maximum=x.steps[-1][2],
        submissions_at_last_increment=x.steps[-1][0],
        submissions=x.active[0x29E32],
        retries=x.active[0x2AFAA],
    )


def publish(m, g):
    x = source.traced(restore_caller(m))
    w = x.get(C + 0x4A, 2)
    pic = x.get(C + 0x1A8, 4)
    rec = C + 0x1B0 + 44 * x.get(C + 9, 1)
    ptr = x.get(C + 0xF8, 4) + 4
    assert ptr == x.get(rec + 0x28, 4) + 4 == 0xFF000118 + 24 * (g & 15)
    assert x.get(rec + 8, 2) == w + (w & 1)
    assert x.get(rec + 30, 2) == (w + 1) // 2 and x.get(rec + 34, 2) == 0
    # Mark the scheduler empty, as if the other core has taken group 91.
    x.put(SHARED + 0x10A, 2, x.get(pic + 0x240, 2))
    x.run(0x2BCC7, 0x9856)
    first = w - (6 if g == 67 else 5)
    samples = []

    def sample(k, remaining):
        assert x.get(COUNT, 2) == x.get(rec + 10, 2) == x.get(rec + 12, 2) == k
        assert x.get(rec + 6, 2) == remaining and x.get(rec + 4, 2) == 2
        assert x.get(ptr, 4) == (k + 16) * 400 and x.get(ME + 0x2C, 4) == 0
        samples.append([remaining, k, x.get(ptr, 4)])

    sample(first, 4)
    x.run(0x9856, 0x2AD4C)
    # +2ABC4 bases available progress on the larger of the two 3-bit
    # samples. Stay within the record's initial credit of two.
    for a in range(3):
        for b in range(3):
            t = source.traced(x)
            t.put(SDMA + 0x5C, 4, a << 5)
            t.put(SDMA + 0x6C, 4, b << 5)
            t.run(0x2AD4C, 0x290F0)
            count = 2 - max(a, b)
            assert t.get(rec + 6, 2) == 4 - count and t.get(COUNT, 2) == first + count
            assert t.get(ptr, 4) == (16 + first + count) * 400 and t.regs['r1'] == 0x1F417
    for i, pc in enumerate((0x2AD4C, 0x2AD5F), 1):
        hits = x.run(pc, 0x290F0, watch={0x2ABC4, 0x2AC84})
        assert [p for p, _, _ in hits] == [0x2ABC4, 0x2AC84, 0x2AC84]
        assert x.regs['r1'] == 0x1F417
        diagnostic(x, 0x17, 0x2AD5F)
        sample(first + 2 * i, 4 - 2 * i)
    x.run(0x2AD5F, 0x2AD65)
    # With rec+6 now zero the next test requires both fields to be zero.
    for a in range(8):
        for b in range(8):
            t = source.traced(x)
            t.put(SDMA + 0x5C, 4, (a << 5) | 0x1F)
            t.put(SDMA + 0x6C, 4, (b << 5) | 0x100)
            t.run(0x2AD65, {0x290F0, 0x2ADA4})
            assert t.exit_pc == (0x290F0 if a | b else 0x2ADA4)
            assert t.get(ptr, 4) == samples[-1][-1]
    hits = x.run(0x2AD65, 0x2AE11, watch={0x2AE9B})
    assert len(hits) == (w & 1) and x.get(rec + 10, 2) == w
    # This predicate is already satisfied by +2B62A with statistics off.
    t = source.traced(x)
    t.put(rec + 30, 2, t.get(C + 0x50, 2) - 1)
    t.run(0x2AE11, 0x2AE29)
    t.run(0x2AE29, 0x2AE1F)
    assert t.get(ptr, 4) == samples[-1][-1]
    x.run(0x2AE11, 0x2AE30)
    # Lowering the record limit by one keeps the sentinel from publishing.
    t = source.traced(x)
    t.put(rec + 8, 2, w - 1)
    t.run(0x2AE30, 0x985F)
    assert t.get(ptr, 4) == (w + 15) * 400 and not t.visits[0x2AEB7]
    hits = x.run(0x2AE30, 0x985F, watch={0x2AE70, 0x2AEB7})
    stores = [r['r4'] if p == 0x2AE70 else r['r3'] for p, _, r in hits]
    assert stores == ([102000, 102400, MAX] if g == 67 else [103600, MAX])
    assert x.get(ptr, 4) == MAX and x.get(COUNT, 2) == x.get(rec + 12, 2) == w
    assert x.get(ME + 0x2C, 4) == 0
    return dict(
        address=hex(ptr),
        pending_count_progress=samples,
        credit_cases=9,
        sdma_zero_cases=64,
        stores=stores,
        me_status_at_sentinel=0,
        idle=source.idle(x),
    )


def drain(x, saved, stores):
    m = source.traced(restore_caller(x))
    take_drain(m, saved)
    prev = m.get(C + 0xF4, 4) + 4
    curr = m.get(C + 0xF8, 4) + 4
    assert (prev, curr) == (0xFF000208, 0xFF000220)
    m.put(prev - 4, 4, MAX)
    m.put(prev, 4, stores[-2])
    m.run(0x2BCC2, 0x290F0, budget=36000)
    assert m.regs['r1'] == 0x1F40C and m.get(curr, 4) == 102400
    assert m.active[0x2AD65] == 1 and m.get(C + 0xA0, 4) == 104000
    diagnostic(m, 0xC, 0x2AFAA)
    for value in (103999, 104000, MAX):
        probe = source.traced(m)
        probe.put(prev, 4, value)
        probe.run(0x2AFAA, 0x290F0, budget=36000)
        assert probe.regs['r1'] == (0x1F40C if value < 104000 else 0x6418)
    m.put(prev - 4, 4, 0)
    m.put(prev, 4, stores[-1])
    m.run(0x2AFAA, 0x290F0, budget=36000)
    assert m.regs['r1'] == 0x6418 and m.get(curr, 4) == 414400
    assert m.get(DONE, 2) == 0 and m.get(DISPATCH, 2) == 2
    diagnostic(m, 0x18, 0x2B28A)
    m.put(DONE, 2, 2)
    m.run(0x2B28A, 0x2B297)
    m.run(0x2B29A, 0x985F)
    assert m.get(ME + 0x2C, 4) == 0
    return dict(
        **comparisons(m, 91),
        samples=stores[-2:],
        before_after=[102400, 414400],
        local_progress=hex(curr),
        idle=source.idle(m),
    )


def trial(m, info, height, job):
    last = (height - 1) // 32
    assert [int(p, 16) for p, _ in m.unit_path] == [0x6A67, *CHAIN]
    saved = source.history(m, info, job, last)
    before = saved[last][0]
    pic = before.get(C + 0x1A8, 4)
    w = before.get(pic + 0x10, 2)
    s = before.get(pic + 0x24A, 2)
    assert (w, s) == ((240, 400) if last == 67 else (243, 400))
    result = dict(scale_path=m.unit_path, shape=shape(before, w, s))
    result['controls'] = [
        shape(before, col, step) for col, step in ((241, 400), (242, 400), (243, 317), (244, 317))
    ]
    with patch.object(source, 'Traced', Group):
        tail = source.columns(saved[last], last)
        result['source'] = comparisons(tail, last)
        result['publish'] = publish(tail, last)
        if last == 90:
            lane = source.columns(saved[87], 87)
            result['source87'] = comparisons(lane, 87)
            result['drain'] = drain(lane, saved, result['publish']['stores'])
    return result


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--dat', type=Path, required=True)
    cli.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = cli.parse_args()
    if not __debug__:
        cli.error('Run without -O to enable assertions.')
    segments, profile = read_segments_and_profile(args.dat)
    raw = read_avc_program(args.dat)
    session = session_options(segments, profile, 'H.264', 1, 1)
    job = arm_job(segments, profile)
    assert session['fps_q16'] == 1571553 and session['bitrate_bps'] == 101711872
    cases = {}
    with TemporaryDirectory() as tmp:
        d = program_decoder(build_decoder(args.rasc_src, tmp), raw)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            with patch.object(slot, 'LevelMachine', Producer):
                m, info = setup(raw, d, session, packets[0], 0)
            cases[mode] = trial(m, info, host.height, job)
    print(
        json.dumps(
            dict(scope=__doc__, fps_q16=session['fps_q16'], bitrate_bps=session['bitrate_bps'], cases=cases),
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
