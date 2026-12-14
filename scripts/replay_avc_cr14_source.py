"""Trace AVC ME source issue, column availability and completion waits on GFX100S 2.13.

Native scalar paths from dispatched groups with previous source registers and
software records retained. Cursor phase, other workers, queue levels, status,
interrupts, scheduler credit, optional reference and wakeups are controlled.
An mtcr stop records the value before skipping that instruction; no CR14 effect,
hardware ordering, pixel transfer, or duration is modeled.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_level_selection import LevelMachine
from replay_avc_me_idle import take_drain, DISPATCH, DONE
from replay_avc_src_queue import CUR, ME, diagnostic, enc, start, step, restore_caller
from replay_avc_src_wait import RECORD, REF
from replay_avc_src_reissue import arm_job, admit, clone, prepare, follow, command
from replay_avc_yc_group import (
    CONTEXT as C,
    ENGINE,
    SHARED,
    CORE,
    QUEUE_STATE,
    arm_packets,
    setup,
    dispatch,
    configure_source,
)
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

WATCH = {
    0x29317,
    0x2935F,
    0x2B40E,
    0x2B448,
    0x2B648,
    0x2B4C4,
    0x2BA04,
    0x2B955,
    0x29C0B,
    0x29C19,
    0x29C46,
    0x2BB91,
    0x2BC67,
    0x2BC89,
    0x29E91,
    0x29DEA,
    0x29E32,
    0x2A020,
    0x28D61,
    0x2AE70,
    0x2AEB7,
    0x2AD19,
    0x2B28A,
    0x2B24C,
    0x2B216,
    0x2B22C,
}


class Traced(LevelMachine):
    def run(self, start, stop, watch=(), budget=4096):
        hits = super().run(start, stop, WATCH | set(watch), budget)
        for pc, _, r in hits:
            if pc in WATCH:
                self.visits[pc] += 1
                if pc in (0x2AD19, 0x2AEB7):
                    assert r['r3'] == 0xFFFFFFFF and r['r4'] == self.get(C + 0xF8, 4)
                if pc == 0x29C46:
                    assert r['r4'] == ENGINE and r['r2'] == 0x1007
                if pc in (0x29C46, 0x2AD19, 0x2AE70, 0x2AEB7):
                    self.edge.append((pc, self.visits[0x29E32], r['r4'] if pc == 0x2AE70 else None))
        # run() stops *before* the requested instruction. Imported dispatch
        # and diagnostic helpers provide the skip / synthetic wakeup.
        if self.exit_pc in (0x28D42, 0x2B297, 0x2930F, 0x29358) or (
            start != 0x99B0 and self.exit_pc in (0x99A3, 0x99BB, 0x99CD)
        ):
            pc = self.exit_pc
            op, args = self.decode(pc)[1].split()
            src = 'r0' if pc <= 0x99CD else 'r4'
            assert op == 'mtcr' and args == f'{src},0xe' and self.regs[src] == 0
            reason = self.get(RECORD + 8, 1) if pc == 0x28D42 else None
            self.stops.append([hex(pc), None if reason is None else hex(reason)])
        return [h for h in hits if h[0] in watch]


def traced(m):
    x = Traced(m.program, m.decode)
    x.regs = m.regs.copy()
    x.memory = m.memory.copy()
    x.carry = m.carry
    x.visits = Counter()
    x.stops = []
    x.edge = []
    return x


def initialize(m):
    # setup()/start() reconstruct fields across these gaps. Replay separately
    # so their omitted mtcr instructions are not counted as per-column waits.
    x = traced(m)
    x.regs.update(r0=0, r11=C)
    pc = 0x994A
    for stop, addr, word in (
        (0x99A3, 0xFF021888, 0x3830000),
        (0x99BB, 0xFF021890, 0xA200000),
        (0x99CD, 0xFF021898, 0xA300000),
    ):
        x.run(pc, stop)
        assert x.get(addr, 4) == 0 and x.get(addr + 4, 4) == word
        pc = stop + x.decode(stop)[0]
    assert pc == 0x99D0
    for p in (0x2B4DA, 0x2BE6C):
        assert x.decode(p)[1].split() == ['mtcr', 'r3,0xe'] and x.decode(p + 3)[1] == 'wait'
    return x.stops


def history(m, info, job, last):
    slots = admit(m.program, m.decode, job)
    pic = m.get(C + 0x1A8, 4)
    cap = m.get(pic + 0x240, 2)
    assert cap == (68 if last == 67 else 92) and slots[-1] == (4, 4)
    m.put(CORE + 0x1EC, 4, 1)
    m.put(SHARED + 0xAD4, 4, 0)
    m.put(SHARED + 0x10C, 2, 0)
    m.put(SHARED + 0x10A, 2, m.get(pic + 0x242, 2))
    m.put(SHARED + 0x54, 4, 1)
    m.put(SHARED + 0x4D, 1, 4)
    m.put(SHARED + 0x4E, 1, 4)
    lane_state = [[0, 4, 0] for _ in range(4)]
    # Rotate scheduling records, source descriptors and controls only. No
    # simultaneous cores or bus traffic are implied by the lane assignment.
    lanes = [None] * 4
    saved = {}
    for g in range(cap):
        lane = g % 4
        fields = ((6, 2), (8, 1), (10, 1))
        for (off, size), value in zip(fields, lane_state[lane]):
            m.put(QUEUE_STATE + off, size, value)
        x = traced(m)
        assert dispatch(x) == (0, 1, cap - g - 1, g)
        m = x
        lane_state[lane] = [x.get(QUEUE_STATE + off, size) for off, size in fields]
        y = traced(x)
        configure_source(y, y.decode, info)
        if lanes[lane]:
            prior = lanes[lane]
            for a, n in ((C + 6, 1), (C + 0x21C, 20), (ENGINE, 0x300)):
                y.put(a, n, prior.get(a, n))
        cmd = prepare(y, g)
        if g in (last - 4, last, 87, 91):
            saved[g] = (clone(x), clone(y))
            assert x.stops == [['0x2930f', None]] + [['0x29358', None]] * int(g == cap - 1)
            assert x.visits[0x29317] == 1 and x.visits[0x2935F] == int(g == cap - 1)
            assert y.stops == [['0x2b297', None]] * int(g == 91)
            assert y.visits[0x2B40E] == 1 and not y.visits[0x2B955]
            if g == last:
                # Same terminal source, omit the carried prefetch.
                direct = traced(x)
                configure_source(direct, direct.decode, info)
                assert prepare(direct, g)['source'] == cmd['source']
                assert direct.visits[0x2B955] == 1 and not direct.stops
        if g <= last:
            assert cmd['source'][2] == '0x1007'
            lanes[lane] = traced(y)
            follow(lanes[lane])
    return saved


def columns(snap, g, early=False, stall=True):
    before, after = snap
    m = start(traced(before), traced(after))
    n = m.get(C + 0xFE, 2) + 1
    assert n == (120 if g < 68 else 122)
    assert m.visits[0x2B448] == m.visits[0x2B648] == 1 and not m.visits[0x2B4C4]
    for _ in range(3):
        assert step(m) == 0
        m.run(0x2BC32, 0x2B8F0)
    for i in range(n):
        assert step(m) == 1
        m.put(ENGINE + 0x48, 4, enc(i + 1))
        m.put(ENGINE + 0x4C, 4, 0)
        if i == n - 1 and stall:
            assert not m.stops
            m.put(ENGINE + 0x48, 4, enc(i))
            m.put(ME + 0x2C, 4, 0)
            m.run(0x2BC32, 0x290F0)
            for j in range(2):
                assert m.regs['r1'] == 0x10 and m.get(CUR, 4) == enc(i)
                diagnostic(m, 0x10, 0x2A820)
                m.put(ENGINE + 0x48, 4, enc(i + 1))
                m.put(ENGINE + 0x4C, 4, 0x80000000 if j == 0 else 0)
                m.run(0x2A820, 0x290F0)
            assert m.regs['r1'] == 0x1F408 and m.get(CUR, 4) == enc(i + 1)
            diagnostic(m, 8, 0x29DB2)
            m.put(ME + 0x2C, 4, 1)
            m.run(0x29DB2, 0x2BAF2)
            m.put(ME + 0x2C, 4, 0)
        else:
            m.run(0x2BC32, 0x2BAF2)
        if i == 1 and early:
            m.put(ENGINE + 0x40, 4, 0x1003)
        m.run(0x2BAF2, 0x2B8F0)
    assert step(m) == 2
    m.run(0x2BC32, {0x290F0, 0x2BCC7})
    if not early:
        for v in (0x1007, 0x1003):
            assert m.exit_pc == 0x290F0 and m.regs['r1'] == 0x15
            diagnostic(m, 0x15, 0x2BC80)
            m.put(ENGINE + 0x40, 4, v)
            m.run(0x2BC80, {0x290F0, 0x2BCC7})
    assert m.exit_pc == 0x2BCC7
    assert not m.visits[0x2BA04]
    assert m.visits[0x29E91] == m.visits[0x29DEA] == m.visits[0x29E32] == n
    assert m.visits[0x2A020] == {63: 480, 67: 240}.get(g, 486)
    assert m.visits[0x2BB91] == (1 if early else n - 1)
    assert m.visits[0x2BC67] == int(not early) and m.visits[0x2BC89] == 2 * int(not early)
    assert m.visits[0x2AD19] == int(g in (63, 86, 87))
    assert m.visits[0x29C46] == int(g in (63, 86))
    assert m.stops == [['0x28d42', '0x10']] * 2 * int(stall) + [['0x28d42', '0x15']] * 2 * int(not early)
    assert m.visits[0x28D61] == 126 * int(stall)
    expected = 1 + int(early and g not in (63, 86))
    assert m.visits[0x29C0B] == expected and m.visits[0x29C19] == (0 if g in (67, 90) else expected)
    assert [i for pc, i, _ in m.edge if pc == 0x29C46] == ([2 if early else n] if g in (63, 86) else [])
    assert [i for pc, i, _ in m.edge if pc == 0x2AD19] == {63: [63], 86: [64], 87: [64]}.get(g, [])
    return m


def idle(x):
    # Deliberately hold the earlier predicates false. Only test the scalar
    # rechecks here, not whether the chip can present this combination.
    m = traced(x)
    m.put(ENGINE + 0x40, 4, 0x1007)
    m.put(ENGINE + 0x48, 4, m.get(CUR, 4))
    m.put(ENGINE + 0x4C, 4, 0x80000000)
    m.put(ENGINE + 0xC, 4, 8)
    m.put(ME + 0x2C, 4, 1)
    t = traced(m)
    t.put(ME + 0x2C, 4, 4)
    t.put(REF, 4, 1)
    t.run(0x985F, 0x9807)
    assert not t.stops
    get = m.get
    reads = []

    def mmio(a, w):
        if ENGINE <= a < ENGINE + 0x300 or a == ME + 0x2C:
            reads.append(a)
        return get(a, w)

    m.get = mmio
    m.run(0x985F, 0x290F0)
    for v in (3, 4):
        assert m.regs['r1'] == 0x14
        diagnostic(m, 0x14, 0x9879)
        m.put(ME + 0x2C, 4, v)
        m.run(0x9879, {0x290F0, 0x9886})
        assert m.exit_pc == (0x290F0 if v == 3 else 0x9886)
    m.put(REF, 4, 1)
    m.run(0x9886, 0x9807)
    assert m.stops == [['0x28d42', '0x14']] * 2
    assert reads == [ME + 0x2C] * 3 + [ENGINE + 0xC]
    del m.get
    return dict(
        me_status=[1, 3, 4],
        cr14=m.stops,
        ready_on_entry_cr14=t.stops,
        me_status_and_vdma_reads=list(map(hex, reads)),
    )


def finish(m, g):
    x = traced(restore_caller(m))
    pic = x.get(C + 0x1A8, 4)
    x.put(SHARED + 0x10A, 2, x.get(pic + 0x240, 2))
    x.run(0x2BCC7, 0x9856)
    ptr = x.get(C + 0xF8, 4) + 4
    assert x.get(ME + 0x2C, 4) == 0
    pc = 0x9856
    for i in range(2):
        x.run(pc, 0x290F0)
        assert x.regs['r1'] == 0x1F417
        diagnostic(x, 0x17, 0x2AD5F)
        pc = 0x2AD5F
    x.run(pc, 0x2AD65)
    baseline = x.get(ptr, 4)
    assert (ptr, baseline) == ((0xFF000160, 101600) if g == 67 else (0xFF000208, 103200))
    for pc, a, b in ((0x2AD65, 32, 0), (0x2AD8E, 0, 32)):
        x.put(0xFF02105C, 4, a)
        x.put(0xFF02106C, 4, b)
        x.run(pc, 0x290F0)
        assert x.regs['r1'] == 0x1F417
        diagnostic(x, 0x17, 0x2AD8E)
        assert x.get(ptr, 4) == baseline
    x.put(0xFF02106C, 4, 0)
    x.run(0x2AD8E, 0x985F)
    writes = [value for pc, _, value in x.edge if pc == 0x2AE70] + [x.get(ptr, 4)]
    assert writes == ([102000, 102400, 0xFFFFFFFF] if g == 67 else [103600, 0xFFFFFFFF])
    assert x.edge[-1][0] == 0x2AEB7 and x.get(ME + 0x2C, 4) == 0
    assert x.visits[0x28D61] == 504 and not x.stops
    return dict(
        progress=hex(ptr),
        held=baseline,
        writes=writes,
        cr14=x.stops,
        delay_iterations=x.visits[0x28D61],
        idle=idle(x),
    )


def drain(m, saved, values):
    x = traced(restore_caller(m))
    take_drain(x, saved)
    ptr = x.get(C + 0xF4, 4) + 4
    curr = x.get(C + 0xF8, 4) + 4
    assert (ptr, curr) == (0xFF000208, 0xFF000220)
    assert x.stops == [['0x2930f', None], ['0x29358', None]]
    x.put(ptr - 4, 4, 0xFFFFFFFF)
    x.put(ptr, 4, values[-2])
    x.run(0x2BCC2, 0x290F0, budget=36000)
    assert x.get(curr, 4) == 102400
    assert x.regs['r1'] == 0x1F40C
    diagnostic(x, 0xC, 0x2AFAA)
    target = x.get(C + 0xA0, 4)
    assert target == 104000
    for val in (target - 1, target):
        probe = traced(x)
        probe.put(ptr, 4, val)
        probe.run(0x2AFAA, 0x290F0, budget=36000)
        assert probe.regs['r1'] == (0x1F40C if val < target else 0x6418)
    x.put(ptr - 4, 4, 0)
    x.put(ptr, 4, values[-1])
    x.run(0x2AFAA, 0x290F0, budget=36000)
    assert x.get(curr, 4) == 414400
    assert (x.visits[0x2B216], x.visits[0x2B22C], x.visits[0x2B24C]) == (1, 1, 257)
    assert x.regs['r1'] == 0x6418
    diagnostic(x, 0x18, 0x2B28A)
    assert x.get(DONE, 2) == 0 and x.get(DISPATCH, 2) == 2
    t = traced(x)
    t.run(0x2B28A, 0x290F0)
    assert t.regs['r1'] == 0x6418
    x.put(DONE, 2, x.get(DISPATCH, 2))
    x.run(0x2B28A, 0x2B297)
    x.run(0x2B29A, 0x985F)
    assert x.stops == [['0x2930f', None], ['0x29358', None], ['0x2b297', None]]
    assert x.visits[0x28D61] == 152
    return dict(
        previous=hex(ptr),
        previous_samples=values[-2:],
        threshold=target,
        local=hex(curr),
        local_progress=[102400, 414400],
        done_dispatch=[[0, 2], [2, 2]],
        cr14=x.stops,
        delay_iterations=x.visits[0x28D61],
        idle=idle(x),
    )


def trial(m, info, height, job):
    last = (height - 1) // 32
    saved = history(m, info, job, last)
    snap = {}
    cases = {}
    for g in saved:
        if g == 91:
            continue
        late = columns(saved[g], g)
        early = columns(saved[g], g, True)
        ready = columns(saved[g], g, True, False)
        assert command(early) == command(late) == command(ready)
        assert early.edge == ready.edge
        if g in (63, 86):
            assert command(late) == command(saved[g + 4][1])
        snap[g] = late
        cases[g] = dict(
            dispatch_cr14=saved[g][0].stops,
            source=command(saved[g][1]),
            after=command(late),
            submissions_29e32=late.visits[0x29E32],
            visits_2a020=late.visits[0x2A020],
            sentinel_2ad19_after=[i for pc, i, _ in late.edge if pc == 0x2AD19],
            prefetch_29c46_after={
                key: [i for pc, i, _ in x.edge if pc == 0x29C46]
                for key, x in [('late', late), ('early', early)]
            },
            last_column_stalled_late_clear_cr14=late.stops,
            last_column_stalled_early_clear_cr14=early.stops,
            ready_early_clear_cr14=ready.stops,
            stalled_me_delay_iterations=late.visits[0x28D61],
        )
    tail = finish(snap[last], last)
    result = dict(
        isolated_init_cr14=initialize(m),
        groups=cases,
        direct_launch_without_prefetch=dict(
            group=last, pc='0x2b955', source=command(saved[last][1]), cr14=[]
        ),
        terminal_source_flush=tail,
    )
    if last == 90:
        result['drain_87_to_91'] = drain(snap[87], saved, tail['writes'])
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
            m, info = setup(raw, d, session, packets[0], 0)
            cases[mode] = trial(m, info, host.height, job)
    print(
        json.dumps(
            dict(
                scope=__doc__,
                fps_q16=session['fps_q16'],
                bitrate_bps=session['bitrate_bps'],
                cr14_format='[PC before mtcr 0, diagnostic reason or null]. 0x28d42 skips mtcr and wait, synthetic resume at 0x28d47.',
                bypassed_optional_mtcr_wait=['0x2b4da', '0x2be6c'],
                controls='Early clears SRC_CTRL.bit2 after two ME submissions. Late holds it through the final column. Stalled holds EQ, then DQ.bit31, then ME; flush also holds the two SDMA status fields individually.',
                yc_read_return_proven=False,
                measured_slack_us=None,
                cases=cases,
            ),
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
