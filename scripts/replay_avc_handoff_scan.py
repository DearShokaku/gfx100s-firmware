"""Trace the last AVC source group and the extra reference-output group on GFX100S 2.13.

Use controlled first winners, prior retirement, counter origins, device reads,
DBL availability, row credit and wakeups. A cooperative schedule probes data
dependencies only. There is no YC bus or elapsed time model.
"""

import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_handoff_mail import schedule
from replay_avc_live_stripe_tail import PRIVATE as P
from replay_avc_live_stripe_tail import WORKER
from replay_avc_mbi_output import (
    DBL,
    ENTRY_SIZE,
    output_wake,
    read_bytes,
    receive_worker,
    reference,
    scan_pair,
    shared,
    wake,
)
from replay_avc_mbi_stream import stream
from replay_avc_progress import FLUSH, ME, ROW, SDMA
from replay_avc_row_dma import PICTURE
from replay_avc_row_dma import ROW as LANES
from replay_avc_row_dma import WORKER as TRANS
from replay_avc_sdma_sources import queues
from replay_avc_src_join import CREDIT, DONE, RAW, TAIL, begin_row
from replay_avc_src_join import READY as REPORT
from replay_avc_src_reissue import arm_job, clone, experiment
from replay_avc_trf_join import ISSUED, READY
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

MAIL = CORE + 0xCAC
ID = 0xFF02B000


def continuation(q, g, packets):
    # Seed session fields with this lane's initial job. Normalize the
    # local watermarks after an already drained prefix, preserving flags.
    pic = packets[0, g]
    old = read_bytes(q, MAIL, ENTRY_SIZE)
    assert pic[0] == old[0] + 1 and pic[1:] == old[1:]
    q.put(MAIL, ENTRY_SIZE, int.from_bytes(pic, 'little'))
    core = g % 4
    first = packets[0, core]
    assert first[0] == 0
    m = receive_worker(q.program, q.decode, first, mailbox_slot=0)
    reference(m, first[0x258], 0x60000000)
    m.regs.update(r11=P, r10=WORKER, r13=0, sp=STACK)
    m.run(0x38616, 0x38B8F)
    m.run(0xA5FF, 0xA857)
    m.put(ID, 4, core)
    m.put(MAIL, ENTRY_SIZE, int.from_bytes(pic, 'little'))
    m.put(0x441B0, 8, 0)
    m.put(CORE + 0x2E0, 4, 1)
    m.regs.update(r11=P, r10=WORKER, r2=0, sp=STACK)
    marks = m.run(0x3859D, 0x3861E, watch={0x38ADA, 0x38616, 0x3861A})
    assert [pc for pc, _, _ in marks] == [0x38616, 0x3861A]
    assert read_bytes(m, P + 0x174, ENTRY_SIZE) == pic
    assert m.get(0x441B0, 4) == m.get(CORE + 0x2E4, 4) == 1
    m.run(0x3861E, 0x388E3)
    for off in (0xD8, 0xE4, 0xE8, 0xF0, 0xFC, 0xC20):
        m.put(SDMA + off, 4, 0)
    m.put(DBL + 8, 4, 1)
    for a in range(0x441B8, 0x441C8, 4):
        m.put(a, 4, 0)
    assert m.get(P + 6, 2) == 2 * g and m.get(WORKER + 0x61, 1) == 0
    assert m.get(ENGINE + 0x1C0, 4) == 0
    return m, m.get(P + 0x184, 2)


def active_trans(q, g, packets):
    t = clone(q)
    core = g % 4
    first = packets[0, core]
    t.put(MAIL, ENTRY_SIZE, int.from_bytes(first, 'little'))
    begin_row(t, core)
    t.run(0x2D351, 0x30295)
    assert t.regs['r2'] == 2 * core
    t.regs.update(r7=TRANS, r13=PICTURE)
    t.run(0x302B0, 0x30302)
    t.put(MAIL, ENTRY_SIZE, int.from_bytes(packets[0, g], 'little'))
    t.regs.update(r0=0, r11=PICTURE, r13=TRANS, r5=CORE, sp=STACK)
    t.run(0x2D2E6, 0x2D30A)
    path = t.run(0x2D32A, 0x2D3DD, watch={0x2D361, 0x30295})
    assert [pc for pc, _, _ in path] == [0x2D361]
    assert t.get(TRANS + 0x78, 4) == g
    assert t.get(TRANS + 0x5C, 4) == 400 and t.get(TRANS + 0x60, 4) == 56
    assert t.get(TRANS + 0x7C, 4) == t.get(PICTURE + 0x1C0, 4)
    t.regs.update(r5=CORE, r13=TRANS, r11=PICTURE, r8=LANES, sp=STACK)
    return t


def retry(m, code):
    # With a nonzero high field the firmware delays and retries without
    # sleeping at +37AB3. Only the performance-counter samples are supplied.
    assert m.regs['r1'] == code & 255 and m.regs['r13'] == code >> 8
    m.regs['r3'] = 10
    marks = m.run(0x37A80, 0x37ABE, watch={0x37AB3, 0x37B02})
    assert [pc for pc, _, _ in marks] == [0x37B02]
    m.regs['r3'] = 13
    return 0x37AC1


def drain(q, samples, packets):
    m, n = continuation(q, 91, packets)
    t = active_trans(q, 91, packets)
    path = t.run(0x2D512, 0x301BD, watch={0x3023A, 0x2CF79})
    assert [a for a, _, _ in path] == [0x3023A]
    assert n == 243 and samples[-2:] == [103200, 103600]
    assert m.get(P + 0xD4, 1) == m.get(ENGINE + 8, 4) == 1
    ptr = t.regs['r9']
    xptr = m.get(P + 0xE8, 4)
    assert ptr == 0xFF000204 and xptr == 0xFF00021C
    t.put(ptr, 4, samples[-2])
    get, put = m.get, m.put
    writes = []
    reads = Counter()

    def read(a, w):
        if a >= SDMA:
            reads[a] += 1
        if shared(a):
            return t.get(a, w)
        return get(a, w)

    def write(a, w, v):
        if a >= SDMA or xptr <= a < xptr + 8:
            writes.append((a, v))
        if shared(a):
            t.put(a, w, v)
        else:
            put(a, w, v)

    m.get, m.put = read, write
    tp = 0x301BD
    xp = 0x388E3
    stat = Counter()
    col = 0
    for i in range(100):
        while tp != 0x2D622:
            t.run(tp, {0x2C2C0, 0x301EC, 0x2D622})
            tp = t.exit_pc
            if tp == 0x2D622:
                break
            if tp == 0x301EC:
                assert t.regs['r2'] == 0
                tp = 0x301EF
                col += 1
                continue
            code = t.regs['r0']
            stat['t' + hex(code)] += 1
            if code == 0xFA0D:
                assert col == 242 and t.regs["r13"] == 103600 and not t.get(CREDIT, 1)
                for level, stop in [(103599, 0x2C2C0), (0xFFFFFFFF, 0x301EC)]:
                    probe = clone(t)
                    probe.put(ptr, 4, level)
                    probe.run(0x301BD, {0x2C2C0, 0x301EC})
                    assert probe.exit_pc == stop
                t.put(ptr, 4, samples[-1])
            else:
                assert code == 14
            tp = t.regs['lr'] - LOAD_BASE
            break
        while xp != 0x389C8:
            m.run(xp, {0x376FD, 0x37797, 0x377A6, 0x37885, 0x3822F, 0x37A7D, 0x379BC, 0x389C8}, budget=25000)
            xp = m.exit_pc
            if xp == 0x379BC:
                assert m.regs["r4"] == 0
                xp = 0x379BF
                continue
            if xp == 0x37A7D:
                reason = m.regs["r1"]
                stat['x' + hex(reason)] += 1
                xp = output_wake(m, reason)
                break
            if xp == 0x389C8:
                break
            op, reg = m.decode(xp)[1].split()
            assert op in ("sextb", "sexth")
            mask = 0xFF if op == 'sextb' else 0xFFFF
            v = m.regs[reg] & mask
            m.regs[reg] = v if v <= mask // 2 else v | (0xFFFFFFFF - mask)
            xp += 2
        if tp == 0x2D622 and xp == 0x389C8:
            break
    del m.get, m.put
    m.memory.update((a, v) for a, v in t.memory.items() if shared(a))
    assert tp == 0x2D622 and xp == 0x389C8 and col == n
    assert stat['t0xfa0d'] == 1 and t.get(CREDIT, 1) == m.get(CREDIT, 1) == 0
    assert [t.get(a, 2) for a in (ME, ROW, FLUSH, READY, ISSUED)] == [n, n, n, n, n + 16]
    assert not any(ENGINE <= a < ENGINE + 0x400 for a in reads)
    assert [v for a, v in writes if a == xptr] == samples + [0xFFFFFFFF]
    assert [v for a, v in writes if a == xptr + 4] == [0xFFFFFFFF]
    dbl = [v for a, v in writes if a == DBL + 0x10]
    assert len(dbl) == 248 and all(dbl[:-4]) and dbl[-4:] == [0] * 4
    preloads = [v for a, v in writes if a == SDMA + 0x5B0]
    assert len(preloads) == n and not any(a in (SDMA + 0x5D4, SDMA + 0x5E4, SDMA + 0x5FC) for a, _ in writes)
    return (
        m,
        t,
        dict(
            previous_word=hex(ptr),
            wait_after_columns=242,
            threshold=103600,
            sdma_preloads=len(preloads),
            last_preload=hex(preloads[-1]),
            dbl_commands=len(dbl),
            progress=hex(xptr),
            waits=stat,
        ),
    )


def activate(m, g, prev):
    assert m.get(WORKER + 0x61, 1) == m.get(DONE, 2) == 0 and m.get(CREDIT, 1) == int(g != 91)
    assert m.get(ID, 4) == g % 4
    # Prefix assigned slot 0. Keep only the local counters of the active
    # groups; prefix contributions to the bitmap and timestamps are zero.
    m.put(0xFF02A004, 4, 0)
    m.put(TAIL, 4, prev)
    m.put(SHARED + 0x109, 1, 0)
    m.put(REPORT, 1, 1)
    m.put(RAW, 4, m.get(P + 0x350, 4))
    m.put(RAW + 0x1C, 4, m.get(P + 0x360, 4))
    marks = m.run(0x389C8, 0x38969, watch={0x389CD, 0x389DA, 0x37D2D})
    assert [p for p, _, _ in marks] == [0x389CD] + [0x389DA] * 18
    assert read_bytes(m, WORKER, 72) == read_bytes(m, P + 0x1B8, 72)
    assert m.get(P + 0x176, 2) == int(g == 90)
    assert m.get(WORKER + 0x5E, 1) == int(m.get(P + 0x176, 2) == 0)
    fields = [m.get(WORKER + a, w) for a, w in ((0x5C, 2), (0x5E, 1), (0x61, 1), (0x63, 1), (0x66, 1))]
    assert fields == [g, int(g != 90), 1, g & 15, 0], fields
    assert m.get(ENGINE + 0x1C0, 4) == 0
    assert m.get(P + 0x10C + 0x62, 1) == 0
    return dict(core=m.get(ID, 4), header=hex(m.get(P + 0x174, 1)), group_terminal_active_ticket_skip=fields)


def zero(m, start):
    marks = m.run(start, 0x37E34, watch={0x37D2D, 0x37D35, 0x37D1A, 0x37DC3})
    assert [pc for pc, _, _ in marks] == [0x37D2D]
    assert m.get(WORKER + 0x61, 1) == 1 and m.get(REPORT, 1) == 1
    wake(m)
    return 0x37E6A


def resume(m, pc, until):
    ops = {0x37B34, 0x37B4F, 0x11CE1, 0x11D1A, 0x11D2A, 0x11DDB, 0xA5D7, 0x379BC, 0x37885}
    hits = []
    for _ in range(80):
        marks = m.run(
            pc,
            ops | {until},
            watch={0x37D2D, 0x37D35, 0x37B5E, 0x37E0C, 0x37DC3, 0xA5C1, 0x37D1A, 0x37B7C, 0x37B22},
            budget=15000,
        )
        hits.extend(loc for loc, _, _ in marks)
        pc = m.exit_pc
        if pc == until:
            return hits
        size, asm = m.decode(pc)
        if pc in (0x37B34, 0x37B4F, 0x37885):
            op, reg = asm.split()
            sign = {'sextb': 128, 'sexth': 32768}[op]
            m.regs[reg] = (((m.regs[reg] & (2 * sign - 1)) ^ sign) - sign) & 0xFFFFFFFF
        elif pc in (0x11CE1, 0x11D1A):
            assert asm.startswith(('mfcr', 'clri'))
            m.regs['r11' if pc == 0x11CE1 else 'r3'] = 0
        else:
            assert asm.startswith(('mtcr', 'seti'))
        pc += size
    raise RuntimeError('Unexpected wait in stripe retirement')


def passed(m, g):
    assert m.get(WORKER + 0x5C, 2) == g
    m.put(ENGINE + 0x1C0, 4, 1)
    m.put(ENGINE + 0x1A8, 4, g)
    return 0x37E6A


def details(m):
    return [hex(m.get(TAIL, 4)), m.get(REPORT, 1), m.get(DONE, 2), hex(m.get(RAW + 8, 4))]


def peer(m, done):
    # Relay shared words only. Core-local readiness is never forwarded.
    for a in [TAIL, SHARED + 0x204, SHARED + 0x208, SHARED + 0x109, *range(RAW, RAW + 68, 4)]:
        size = 1 if a == SHARED + 0x109 else 4
        m.put(a, size, done.get(a, size))


POLL = [0x37D2D, 0x37D35, 0x37B22]
COMMIT = [0x37B7C, 0x37DC3, 0xA5C1, 0x37D1A]


def retire(m, pc):
    # Isolate only the dispatch predicate. Do not execute the publisher
    # in the modified fork. Preserve the original worker for the real path.
    seen = resume(m, pc, 0x37CE6)
    flag = m.get(WORKER + 0x5E, 1)
    assert m.regs['r6'] == WORKER and flag in (0, 1)
    for bit in (0, 1):
        v = clone(m)
        v.put(WORKER + 0x5E, 1, bit)
        v.run(0x37CE6, {0x37DC3, 0x37CEF})
        assert v.exit_pc == (0x37DC3 if bit else 0x37CEF)
    return seen + resume(m, 0x37CE6, 0x3896E)


def test(saved, g, packets):
    q = queues(*saved[g], g)[0]
    initial = continuation(clone(q), g, packets)
    ts = active_trans(q, g, packets)
    ts.run(0x2D512, 0x2CF79)
    _, lanes = stream(q, g)
    state = {}
    result = dict(last_source_group=g, lower_bounds_ms=dict(last_row=None, all_yc=None))
    prev = (g * 2 << 16) | ((g - 1) & 15)

    def waiting(m, link):
        # A deliberately eager peer. The source worker is still at DBL_LDR.
        # Only actual progress publications feed the second row loop.
        assert link.ptr == 0xFF000204 and m.get(link.ptr, 4) == 103600
        assert link.snapshot()['owned_words'] == 5 and not m.get(WORKER + 0x61, 1)
        d, t, info = drain(clone(saved[91][1]), link.progress, packets)
        result['peer'] = dict(**info, at_source_wait=link.snapshot(), active=activate(d, 91, prev))
        zero(d, 0x38969)
        state['late'] = clone(d)
        marks = resume(d, passed(d, 91), 0x37A7D)
        assert marks == POLL and d.regs['r13'] == 1000 and d.regs['r1'] == 21
        assert d.get(WORKER + 0x61, 1) == 0 and d.get(REPORT, 1) == 1
        d.put(ENGINE + 0x1C0, 4, 0)
        t.run(0x2D622, 0x2D626)
        assert t.get(CREDIT, 1) == 1
        for c in [d, state['late']]:
            c.put(CREDIT, 1, t.get(CREDIT, 1))
        marks += resume(d, retry(d, 0x3E815), 0x37A7D)
        assert marks == POLL + [0x37B5E] and d.regs['r1'] == 6
        assert d.get(TAIL, 4) == prev and d.get(REPORT, 1) == 1
        marks += resume(d, retry(d, 0x6406), 0x37A7D)
        assert marks == POLL + [0x37B5E, 0x37E0C] and d.get(REPORT, 1) == 1
        assert d.get(DONE, 2) == 0 and d.get(ENGINE + 0x1C0, 4) == 0
        result['peer'].update(
            early_samples=[0, 1],
            held_at_zero_after_pass=True,
            wait_arguments=['0x3e815', '0x6406', '0x6406'],
            early_before_previous_tail=list(map(hex, marks)),
        )
        state['early'] = d

    m, row = scan_pair(
        q, g, lanes, True, initial=initial, on_dbl_wait=waiting if g == 90 else None, row_source=ts
    )
    active = activate(m, g, prev)
    zero(m, 0x38969)
    zero(m, 0x37E6A)
    path = retire(m, passed(m, g))
    assert path == POLL + [0x37B5E] + (COMMIT if g == 67 else [0x37B7C, 0x37D1A])
    assert m.get(TAIL, 1) == g & 15 and m.get(REPORT, 1) == 1 + int(g == 67)
    assert m.get(DONE, 2) == 1
    result['source'] = dict(
        active=active,
        numeric_and_sentinel=row['numeric_and_sentinel'],
        samples=[0, 0, 1],
        after_pass=list(map(hex, path)),
        tail_report_done_mask=details(m),
    )
    if g == 90:
        assert m.get(0xFF000204, 4) == 0xFFFFFFFF
        for name, d in state.items():
            peer(d, m)
            if name == 'early':
                pc = retry(d, 0x6406)
                expected = [0x37E0C] + COMMIT
            else:
                # Even after the previous tail arrives, a zero on this
                # lane keeps its own active job from entering the report.
                zero(d, 0x37E6A)
                pc = passed(d, 91)
                expected = POLL + [0x37B5E] + COMMIT
            marks = retire(d, pc)
            assert marks == expected and d.get(0xFF000204, 4) == 0
            assert d.get(TAIL, 1) == 11 and d.get(REPORT, 1) == 2 and d.get(DONE, 2) == 1
            result['peer'][name] = dict(
                remaining_path=list(map(hex, marks)),
                tail_report_done_mask=details(d),
                status_at_return=d.get(ENGINE + 0x1C0, 4),
            )
        assert details(state['early']) == details(state['late'])
    result['isolated_worker_5e_dispatch'] = {'0': '0x37cef', '1': '0x37dc3'}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run with assertions enabled.')
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    startup = session_options(segments, profile, 'H.264', 1, 1)
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in (
            "stock_5E",
            'A1_custom_crop_and_target_3882x2912',
        ):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            mail = schedule([(clone(m), info)], job)
            saved = {}
            experiment(
                m, info, host.height, job, observe=lambda g, a, b, saved=saved: saved.update({g: (a, b)})
            )
            g = (host.height - 1) // 32
            cases[mode] = test(saved, g, mail)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == '__main__':
    main()
