"""GFX100S 2.13 AVC OUTPUT SDMA channel setup and five terminal scan positions.

DAT replay with normalized earlier cursors, synthetic one-word MBI records,
queue samples and wakeups. The status inputs test software dependencies.
No peripherals, YC transactions, bus ordering or physical time are simulated.
"""

import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_live_stripe_tail import ENTRY_SIZE
from replay_avc_progress import E4, FC, FLUSH, ME, ROW, SDMA, P, service
from replay_avc_row_dma import RingRun
from replay_avc_sps_slot import read_bytes
from replay_avc_src_reissue import arm_job, clone, experiment
from replay_avc_stripe_ready import output_setup
from replay_avc_yc_group import CORE, ENGINE, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import (
    build_decoder,
    program_decoder,
    read_avc_program,
    read_program_region,
)
from replay_stock_encoder_options import session_options

DBL = 0xFF180000
E8, F0 = SDMA + 0xE8, SDMA + 0xF0
CREDIT = CORE + 0x2D4
CONFIG = (0x09E10000, 0x0A010000)


def setup_channels(snapshot):
    m = clone(snapshot)
    m.regs.update(r0=P, sp=STACK)
    for a in (0xFF02A004, 0xFF02A008):
        m.put(a, 4, 0x302)
    m.put(SDMA + 0xD8, 4, 0)
    m.put(E4, 4, 0)
    get, put = m.get, m.put
    trace = []
    reads = Counter()

    def read(a, w):
        if a in (E8, F0):
            reads[a] += 1
            v = (8, 8, 0xE0)[reads[a] - 1]
            trace.append((a - SDMA, v))
            return v
        return get(a, w)

    def write(a, w, v):
        if SDMA <= a < SDMA + 0xC00:
            trace.append((a - SDMA, v))
        put(a, w, v)

    m.get, m.put = read, write
    pc = 0x38B8F
    for stop in (0xA889, 0xA8BC, 0xA90B, 0xA93E, 0x38AF2):
        m.run(pc, stop)
        if stop != 0x38AF2:
            assert m.decode(stop)[1].split()[0] == 'mtcr'
            pc = stop + 3
    del m.get, m.put
    summary = []
    for lane in (0, 1):
        s = 0xE8 + 8 * lane
        dev = 0x10 + lane
        c = 29 + lane
        expected = [
            (s + 0x200, 3),
            (s, 8),
            (s, 8),
            (s, 0xE0),
            (s + 0x200, 4),
            (s + 0x204, 4),
            (0xA00 + 4 * dev, 0),
            (0x800 + s, 0),
            (0x804 + s, CONFIG[lane]),
        ]
        assert trace[lane * 9 : lane * 9 + 9] == expected
        off = 0x408 + 16 * c
        assert trace[18 + lane * 2 : 20 + lane * 2] == [(off, dev), (off + 4, 0x23000000)]
        # Independent generic initializer. A matching input, not a recovered caller.
        x = clone(m)
        x.regs.update(r0=STACK + 0x200)
        x.put(STACK + 0x200, 1, c)
        x.put(STACK + 0x201, 1, dev)
        packed = 0x2787 + lane * 0x80
        x.put(STACK + 0x202, 2, packed)
        x.put(SDMA + 0x804 + s, 4, 0)
        x.put(SDMA + s, 4, 0)
        x.run(0x13815, 0x13875)
        assert x.get(SDMA + 0x804 + s, 4) == CONFIG[lane]
        summary.append(
            {
                'channel': c,
                'status0': hex(SDMA + s),
                'configuration': hex(CONFIG[lane]),
                'generic_test_word': hex(packed),
                'destination': [hex(dev), '0x23000000'],
            }
        )
    assert [get(SDMA + off, 4) for off in (0x5B8, 0x5BC, 0x5C0, 0x5C4)] == [
        0x1C,
        0xA3000000,
        0x1D,
        0xA3000000,
    ]
    return summary


def diagnostics(snapshot):
    m = clone(snapshot)
    m.regs.update(sp=STACK)
    m.put(DBL + 8, 4, 123)
    m.run(0xB760, 0xB76C)
    m.run(0xB77C, 0xB783)
    assert m.regs['r1'] == 123 and m.program.startswith(b'SOC_DBL.STATUS ', m.regs['r0'] - LOAD_BASE)
    m.run(0xBDAA, 0xAFCC)
    assert m.program.startswith(
        b'  SDMA   status0    status1   | srclen  dstlen | dev# pending', m.regs['r0'] - LOAD_BASE
    )
    for i in range(64):
        m.put(SDMA + 4 * i, 4, 0)
        m.put(SDMA + 0xA00 + 4 * i, 4, i + 4)
    for lane in (0, 1):
        m.put(E8 + 8 * lane, 4, 0x20)
        m.put(E8 + 4 + 8 * lane, 4, 0x40)
        m.put(SDMA + 0x5D4 + 16 * lane, 4, 0x1000004)
        m.put(SDMA + 0x5DC + 16 * lane, 4, 0x23000000)
    m.run(0xBDB7, 0xBDBB)
    for i in range(32):
        m.run(0xBDBB, 0xAFCC)
        assert m.regs['r1'] == i
        dst, d0, p0, d1, p1 = [m.get(m.regs['sp'] + 4 * k, 4) for k in range(5)]
        assert [d0, d1] == [2 * i, 2 * i + 1] and [p0, p1] == ([d0 + 4, d1 + 4] if i < 28 else [0, 0])
        assert dst == 0xFFFFFFFF and m.regs['r4'] == (4 if i in (29, 30) else 0xFFFFFFFF)
        if i in (29, 30):
            assert (m.regs['r2'], m.regs['r3']) == (0x20, 0x40)
    return {'channel_29_30_src_len': 4, 'channel_29_30_dst_len': -1, 'pending_16_17_dump_row': 8}


def hevc_control(program, decode):
    # Same packed control on another channel, with different destination fields.
    m = RingRun(program, decode)
    for i in (0x54, 0x58):
        m.put(SDMA + i, 4, 0)
    m.run(0xA4BD, 0xA4DF)
    m.run(0xA4E2, 0xA524)
    m.run(0xA527, 0xA539)
    assert [m.get(SDMA + i, 4) for i in (0x858, 0x85C, 0x4B8, 0x4BC)] == [0, CONFIG[1], 0x33, 0xA3000000]
    return {'channel': 11, 'configuration': hex(CONFIG[1]), 'destination': ['0x33', '0xa3000000']}


def tail(after, g):
    pic = read_bytes(after, CORE + 0xCAC, ENTRY_SIZE)
    m, _ = output_setup(after.program, after.decode, pic, 0x60000000)
    del m.put
    config = setup_channels(m)
    dump = diagnostics(m)
    m.regs.update(r11=P, sp=STACK)
    m.run(0x387F3, 0x388E3)
    n = m.get(P + 0x184, 2)
    rows = m.get(P + 0x186, 2) - 2 * g
    assert (n, rows) == ((240, 1) if g == 67 else (243, 2))
    assert m.get(P + 2, 2) == 4 * n + 1 and m.get(P + 6, 2) == g * 2
    assert m.get(P + 0x98, 4) == n and m.get(P + 0x9C, 4) == 2 * g + rows
    for a in (FC, E4, ENGINE + 0x1C0):
        m.put(a, 4, 0)
    for i in range(1, n - 1):
        for a in (ME, FLUSH, ROW):
            m.put(a, 2, i)
        service(m, True)
    service(m, False)
    for a in (ME, FLUSH, ROW, CORE + 0x1946):
        m.put(a, 2, n)
    m.put(CORE + 0x1944, 2, n + 16)
    # Earlier D8 submissions have advanced to the last real column.
    m.put(P + 0xFC, 2, n - 1)
    m.put(P + 0xD6, 2, n + 15)
    for off in (0xEC, 0xB4):
        m.put(P + off, 4, (n + 15) * 400)
    for lane in range(rows):
        m.put(0x441B8 + 8 * lane, 4, 10)
        m.put(0x441BC + 8 * lane, 4, 10)
        m.put(P + 0x3FC + lane, 1, 1)
        m.put(CREDIT + 8 * lane, 4, 10)
        m.put(CREDIT - 4 + 8 * lane, 4, 12 + lane)
        for j in range(11, 12 + lane):
            m.put(CORE + 0x8AC + lane * 0x100 + 4 * j, 4, 0x1000000 + j)
        for col in (n - 2, n - 1):
            m.put(CORE + 0x194C + 2 * (col & 7) + lane, 1, 1)
            m.put(CORE + 0x1020 + 128 * lane + 8 * (col & 7), 8, 0)
    for a in range(CORE + 0x1198, CORE + 0x1198 + 56 * 32):
        m.put(a, 1, 0)
    m.put(P, 2, (n - 1) * 4)
    m.put(P + 4, 2, n - 1)
    m.put(P + 8, 1, 0)
    m.put(DBL + 8, 4, 1)
    m.put(SDMA + 0xC20, 4, 0)
    m.regs.update(r0=P, sp=STACK, lr=0)
    return m, n, rows, config, dump


def run(m, start, stop):
    special = {0x376FD, 0x37797, 0x377A6, 0x37885, 0x3822F}
    for _ in range(100):
        m.run(start, special | {stop}, budget=25000)
        if m.exit_pc == stop:
            return
        op, r = m.decode(m.exit_pc)[1].split()
        assert op in ('sexth', 'sextb')
        sign = 128 if op == 'sextb' else 32768
        m.regs[r] = (((m.regs[r] & (2 * sign - 1)) ^ sign) - sign) & 0xFFFFFFFF
        start = m.exit_pc + 2
    raise RuntimeError(hex(start))


def dbl_stall(m, start, ptr, n):
    # The wait runs the service first. At the second +3846C this can raise
    # numeric progress before the final F0 recheck, even with VDMA+1C0 zero.
    m.put(DBL + 8, 4, 0)
    m.put(0xFF02B004, 4, 123)
    run(m, start, 0x37A7D)
    assert m.get(ptr, 4) == (n + 16) * 400 and m.get(DBL + 12, 4) == 1
    m.regs['r3'] = 10
    run(m, 0x37A80, 0x37AB0)
    assert m.get(CORE + 0x19A0, 4) == 123 and m.get(CORE + 0x19A8, 1) == 11
    d = clone(m)
    del d.get, d.put
    d.regs.update(sp=STACK, r12=0, r0=LOAD_BASE + 0x39200)
    d.run(0x1C5, 0x1DA)
    d.run(0xB8C9, 0xB67E)
    d.run(0xB67E, 0xB6C7)
    for reg, name in (('r2', b'OUTPUT\0'), ('r3', b'DBL_LDR\0')):
        assert d.program.startswith(name, d.regs[reg] - LOAD_BASE)
    assert m.decode(0x37AB3)[1] == 'wait'
    run(m, 0x37AB5, 0x37ABE)
    m.regs['r3'] = 20
    run(m, 0x37AC1, 0x37EF6)
    assert m.get(CORE + 0x19A8, 1) == 0
    m.put(DBL + 8, 4, 1)


def replay(base, n, rows, blocked):
    m = clone(base)
    ptr = m.get(P + 0xE8, 4)
    # Nonzero status1 and diagnostic pending words are independent controls.
    for off in (0xEC, 0xF4, 0xA40, 0xA44):
        m.put(SDMA + off, 4, 0xE0)
    reads = Counter()
    get, put = m.get, m.put
    acks = []
    commands = []
    dbl = []
    progress = []

    def read(a, w):
        if a >= SDMA:
            reads[a] += 1
        if a in (E8, F0):
            lane = int(a == F0)
            # No intervening credit return during any of the three retries.
            assert get(CREDIT + 8 * lane, 4) == 10 + (reads[a] - 1) // 4
            val = (0x20, 0x40, 0x80, 8)[(reads[a] - 1) % 4]
            put(a, 4, val)
            return val
        if a == SDMA + 0xD8:
            return 0x80 if reads[a] < 3 else 0x60
        return get(a, w)

    def write(a, w, v):
        x, y = get(P + 4, 2), get(P + 8, 1)
        if a in (CREDIT, CREDIT + 8):
            assert a == CREDIT + 8 * y and get(E8 + 8 * y, 4) == 8
            acks.append([x, y, v])
        elif a in (SDMA + 0x5D4, SDMA + 0x5E4):
            assert a == SDMA + 0x5D4 + 16 * y and v == 0x1000004
            commands.append([x, y])
            put(E8 + 8 * y, 4, 0x20)  # held until the next modeled poll
        elif a == SDMA + 0x5B4:
            assert reads[SDMA + 0xD8] == 3
        elif a == DBL + 0x10:
            dbl.append([x, y, v])
        elif a == ptr:
            progress.append([v, len(acks), len(dbl)])
        put(a, w, v)

    m.get, m.put = read, write
    if blocked == 'before_flush':
        run(m, 0x37F1C, 0x3846C)
        run(m, 0x3846C, 0x3846F)
        run(m, 0x3846F, 0x3846C)
        run(m, 0x3846C, 0x381EB)
        assert get(ptr, 4) == (n + 15) * 400
        dbl_stall(m, 0x381EB, ptr, n)
        assert get(CREDIT, 4) == 12 and len(dbl) == 3
        if rows == 2:
            assert get(CREDIT + 8, 4) == 12 and get(F0, 4) == 0x20
        run(m, 0x37EF6, 0x383C5)
    else:
        run(m, 0x37F1C, 0x383C5)
    assert reads[E8] == 8 and reads[F0] == 12 * (rows - 1)
    assert not any(reads[SDMA + i] for i in (0xEC, 0xF4, 0xA40, 0xA44))
    assert reads[SDMA + 0xD8] == 3 and get(P + 0xFC, 2) == n
    assert [v[:2] for v in dbl[:5]] == [[n - 1, 0], [n - 2, 1], [n, 0], [n - 1, 1], [n, 1]]
    assert all(v[2] for v in dbl[:5]) and [v[2] for v in dbl[5:]] == [0] * 4
    assert commands == [[n - 1, 0]] + [[n - 2, 1], [n - 1, 1]] * (rows - 1)
    assert acks == (
        [[n - 1, 0, 11], [n, 0, 12]]
        if rows == 1
        else [[n - 1, 0, 11], [n - 2, 1, 11], [n, 0, 12], [n - 1, 1, 12], [n, 1, 13]]
    )
    if blocked == 'after_zeroes':
        dbl_stall(m, 0x383C5, ptr, n)
        run(m, 0x37EF6, 0x37A1C)
    elif blocked in ('e4', 'fc'):
        key = E4 if blocked == 'e4' else FC
        put(key, 4, 0x20)
        run(m, 0x383C5, 0x379E5)
        assert get(ptr, 4) == (n + 15) * 400 and get(P + 0xD8, 2) == n - 1 and get(P + 0x104, 2) == n
        put(key, 4, 0)
        run(m, 0x379E5, 0x37A1C)
    else:
        run(m, 0x383C5, 0x37A1C)
    assert get(ptr, 4) == (n + 16) * 400 and not get(DBL + 12, 4)
    run(m, 0x37A1C, 0x383E0)
    assert [v[0] for v in progress] == [(n + 15) * 400, (n + 16) * 400, 0xFFFFFFFF]
    assert progress[1][1:] == ([2 * rows, 3] if blocked == 'before_flush' else [len(acks), 9])
    assert progress[-1][1:] == [len(acks), 9]
    assert reads[ENGINE + 0x1C0] >= 5 and not get(ENGINE + 0x1C0, 4)
    return {
        'commands': commands,
        'credit_x_phase_value': acks,
        'writes_progress_creditcount_dblcount': progress,
        'vdma_1c0_zero_polls': reads[ENGINE + 0x1C0],
    }


def trial(after, group):
    m, n, rows, config, dump = tail(after, group)
    tests = {name: replay(m, n, rows, name) for name in ('ready', 'before_flush', 'after_zeroes', 'e4', 'fc')}
    return {
        'group': group,
        'setup': config,
        'dump': dump,
        'terminal': tests,
        'lower_bounds_ms': {'last_row': None, 'all_yc': None},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run without -O so replay assertions are active.')
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    startup = session_options(segments, profile, 'H.264', 1, 1)
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        hevc = read_program_region(args.dat)[:0x38080]
        control = hevc_control(hevc, program_decoder(lib, hevc))
        decode = program_decoder(lib, program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            saved = {}
            experiment(m, info, host.height, job, observe=lambda g, a, b, saved=saved: saved.update({g: b}))
            group = (host.height - 1) // 32
            cases[mode] = trial(saved[group], group)
    print(json.dumps({'scope': __doc__, 'hevc': control, 'cases': cases}, indent=2))


if __name__ == '__main__':
    main()
