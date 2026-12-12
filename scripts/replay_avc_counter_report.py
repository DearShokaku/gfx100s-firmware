"""Trace three AVC counters through the GFX100S 2.13 OUTPUT report and PROCESSED FIFO.

Pictures, geometry and counter arithmetic use firmware code. Free dispatch space,
rotating lanes, independent geometry setup, reference storage, ready status, local
credit, counter stimuli, queue locks and completed backend flags are controls.
A1 is a synthetic geometry. The summaries give algebraic transformations only.
They contain no live device traffic or per-source transaction attribution.
"""

import argparse
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import unicorn
from rasc_frame_validation import LOAD_BASE, MASK32
from replay_avc_handoff_receipt import transfer, output, dispatch_picture
from replay_avc_input_release import FRAME, STEP, QUEUE, packets_from, shared_receiver
from replay_avc_live_stripe_tail import WORKER, PRIVATE, END
from replay_avc_master_gates import replay_master
from replay_avc_sps_slot import GLOBAL, read_bytes
from replay_avc_src_join import CREDIT, DONE, RAW, READY, TAIL
from replay_avc_src_reissue import clone
from replay_encoder_completion import STATUS_FIFO
from replay_avc_stripe_ready import output_setup
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

RD, WR, STAT = 0xFF02B020, 0xFF02B024, ENGINE + 0x1A8
OFFSETS = (0xC, 0x14, 0x28)
BASELINES = (CORE + 0x128, CORE + 0x130)


def triple(m, base, offsets=OFFSETS):
    return [m.get(base + i, 4) for i in offsets]


def worker(program, decode, pic, seq, g, n, prior):
    # Re-enter setup for each captured local picture, skipping pixel and task loops.
    w, _ = output_setup(program, decode, pic, 0x60000000)
    del w.put
    ticket = seq * n + g
    lane = ticket % 4
    assert w.get(WORKER + 0x5C, 2) == g and w.get(WORKER + 0x63, 1) == ticket & 15
    assert w.get(WORKER + 0x50, 4) == seq and w.get(WORKER + 0x66, 1) == 0
    mb = w.get(PRIVATE + 0x98, 4)
    assert mb == w.get(PRIVATE + 0x184, 2) == (240 if n == 68 else 243)
    assert w.get(WORKER + 0x58, 4) == mb << 5
    w.put(CREDIT, 1, ticket // 4 + 1)
    w.put(DONE, 2, ticket // 4)
    w.put(0xFF02B000, 4, lane)
    w.put(ENGINE + 0x1C0, 4, 1)
    if prior is None:
        w.put(SHARED + 0x109, 1, 255)
        w.put(SHARED + 0x558, 4, 2)
        w.run(0x7B38, 0x7B43)
        assert read_bytes(w, QUEUE + 12, 3) == bytes([0, 0, 2])
        w.put(TAIL, 1, 15)
    else:
        transfer(w, prior)
    w.regs.update(r0=WORKER, sp=STACK, lr=LOAD_BASE + END)
    return w


def markers(seq, g):
    # Read/write controls are increments before the native left shift. The
    # separate VDMA register is a direct per-group value, with no baseline.
    k = g + 1
    return [
        103 + (k * 29 + seq * 41) % 503,
        79 + (k * k * 19 + seq * 59) % 331,
        37 + (k * 37 + seq * 13 + k * k * 3) % 211,
    ]


def issue(w, g, seq, prior, stimulus):
    # Carry each lane's last scaled words even across A -> B. Bootstrap the
    # first sample using the same accounting helper with a synthetic origin.
    lane = g % 4
    if prior is None:
        snapshot = [0x1FFFFFF0 if lane == 0 else 0x505 * lane, 0xFFFFFFF8 if lane == 0 else 0x707 * lane]
        for reg, x in zip((RD, WR), snapshot):
            w.put(reg, 4, x)
        regs = w.regs.copy()
        w.run(0xB2B5, 0xB2E3)
        w.regs = regs
    else:
        snapshot, base = prior
        for reg, x in zip(BASELINES, base):
            w.put(reg, 4, x)
    before = [w.get(reg, 4) for reg in BASELINES]
    assert before == [(8 * x) & MASK32 for x in snapshot]
    now = [(x + y) & MASK32 for x, y in zip(snapshot, stimulus[:2])]
    for reg, x in zip((RD, WR, STAT), [*now, stimulus[2]]):
        w.put(reg, 4, x)
    fixed = w.get(WORKER + 0x58, 4)
    slot = 1 - seq
    raw = RAW + 68 * slot
    accum = triple(w, raw)
    assert g or accum == [0] * 3
    reads = []
    get = w.get

    def read(addr, size):
        if addr in (RD, WR, STAT, ENGINE + 0x1C0):
            assert size == 4
            reads.append(addr)
        return get(addr, size)

    w.get = read
    try:
        path = output(w)
    finally:
        del w.get
    assert reads == [ENGINE + 0x1C0, STAT, RD, WR]
    assert (0x37D76 in path) == (g == 0)
    assert w.get(READY + slot, 1) == 1 + int(0x37DC3 in path)
    assert w.get(raw, 4) == seq
    after = [w.get(reg, 4) for reg in BASELINES]
    assert after == [(8 * x) & MASK32 for x in now]
    applied = [w.get(reg, 4) for reg in (CORE + 0x124, CORE + 0x12C, WORKER + 0x58)]
    expected = [8 * stimulus[0], 8 * stimulus[1], fixed + stimulus[2]]
    assert applied == [x & MASK32 for x in expected]
    result = triple(w, raw)
    assert result == [(a + b) & MASK32 for a, b in zip(accum, expected)]
    return (now, after), dict(
        group=g,
        lane=lane,
        stimulus=stimulus,
        mmio=[*now, stimulus[2]],
        prior_scaled=before,
        geometry=fixed,
        contribution=applied,
        raw=result,
        ready=w.get(READY + slot, 1),
    )


def collect(w, words, enable=1, *, block_first=False):
    m = shared_receiver(w.program, w.decode, words)
    transfer(m, w)
    m.put(SHARED + 0x108, 1, len(words))
    count = len(words)
    m.put(GLOBAL + 0x3520, 1, count)
    m.put(SHARED + 0x558, 4, count)
    for seq in range(count):
        m.put(FRAME + STEP * seq + 8, 4, seq)
        m.put(SHARED + 0x84 + 8 * seq, 1, 7 if seq == 0 and block_first else 15)
        m.put(SHARED + 0x86 + 8 * seq, 1, 2)
    # The native session option 5 selects the PROCESSED event.
    regs = m.regs.copy()
    m.regs.update(r13=0x610000, r12=SHARED)
    m.put(0x610008, 4, 5)
    m.put(0x61000C, 4, enable)
    m.run(0x6538, 0x684C)
    assert m.get(GLOBAL + 0x3504, 1) == enable
    m.regs = regs
    m.put(SHARED + 0x514, 4, 0x720000)
    m.put(SHARED + 0x538, 1, 6)
    for base, size in ((0x690000, 4096), (LOAD_BASE + 0x39700, 0x160)):
        m.memory.update(dict.fromkeys(range(base, base + size), 0))
    marks = replay_master(m, 0x6F60, 0x7107)
    data, notices = packets_from(m, [0, 0])
    order = [w.get(RAW + 68 * (1 - i), 4) for i in range(count)]
    assert data == [v for i in order for v in (0x480BB9, *words[i])]
    assert marks.count(0x7086) == count and notices == [0x7D5] * count
    records = []
    for seq in range(count):
        raw = RAW + 68 * (1 - order.index(seq))
        dest = 0x473D4 + 0x324 * seq
        assert read_bytes(m, dest, 68) == read_bytes(w, raw, 68)
        selected = triple(m, dest + 68, (48, 52, 56))
        assert selected == triple(w, raw)
        records.append(selected)
    path = replay_master(m, 0x7107, 0x734F)
    assert path.count(0x7313) == (0 if block_first else count)
    notices = packets_from(m, [len(data), count])[1]
    assert len(notices) == (20 * count if enable and not block_first else 0)
    events = []
    for offset in range(0, len(notices), 20):
        event = notices[offset : offset + 20]
        seq = offset // 20
        assert event[:2] == [0x4C07E0, 3]
        assert event[14:17] == records[seq]
        assert event[2:] == list(struct.unpack('<18I', read_bytes(m, 0x47418 + 0x324 * seq, 72)))
        events.append(event)
    return events, dict(
        input_reply_order=order, records=records, processed_triples=[e[14:17] for e in events]
    )


def arm_sink(host, events):
    # Feed only the exact profiling messages through the host's status queue.
    # Record accesses inside this handler only; other event consumers are outside the replay.
    scratch = 0x01C6701C
    reads, writes = [], []

    def monitor(cpu, access, address, size, value, _):
        assert size == 4
        (reads if access == unicorn.UC_MEM_READ else writes).append((host.read('pc'), address))

    hook = host.cpu.hook_add(
        unicorn.UC_HOOK_MEM_READ | unicorn.UC_HOOK_MEM_WRITE, monitor, begin=scratch, end=scratch + 75
    )
    observed = []
    try:
        for event in events:
            reads.clear()
            writes.clear()
            host.fifo(STATUS_FIFO, 0, event[0] & 65535, event[1:])
            host.call(0x012078AC)
            assert writes == [(0x012053C4, scratch + 4 * i) for i in range(19)]
            assert list(host.get(scratch, '19I')) == event[1:]
            assert reads == [(0x120726C, scratch), (0x12071B0, scratch + 64)]
            observed.append(list(host.get(scratch + 52, '3I')))
    finally:
        host.cpu.hook_del(hook)
    assert observed == [e[14:17] for e in events] and observed[0] != observed[1]
    return dict(
        scratch=[hex(scratch + 52 + 4 * i) for i in range(3)],
        successive_values=observed,
        handler_reads=[hex(addr) for pc, addr in reads],
        counter_reads=0,
    )


def compare_tail(tail, reference, words, nominal_event):
    """Vary only the last two groups of A, against the actual preceding totals."""
    indices = sorted(tail)
    normal = [markers(0, g) for g in indices]

    def pair(controls):
        previous = None
        rows = []
        for g, stimulus in zip(indices, controls):
            seed, baseline = tail[g]
            w = clone(seed)
            if previous is not None:
                transfer(w, previous)
            _, row = issue(w, g, 0, baseline, stimulus)
            rows.append(row)
            previous = w
        events, _ = collect(w, words[:1])
        return rows, read_bytes(w, RAW + 68, 68), events[0]

    nominal, raw, event = pair(normal)
    assert raw == read_bytes(reference, RAW + 68, 68) and event == nominal_event
    swapped, other_raw, other_event = pair(normal[::-1])
    assert nominal[0]['raw'] != swapped[0]['raw']
    assert other_raw == raw and other_event == event
    effects = []
    for i, scale in enumerate((8, 8, 1)):
        last = normal[1].copy()
        last[i] += 1
        changed, record, wire = pair([normal[0], last])
        diff = [y - x for x, y in zip(nominal[1]['raw'], changed[1]['raw'])]
        assert diff == [scale if j == i else 0 for j in range(3)]
        assert [j for j in range(0, 68, 4) if record[j : j + 4] != raw[j : j + 4]] == [OFFSETS[i]]
        assert [j for j, p in enumerate(zip(event, wire)) if p[0] != p[1]] == [14 + i]
        effects.append(diff)
    # The top three bits disappear when the 32-bit MMIO value is shifted.
    last = [x + (1 << 29) if i < 2 else x for i, x in enumerate(normal[1])]
    alias, aliased, wire = pair([normal[0], last])
    assert alias[1]['mmio'] != nominal[1]['mmio'] and aliased == raw and wire == event
    # Explicit modulo controls: all three running totals overflow together.
    fixed = nominal[1]['geometry']
    overflow = [(1 << 29) - 7, (1 << 29) - 13, (1 << 32) - fixed - 128]
    wrap, _, wire = pair([normal[0], overflow])
    assert wire[14:17] == [x - y for x, y in zip(nominal[0]['raw'], (56, 104, 128))]
    small, _, _ = pair([normal[0], [0, 0, 0xFFFFFF00]])
    assert small[1]['contribution'] == [0, 0, fixed - 256]
    return dict(
        groups=indices,
        original_contributions=[row['contribution'] for row in nominal],
        swapped_contributions=[row['contribution'] for row in swapped],
        original_partial=nominal[0]['raw'],
        swapped_partial=swapped[0]['raw'],
        same_complete_68_byte_report=True,
        same_complete_20_word_fifo_event=True,
        plus_one_effects=effects,
        plus_2_to_29_rd_wr_same_event=True,
        frame_sum_overflow=wrap[1],
        worker_stat_overflow=small[1],
    )


def trial(program, decode, saved, words, host):
    n = len(saved[0])
    assert n in (68, 92) and n == len(saved[1])
    prior = None
    lanes = [None] * 4
    tail = {}
    frames = []
    for seq, frame in enumerate(saved):
        samples = []
        totals = [0, 0, 0]
        for g, pic in frame.items():
            w = worker(program, decode, pic, seq, g, n, prior)
            if seq == 0 and g >= n - 2:
                tail[g] = (clone(w), lanes[g % 4])
            stimulus = markers(seq, g)
            lanes[g % 4], row = issue(w, g, seq, lanes[g % 4], stimulus)
            totals = [a + b for a, b in zip(totals, stimulus)]
            assert row['ready'] == 1 + int(g == n - 1)
            assert row['raw'] == [8 * totals[0], 8 * totals[1], totals[2] + row['geometry'] * (g + 1)]
            if g in (0, 4, n - 2, n - 1):
                samples.append(row)
            prior = w
        frames.append(
            dict(
                sequence=seq,
                report_slot=1 - seq,
                groups=n,
                stimulus_sum=totals,
                fixed_sum=n * row['geometry'],
                raw=row['raw'],
                samples=samples,
            )
        )
        if seq == 0:
            a = w
    events, received = collect(w, words)
    assert received['processed_triples'] == [x['raw'] for x in frames]
    # Counterfactual report queue order. The descriptor return follows queue
    # order; the profiling sender follows its own per-picture cursor.
    reverse = clone(w)
    for i in range(2):
        reverse.put(RAW + 68 * i, 68, w.get(RAW + 68 * (1 - i), 68))
    reordered, other = collect(reverse, words)
    assert other['input_reply_order'] == [1, 0] and reordered == events
    gates = {}
    for label, kwargs in [('profile_off', dict(enable=0)), ('first_missing_bit3', dict(block_first=True))]:
        messages, result = collect(w, words, **kwargs)
        assert not messages and result['records'] == received['records']
        gates[label] = result
    return dict(
        frames=frames,
        receiver=received,
        forced_reverse_enqueue=other,
        gates=gates,
        arm=arm_sink(host, events),
        tail=compare_tail(tail, a, words, events[0]),
    )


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
    assert startup['fps_q16'] == 1571553 and startup['bitrate_bps'] == 101711872
    options = [x['data'] for x in startup['command_ring'] if x['code'] == '0x3f2' and x['data'][0] == 5]
    assert options == [[5, 1]]
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            saved = []
            base = 0
            for seq, packet in enumerate(packets[:2]):
                m, info = setup(program, decode, startup, packet, seq)
                saved.append(dispatch_picture(m, info, seq, base))
                base += len(saved[-1])
            words = [list(struct.unpack('<18I', packet)) for packet in packets[:2]]
            cases[mode] = trial(program, decode, saved, words, host)
    print(
        json.dumps(
            dict(
                scope=__doc__,
                order=['0xff02b020', '0xff02b024', '0xff0221a8'],
                stimulus_units=['read_increment', 'write_increment', 'direct_value'],
                raw_offsets=list(map(hex, OFFSETS)),
                processed_offsets=['0x30', '0x34', '0x38'],
                cases=cases,
            ),
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
