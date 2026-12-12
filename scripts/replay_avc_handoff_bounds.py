"""GFX100S 2.13 AVC: report visibility versus synthetic YC response order.

The native mailbox, status test, wait record and optional profiling report
use controlled queue availability, wakeups, clocks, counters and one core.
The independent synthetic bus examples illustrate missing observables only.
There is no device trace or hardware model tying responses to status changes.
"""

import argparse
from itertools import chain
import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from match_avc_yc_transactions import START, match
from replay_avc_live_stripe_tail import PRIVATE, WORKER, capture_tickets, make_worker, run_worker
from replay_avc_mbi_output import wake
from replay_avc_pipe_end_event import collect_processed
from replay_avc_read_receipt import dispatch_receipt
from replay_avc_receipt_gates import arm_pair
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets
from replay_avc_yc_trace_controls import control, native_geometry
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

CLOCK = 0xFF02B004
REPORT = SHARED + 0xA4C


def stripe(program, decode, sample, picture, previous, words, injected_bytes):
    group = sample['group']
    terminal = sample['picture_ordinal'] == 0
    ticket = sample['issued_ticket']
    m = make_worker(program, decode, picture, mailbox_slot=0)
    assert m.get(WORKER + 0x5C, 2) == group and m.get(WORKER + 0x61, 1) == 1
    assert m.get(WORKER + 0x5E, 1) == int(terminal) and m.get(WORKER + 0x63, 1) == (ticket & 15)
    m.regs['r11'] = PRIVATE
    m.run(0x38646, 0x38653)
    wait = m.get(PRIVATE + 0x14, 4)
    assert wait == CORE + 0x19A0
    # As in replay_avc_pipe_end_event, use one open statistics entry in
    # slot zero. Carry the preceding tail and the two counter baselines.
    if previous is None:
        m.put(STACK, 4, 0)
        m.regs.update(sp=STACK, r6=WORKER)
        m.run(0x37D53, 0x37D7D)
        m.put(SHARED + 0x110, 4, (ticket - 1) & 15)
    else:
        for a in (*range(REPORT, REPORT + 68, 4), CORE + 0x128, CORE + 0x130, SHARED + 0x110):
            m.put(a, 4, previous.get(a, 4))
    assert m.get(SHARED + 0x110, 1) == ((ticket - 1) & 15)
    m.put(CORE + 0x2C0, 1, 1)
    m.put(0xFF02B020, 4, injected_bytes // 8)
    m.put(0xFF02B024, 4, 4)
    seen = []
    get, put = m.get, m.put

    def read(a, w):
        value = get(a, w)
        if a in (CLOCK, 0xFF02B020, 0xFF02B024, ENGINE + 0x1C0, ENGINE + 0x1A8):
            seen.append(('r', hex(a), value))
        return value

    def write(a, w, v):
        if a in (wait, wait + 8, REPORT + 32, SHARED + 0xA40, SHARED + 0x570, SHARED + 0x110):
            seen.append(('w', hex(a), v))
        put(a, w, v)

    m.get, m.put = read, write
    m.regs.update(r0=WORKER, sp=STACK)
    m.put(ENGINE + 0x1C0, 4, 0)
    for start, clock in ((0x37E16, 100 * group + 10), (0x37E6A, 100 * group + 20)):
        m.put(CLOCK, 4, clock)
        hits = m.run(start, 0x37E34, watch={0x37D2D, 0x37D35, 0x37DC3, 0x37D1A})
        assert [pc for pc, _, _ in hits] == [0x37D2D]
        wake(m)
        assert get(wait, 4) == get(wait + 8, 1) == 0
    # Re-enter the same active item with the native worker helper's return
    # stub. No duration is inferred from the harness or the two wakeups.
    m.run(0x37E6A, 0x37B0C)
    assert m.regs['r0'] == WORKER
    tick = 100 * group + 30
    m.put(CLOCK, 4, tick)
    result = run_worker(m, ticket, 1, 17, retain_state=True)
    del m.get, m.put
    assert result['completion_published'] == terminal and result['tail_written']
    # Restrict this comparison to the selected memory operations. In
    # particular wake() also checks the IRQ mask in the test harness.
    expected = []
    for t in (tick - 20, tick - 10):
        expected += [
            ('r', hex(ENGINE + 0x1C0), 0),
            ('w', hex(wait + 8), 12),
            ('r', hex(CLOCK), t),
            ('w', hex(wait), t),
            ('w', hex(wait + 8), 0),
            ('w', hex(wait), 0),
        ]
    expected += [
        ('r', hex(ENGINE + 0x1C0), 1),
        ('r', hex(ENGINE + 0x1A8), 17),
        ('r', '0xff02b020', injected_bytes // 8),
        ('r', '0xff02b024', 4),
    ]
    if terminal:
        expected += [
            ('r', hex(CLOCK), tick),
            ('w', hex(REPORT + 32), tick),
            ('w', hex(SHARED + 0xA40), 2),
            ('w', hex(SHARED + 0x570), 1),
        ]
    expected.append(('w', hex(SHARED + 0x110), ((group + 1) * 2 << 16) | (ticket & 15)))
    assert seen == expected
    receipt = dispatch_receipt(program, decode, words, m)
    assert (receipt is not None) == terminal
    packet = collect_processed(m, 0) if terminal else None
    if packet:
        assert packet['pipe_end_time'] == tick and packet['bus_read_bytes'] == injected_bytes
    return (
        m,
        receipt,
        dict(group=group, ticket=ticket, selected_accesses=seen, tail=result['tail'], packet=packet),
    )


def earlier(g):
    """Complete the earlier visible pairs in order, except the held first 8 bytes."""
    for pair in range(16 * g['group']):
        base = g['physical_yc'] + pair * g['pair_pitch']
        addr = base + 8 * int(pair == 0)
        end = base + 4 * g['width']
        while addr < end:
            extent = min(end - addr, 4096 - addr % 4096)
            beat = 128 if addr % 128 == 0 and extent >= 128 else 8
            count = extent // beat if beat == 128 else min(extent, 128 - addr % 128) // beat
            assert 0 < count <= 32
            yield dict(
                kind='ar',
                port='encoder',
                id=2,
                input_frame=g['source_frame'],
                ticket=pair // 16,
                addr=addr,
                beat_bytes=beat,
                beats=count,
                burst='INCR',
            )
            for i in range(count):
                yield dict(kind='r', port='encoder', id=2, resp='OKAY', last=i + 1 == count)
            addr += beat * count


def capture(g, prefix, ending):
    """Retain all request identities, beat times and the two start sequences."""
    yield prefix[0]
    next_byte = [0] * (g['height'] // 2)
    # Keep A's request tickets nondecreasing. The unrelated reads have no
    # A ticket. Only ID 1 has overlapping requests, all for 8-byte beats.
    timeline = chain(prefix[1:5], earlier(g), prefix[5:], ending)
    sizes = {}
    aggregate = 0
    for t, e in enumerate(timeline, 1):
        if e['kind'] == 'ar' and e['input_frame'] == g['source_frame']:
            row, off = divmod(e['addr'] - g['physical_yc'], g['pair_pitch'])
            assert next_byte[row] == off and e['ticket'] == row // 16
            next_byte[row] += e['beats'] * e['beat_bytes']
        if e['kind'] == 'ar':
            sizes[e['id']] = e['beat_bytes']
        elif e['kind'] == 'r':
            aggregate += sizes[e['id']]
        elif e['kind'] == 'mmio' and e['addr'] == START and e['job_frame'] == g['next_frame']:
            # Two of the final four 8-byte responses have arrived here.
            # The aggregate equals the visible byte count even when the
            # two arrivals both belong to the unrelated traffic.
            assert aggregate == g['width'] * g['height'] * 2
        yield dict(e, tick=t, clock='fixture')
    assert aggregate == g['width'] * g['height'] * 2 + 16
    assert all(size == 4 * g['width'] for size in next_byte)


def controls(g, other):
    # Match the native terminal group and retain two older outstanding beats:
    # ID 8 at frame start, ID 9 at the final pair's left edge. Null ownership
    # denotes two independent filler reads outside this generation.
    events = control(g, 'after_frame')
    prefix = events[:-6]
    assert prefix[0]['origin'] == 'synthetic_control'
    assert [v['id'] for v in prefix[4:6]] == [8, 9]
    left, old, *restart, seal = events[-6:]
    assert left == dict(old, id=9, tick=left['tick']) and old['id'] == 8
    assert other >= g['physical_yc'] + g['allocation_bytes']
    for i in (0, 1):
        prefix.append(dict(prefix[4], input_frame=None, ticket=None, addr=other + 8 * i, id=10 + i))
    # Only the four response IDs differ. The response at each position
    # is a successful final beat of eight bytes, including filler beats.
    template = [left, left, *restart, left, left, seal]
    out = []
    for ids, signs in (
        ((9, 8, 10, 11), (True, True)),
        ((9, 10, 11, 8), (True, False)),
        ((10, 11, 9, 8), (False, False)),
    ):
        ending = template.copy()
        for i, tag in zip((0, 1, 5, 6), ids):
            ending[i] = dict(left, id=tag)
        result = match(capture(g, prefix, ending))
        assert result['row_completing_beat']['addr'] == hex(g['final_pair'])
        assert result['last_source_beat']['addr'] == hex(g['physical_yc'])
        row, frame = result['row_margin']['ticks'], result['frame_margin']['ticks']
        assert (row > 0, frame > 0) == signs and row >= frame
        out.append(
            dict(
                response_ids=ids,
                restart_tick=result['restart_tick'],
                row_margin_ticks=row,
                frame_margin_ticks=frame,
                source_bytes_missing_at_restart=8 * sum(tag in (8, 9) for tag in ids[2:]),
                requests=result['source_bursts'],
                response_beats=result['source_return_beats'],
            )
        )
    for key in ('restart_tick', 'requests', 'response_beats'):
        assert len({case[key] for case in out}) == 1
    return dict(
        origin='synthetic_control',
        clock='fixture',
        source_bytes=g['width'] * g['height'] * 2,
        aggregate_response_bytes_at_restart=g['width'] * g['height'] * 2,
        row_tiles=g['width'] // 2,
        late_id_9=hex(g['final_pair']),
        late_id_8=hex(g['physical_yc']),
        cases=out,
    )


def compare(program, decode, segments, profile, session, full):
    mode = 'A1_custom_crop_and_target_3882x2912' if full else 'stock_5E'
    g = native_geometry(program, decode, segments, profile, session, full)
    host, packets = arm_packets(segments, profile, mode)
    words = [list(struct.unpack('<18I', v)) for v in packets[:2]]
    _, samples = capture_tickets(program, decode, session, packets[0], 0, 0)
    assert [sample['group'] for sample, _ in samples] == ([90, 91] if full else [67])
    assert g['ticket'] == samples[0][0]['issued_ticket'] == g['group']
    assert host.translate(int(samples[0][0]['vpu_group_base'], 16)) == g['group_base']
    assert not full or samples[1][0]['vpu_group_base'] is None
    previous = None
    rows = []
    for sample, picture in samples:
        previous, receipt, result = stripe(
            program, decode, sample, picture, previous, words, g['width'] * g['height'] * 2
        )
        rows.append(result)
    arm = arm_pair(segments, profile, full, receipt[0])
    assert int(arm['slot'], 16) == g['physical_yc']
    assert [str(arm[k]) for k in ('source_serial', 'reuse_serial')] == [g['source_frame'], g['next_frame']]
    # The firmware run is held fixed, not driven by the synthetic responses.
    # Neither the register samples nor this geometry supplies a completion rule.
    synth = controls(g, host.translate(words[1][7]))
    return dict(geometry=g, groups=rows, arm=arm, synthetic=synth)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--dat', type=Path, required=True)
    cli.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = cli.parse_args()
    if not __debug__:
        cli.error('Run without -O so replay assertions are active.')
    segments, profile = read_segments_and_profile(args.dat)
    session = session_options(segments, profile, 'H.264', 1, 1)
    assert session['fps_q16'] == 1571553 and session['bitrate_bps'] == 101711872
    program = read_avc_program(args.dat)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for full in (False, True):
            mode = 'controlled_0xA1' if full else 'stock_0x5E'
            cases[mode] = compare(program, decode, segments, profile, session, full)
    print(
        json.dumps(
            dict(
                scope=__doc__,
                device_read_response_pairs=0,
                device_row_margin_ms=None,
                device_frame_margin_ms=None,
                cases=cases,
            ),
            indent=2,
        )
    )


if __name__ == '__main__':
    main()
