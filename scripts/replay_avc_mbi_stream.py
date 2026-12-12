"""GFX100S 2.13 AVC TRANS producer replay for two variable-length MBI rings.

Trace the actual row thread and every MBI word, cursor and publication. FIFO
data, markers, earlier progress, allocation, device status, trailing channel
spans and wakeups are controls. A simulated consumer returns the posted MBI
cursor on a stall. No OUTPUT thread, YC completion or real clock is modeled.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from replay_avc_backend_records import worker
from replay_avc_row_dma import PICTURE, WORKER, PORT
from replay_avc_sdma_sources import queues
from replay_avc_src_reissue import arm_job, experiment
from replay_avc_trf_32 import marker
from replay_avc_trf_status import prepare, spans, transform, TRF
from replay_avc_yc_group import CORE, ENGINE, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

RING = CORE + 0x8AC
CREDIT = CORE + 0x2D0
CURSOR = 0x42B50
BANK = CORE + 0x1020


def sample(x, y, width):
    """Controlled patterns put the last five-word sample across the 52-word threshold."""
    if y == 181:
        cycle = (4, 1, 3, 5, 2, 2, 4, 2)
        offset = 5
    else:
        cycle = (1, 4, 2, 5, 3, 3, 2, 1, 3)
        offset = int(y == 134)
    n = 5 if x == width - 1 else cycle[(x + offset) % len(cycle)]
    kind = 0 if n == 1 else min(n, 3)
    header = (n << 24) | (((x + 13 * y) & 63) << 16) | (kind << 8) | x
    return [header] + [0xA5000000 | (y << 16) | (x << 8) | j for j in range(1, n)]


def stream(q, group):
    """Return the post-TRANS machine and per-phase lists of publications in column order."""
    assert group in (67, 90)
    source = worker(q, group)
    m, _ = prepare(source)
    rows, width = m.get(WORKER, 2), m.get(WORKER + 2, 2)
    assert (rows, width) == ((1, 240) if group == 67 else (2, 243))
    assert m.get(PICTURE + 0x256, 1) == 1
    n = width * rows
    table = m.get(PICTURE + 0x1C8, 4) + 8 * group
    lanes = [[] for _ in range(rows)]
    events = []
    samples = [8] + [8, 1] * n + [1] * 3
    reads = Counter()
    supplied = 0
    get = m.get

    def read(a, w):
        nonlocal supplied
        assert not ENGINE <= a < ENGINE + 0x300
        if TRF <= a < TRF + 0x100:
            reads[a] += 1
        if a == TRF + 8:
            return samples[reads[a] - 1]
        if a in (PORT + 4, PORT + 12):
            return 2
        if a == TRF + 0x48:
            older = reads[a] - 3
            return events[older]['marker'] if 0 <= older < n else 0
        if a != TRF + 0x6C:
            return get(a, w)
        p = m.regs['r12']
        x, y = get(p, 2), get(p + 2, 2)
        phase = y - 2 * group
        assert w == 4 and 0 <= phase < rows and phase == get(p + 0xB, 1)
        lane = lanes[phase]
        if not events or supplied == len(events[-1]['words']):
            assert x == len(lane) and x < width
            assert reads[TRF + 8] == 2 * len(events) + 2
            start = lane[-1]['end'] if lane else 0
            position = start % 64
            credit = CREDIT + 8 * phase
            cursor = CURSOR + 8 * phase
            assert get(credit, 4) == get(cursor, 4) == start and get(cursor + 4, 4) == position
            words = sample(x, y, width)
            wrap = position + len(words) > 52
            end = start + (64 - position if wrap else len(words))
            event = dict(
                x=x,
                y=y,
                phase=phase,
                words=words,
                start=start,
                end=end,
                position=position,
                next=end % 64,
                base=RING + 256 * phase,
                credit=credit,
                order=len(events),
                marker=marker((x, y)),
                wrap=wrap,
                bank=BANK + 0x80 * phase + 8 * (x & 7),
                index=(words[0] >> 16) & 63,
                returned=get(credit + 4, 4),
                command=get(p + 0x60, 4),
            )
            lane.append(event)
            events.append(event)
            supplied = 0
        current = events[-1]
        assert (current['x'], current['y']) == (x, y)
        supplied += 1
        return current['words'][supplied - 1]

    m.get = read
    result = transform(m, get)
    assert reads[TRF + 8] == len(samples) and reads[TRF + 0x48] == n + 3
    assert reads[TRF + 0x6C] == sum(len(e['words']) for e in events)
    assert len(events) == n and all(len(lane) == width for lane in lanes)
    assert not result['waits']['MBIREAD'] and not result['waits']['TRFIRQ']
    assert not get(table + 4 * (rows - 1), 4)
    spans(m, True)
    m.execute(0x2D102, 0x2D642)
    assert m.regs['r0'] == 0
    m.execute(0x2D642, 0x2D626)
    del m.get
    assert m.get(CORE + 0x1942, 2) == m.get(CORE + 0x194A, 2) == width
    assert m.get(CORE + 0x2C0, 1) == source.get(CORE + 0x2C0, 1) + 1
    for phase in range(rows):
        assert m.get(table + 4 * phase, 4) != 0
    check(m, events, rows)
    return m, lanes


def check(m, events, rows):
    expected = []
    sram = []
    consumed = [0] * rows
    for e in events:
        lane = e['phase']
        cursor = CURSOR + 8 * lane
        credit = e['credit']
        assert e['returned'] == consumed[lane]
        if e['start'] - consumed[lane] > 52:
            consumed[lane] = e['start']
            expected.append((credit + 4, 4, e['start']))
        expected.extend((e['base'] + 4 * (e['position'] + i), 4, v) for i, v in enumerate(e['words']))
        expected.extend(
            [(cursor + 4, 4, e['position'] + len(e['words'])), (cursor, 4, e['start'] + len(e['words']))]
        )
        if e['wrap']:
            expected.extend([(cursor + 4, 4, 0), (cursor, 4, e['end'])])
        expected.append((credit, 4, e['end']))
        sram.extend([(e['bank'], 4, e['marker']), (e['bank'] + 4, 2, e['index'])])

    def tracked(a):
        return RING <= a < RING + 512 or CREDIT <= a < CREDIT + 16 or CURSOR <= a < CURSOR + 16

    actual = [w for w in m.all_writes if tracked(w[0])]
    assert actual == expected
    writes = [w for w in m.all_writes if BANK <= w[0] < BANK + 0x100]
    assert writes == sram
    # In each iteration the release precedes the matching TRF command.
    # The sampled +48 marker arrives at t+2 and reaches SRAM at t+3.
    timeline = []
    for i in range(len(events) + 3):
        command = 0
        if i < len(events):
            e = events[i]
            timeline.append((e['credit'], 4, e['end']))
            command = e['command']
            assert command & 0x80000000
        timeline.append((TRF + 0x10, 4, command))
        if i >= 3:
            timeline.extend(sram[2 * (i - 3) : 2 * (i - 2)])
    records = []
    for i, (a, w, v) in enumerate(m.all_writes):
        if a in (CREDIT, CREDIT + 8):
            assert m.all_writes[i + 1] == (0xFF023070, 4, 1)
        elif a != TRF + 0x10 and not BANK <= a < BANK + 0x100:
            continue
        records.append((a, w, v))
    assert records == timeline


def summary(m, lane, include_events):
    e = lane[-1]
    assert {len(item['words']) for item in lane} == {1, 2, 3, 4, 5}
    payload = sum(len(item['words']) for item in lane)
    assert (payload, e['start'], e['end']) == {
        134: (646, 752, 768),
        180: (650, 755, 768),
        181: (701, 820, 832),
    }[e['y']]
    assert e['wrap'] and not e['next'] and len(e['words']) == 5
    assert m.get(e['credit'], 4) == e['end']
    assert m.get(e['bank'], 4) == e['marker'] and m.get(e['bank'] + 4, 2) == e['index']
    result = dict(
        row=e['y'],
        phase=e['phase'],
        published=len(lane),
        payload_words=payload,
        skipped_words=e['end'] - payload,
        ring_advance=e['end'],
        wrap_columns=[item['x'] for item in lane if item['wrap']],
        simulated_returns=[v for a, _, v in m.all_writes if a == e['credit'] + 4],
        terminal=e,
    )
    if include_events:
        result['events'] = lane
    return result


def compare(m, info, height, job, include_events):
    saved = {}
    experiment(m, info, height, job, observe=lambda g, a, b: saved.update({g: (a, b)}))
    g = (height - 1) // 32
    out, lanes = stream(queues(*saved[g], g)[0], g)
    assert len({e['words'][0] for lane in lanes for e in lane}) == sum(map(len, lanes))
    return dict(
        group=g,
        lanes=[summary(out, lane, include_events) for lane in lanes],
        lower_bounds_ms=dict(last_row=None, all_yc=None),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    parser.add_argument('--events', action='store_true', help='Include every publication and MBI word')
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run without -O so replay assertions are active.')
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    startup = session_options(segments, profile, 'H.264', 1, 1)
    assert startup['fps_q16'] == 1571553 and startup['bitrate_bps'] == 101711872
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            cases[mode] = compare(m, info, host.height, job, args.events)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == '__main__':
    main()
