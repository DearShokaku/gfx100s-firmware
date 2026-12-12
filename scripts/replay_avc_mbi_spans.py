"""Trace AVC row spans and record publication separately from local OUTPUT rings.

GFX100S 2.13. The block pools, SDMA counts, local packets, TRF status, queue
availability and scheduling are controls. The optional MBIFH264 writer uses
tagged payloads and synthetic earlier rows. No hardware transport, YC return
or clock is inferred. Positions in records use zero-based word indices.
"""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_backend_records import worker
from replay_avc_mbi_export import dispatch, export
from replay_avc_row_record_consumer import consume_case
from replay_avc_row_dma import ROW, WORKER, PICTURE, PORT
from replay_avc_src_reissue import arm_job, clone, experiment
from replay_avc_trf_status import prepare, transform, TRF, SDMA
from replay_avc_yc_group import CORE, ENGINE, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options


def banks(m):
    for lane in range(m.get(WORKER, 2)):
        for idx, off in enumerate((0x38, 0xC)):
            b = ROW + 0x68 * lane + off
            ch = m.get(b, 1)
            port = m.get(b + 1, 1)
            size = 1 << m.get(b + 0x10, 1)
            assert (ch, port, size) == ((0x14, 0x16)[idx] + lane, (0x2C, 0xA)[idx] + lane, 1 << (16, 18)[idx])
            yield lane, idx, b, ch, port, size


def cursors(m, ends, adjs=(0, 0)):
    # Ends are signed byte offsets relative to the first block boundary.
    # +2BF00 adds the port counter to the source-side remainder. Keep the
    # peer's total remainder equal so the +2C053 comparison succeeds.
    for lane, idx, b, ch, port, size in banks(m):
        q = size - ends[idx]
        m.put(SDMA + 0xA00 + 4 * port, 4, adjs[idx])
        for face in (0, 1):
            remain = q if face else q - adjs[idx]
            active = (remain + size - 1) // size
            assert active in (1, 2)
            m.put(SDMA + 8 * ch + 4 * face, 4, active << 5)
            m.put(SDMA + 0x404 + 16 * ch + 8 * face, 4, remain - (active - 1) * size)


def start(snapshot, g, move=None):
    m, _ = prepare(worker(snapshot, g))
    old = m.regs.copy()
    # Rebuild both commands from an empty cursor for each allocated pair.
    # In the relocation controls change only one bank class.
    channels = []
    for lane, idx, b, ch, port, size in banks(m):
        assert m.get(b + 0x28, 4) == 2 * size
        m.put(b + 8, 4, 0)
        dst = []
        for offset in (0x18, 0x1C):
            block = m.get(b + offset, 4) + (0x200000 if idx == move else 0)
            m.put(b + offset, 4, block)
            dst.append(block)
        m.regs.update(r0=b, sp=STACK + 0x1000, lr=LOAD_BASE + 0xF000)
        m.execute(0x9A58, 0xF000)
        cmd = SDMA + 0x400 + 16 * ch
        sent = [v for a, w, v in m.all_writes if cmd <= a < cmd + 16]
        assert sent == [v for addr in dst for v in (port, 0x3000000 + size, addr, 0x1000000 + size)]
        channels.append(
            dict(
                slot=lane,
                cmd=hex(cmd),
                channel=hex(ch),
                port=hex(port),
                blocks=list(map(hex, dst)),
                size=size,
            )
        )
    for a in (0xE8, 0xF0):
        m.put(SDMA + a, 4, 0)
    m.hardware_stubs.update({0xA889, 0xA8BC})
    m.execute(0xA857, 0xA8DC)
    assert [m.get(SDMA + i, 4) for i in (0x5D8, 0x5DC, 0x5E8, 0x5EC)] == [0x10, 0x23000000, 0x11, 0x23000000]
    m.regs = old
    for lane in range(m.get(WORKER, 2)):
        m.put(PORT + 8 * lane + 4, 4, 2)
    m.put(TRF + 8, 4, 9)
    cursors(m, (-64, -128))
    transform(m, m.get)
    for _, idx, b, _, _, size in banks(m):
        assert m.get(b + 4, 4) == size - (64, 128)[idx]
    return m, channels


def local(m, changed):
    # Two isolated OUTPUT fragments. Supply the header location and word count,
    # then let +380A7 extract the count and +3812F form the SDMA transfer.
    old = m.regs.copy()
    commands = []
    for lane in range(m.get(WORKER, 2)):
        local_address = CORE + 0x8AC + 256 * lane + (0x40 if changed else 0)
        words = 3 + lane if changed else 1
        m.put(local_address, 4, words << 24)
        m.regs.update(r8=0x44208, r13=local_address, r0=lane)
        m.run(0x380A7, 0x380B1)
        m.run(0x3812F, 0x3814D)
        a = SDMA + 0x5D0 + 16 * lane
        cmd = [m.get(a + i, 4) for i in (0, 4, 8, 12)]
        assert cmd == [local_address, 0x1000000 + words * 4, 0x10 + lane, 0x23000000]
        m.put(SDMA + 0xE8 + 8 * lane, 4, 0x20 if changed else 0)
        commands.append(list(map(hex, cmd)))
    m.regs = old
    return commands


def check(base, g, ends=(128, 32), *, changed=False, adjs=(0, 0)):
    m = clone(base)
    m.all_writes = []
    m.steps = []
    cmds = local(m, changed)
    cursors(m, ends, adjs)
    table = m.get(PICTURE + 0x1C8, 4) + 8 * g
    get = m.get
    reads = set()

    def read(a, w):
        assert not ENGINE <= a < ENGINE + 0x400
        if SDMA <= a < SDMA + 0x1000 or TRF <= a < TRF + 0x100:
            reads.add(a)
        return get(a, w)

    m.get = read
    m.execute(0x2D102, 0x2D642)
    del m.get
    expect = set()
    for lane, idx, b, ch, port, size in banks(m):
        if not idx:
            expect.add(PORT + 8 * lane + 4)
        expect.add(SDMA + 0xA00 + 4 * port)
        for offset in (0, 4):
            expect.update((SDMA + 8 * ch + offset, SDMA + 0x404 + 16 * ch + 2 * offset))
    assert reads == expect
    records = []
    for lane in range(m.get(WORKER, 2)):
        tx = [v for a, w, v in m.all_writes if a == PORT + 8 * lane]
        rec = [m.get(WORKER + 2, 2) << 16, 0]
        for slot, idx, b, ch, port, size in banks(base):
            if slot != lane:
                continue
            old = base.get(b + 4, 4)
            a0, a1 = (base.get(b + i, 4) for i in (0x18, 0x1C))
            end = ends[idx]
            rec.extend([a0 + old, size - old + min(0, end), a1 if end >= 0 else 0, max(0, end)])
            if idx == 0:
                # Only the first ring selects the publication address. If the
                # ten words straddle a boundary +2D1F7 submits a second copy.
                repeat = -40 < end < 0
                cursor = size + end + 40 * repeat
                pointer = (a0 if cursor < size else a1) + (cursor & (size - 1))
        assert tx == rec * (1 + repeat)
        cell = table + 4 * lane
        assert [v for a, w, v in m.all_writes if a == cell] == [pointer]
        records.append(
            dict(
                row=2 * g + lane,
                port=hex(PORT + 8 * lane),
                pointer=hex(pointer),
                sent_words=len(tx),
                words=list(map(hex, rec)),
            )
        )
    return records, cmds, sorted(map(hex, reads))


def diagnostic(m, g, startup, frame):
    # Reuse the opt-in writer and tagged payload checks. Keep all earlier
    # rows fixed and lengthen just one terminal span class per trial.
    ring = startup['command_ring'].copy()
    assert 0x23 not in [msg['data'][0] for msg in ring[:-1]]
    ring.insert(-1, dict(code='0x3f2', data=(0x23, 1)))
    cfg = dict(startup, command_ring=ring)
    lengths = []
    for first, second in ((128, 32), (160, 32), (128, 80)):
        recs = check(m, g, (first, second))[0]
        model, w, _, _, _, case = dispatch(m.program, m.decode, cfg, frame, 1)
        result = export(w, model, *case['mb_wh'], recs)
        pair = result['section_lengths']
        for r in result['terminal_records']:
            assert r['tagged_bytes'] == [64 + first, 128 + second]
        if lengths:
            assert [v - u for u, v in zip(lengths[0], pair)] == [
                len(recs) * (first - 128),
                len(recs) * (second - 32),
            ]
        lengths.append(pair)
    return dict(base=lengths[0], first_plus_32_per_row=lengths[1], second_plus_48_per_row=lengths[2])


def consume(m, rec):
    # As in the MBIFH264 probe, deliver the selected 40 bytes to the row
    # table entry in software. Use the first-picture backend and cursor zero.
    row = rec['row']
    producer = dict(
        row_index=row,
        table_word=hex(m.get(PICTURE + 0x1C8, 4) + 4 * row),
        published_pointer=rec['pointer'],
        record_words=rec['words'],
        trf_port=rec['port'],
    )
    result = consume_case(m.program, m.decode, producer, m.get(WORKER + 2, 2), False, 0)
    return result['sdma_commands']


def trial(saved, g, startup, frame):
    m, channels = start(saved[g], g)
    records, normal, reads = check(m, g)
    other, alt, again = check(m, g, changed=True)
    assert records == other and reads == again and normal != alt
    assert check(m, g, adjs=(16, 8))[0] == records
    boundary = []
    for first, second in ((-48, -64), (-40, 32), (-36, 32), (-4, 32), (0, 0), (128, -4)):
        r = check(m, g, (first, second))[0][-1]
        commands = consume(m, r)
        assert len(commands) == 2 + int(first > 0) + int(second > 0)
        boundary.append(
            dict(
                end_offsets=[first, second],
                sent_words=r['sent_words'],
                pointer=r['pointer'],
                span_lengths=[int(r['words'][i], 16) for i in (3, 5, 7, 9)],
                backend_commands=len(commands),
            )
        )
    changes = []
    for idx in (0, 1):
        moved, _ = start(saved[g], g, idx)
        res = check(moved, g)[0]
        for r, v in zip(records, res):
            diffs = [j for j, (a, b) in enumerate(zip(r['words'], v['words'])) if a != b]
            assert diffs == [2 + 4 * idx, 4 + 4 * idx]
            assert int(v['pointer'], 16) - int(r['pointer'], 16) == (0 if idx else 0x200000)
        changes.append(dict(bank=idx, changed_words=diffs, changed_pointer=idx == 0))
    return dict(
        group=g,
        channels=channels,
        output_commands=normal,
        output_variant_same_records=alt,
        record_reads=reads,
        records=records,
        backend_last=consume(m, records[-1]),
        relocate_2MiB=changes,
        boundary=boundary,
        opt_in_section_lengths=diagnostic(m, g, startup, frame),
        lower_bounds_ms=dict(last_row=None, all_yc=None),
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
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            saved = {}
            experiment(m, info, host.height, job, observe=lambda g, a, b: saved.update({g: b}))
            cases[mode] = trial(saved, (host.height - 1) // 32, startup, packets[0])
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == '__main__':
    main()
