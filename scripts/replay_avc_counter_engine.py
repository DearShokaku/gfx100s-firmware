"""GFX100S 2.13 AVC stripe accounting: separate the width term from SOC_VDMA +1A8.

Reproduce per-stripe scalar setup and the first accounting add, without pixel
loops, live hardware or whole-frame statistics. Reference allocation, MMIO,
queue credit and isolated field changes are controls. The HEVC comparison
uses separate code fragments with CTU64 and zero top padding. Neither a
status value nor the measured arithmetic specifies a hardware byte source.
"""

import argparse
import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_live_stripe_tail import (
    PRIVATE as P,
    WORKER as W,
    capture_tickets,
    make_worker,
    receive_worker,
    run_worker,
)
from replay_avc_stripe_ready import reference
from replay_avc_trace_observability import status_dump
from replay_avc_yc_group import ENGINE as E, SHARED, STACK, arm_packets
from replay_hevc_eq_tail import TracedMachine, labels
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program, read_program_region
from replay_stock_encoder_options import session_options

REF = 0x60000000


def setup(program, decode, picture):
    m = receive_worker(program, decode, picture, mailbox_slot=0)
    reference(m, picture[0x258], REF)
    writes = {}
    put = m.put

    def record(a, w, v):
        if E <= a < E + 0x300:
            assert w == 4
            writes[a - E] = v
        put(a, w, v)

    m.put = record
    m.regs.update(r11=P, r10=W, r13=picture[0] & 1, sp=STACK)
    m.run(0x38616, 0x38ADA)
    assert not m.run(0x38ADA, {0x38B8F, 0x38AF2}, watch={0x37D2D})
    if picture[0x256]:
        assert m.exit_pc == 0x38B8F and m.regs['r0'] == P
        saved = m.regs.copy()
        marks = m.run(0xA5FF, 0xA857, watch={0xA64F, 0xA665, 0xA688})
        assert [pc for pc, _, _ in marks] == [0xA64F, 0xA665, 0xA688]
        cols = int.from_bytes(picture[0x10:0x12], 'little')
        assert marks[1][2]['r0'] == cols and marks[1][2]['lr'] == picture[0x34] - 4
        assert m.get(P + 0x98, 4) == cols << (picture[0x34] - 4)
        m.regs = saved
    else:
        assert m.exit_pc == 0x38AF2
    # Same omitted cache touches and channel helpers as the stripe replay.
    # Keep the alternative +1E8.bit8 address calculation and its division.
    m.run(0x38B05, 0x387F3)
    marks = m.run(0x389CD, 0x38A44, watch={0x38A1E, 0x38A27})
    assert len(marks) == 2 and marks[1][2]['r4'] == m.get(W + 0x58, 4) == m.get(P + 0x98, 4) * 32
    del m.put
    assert not {0x1A8, 0x1C0} & writes.keys()
    return m, writes


def one(m, ticket, status, value):
    # The individual task starts with an empty report slot, so +28 isolates
    # its contribution. run_worker injects queue availability and MMIO.
    before = m.get(W + 0x58, 4)
    enabled = not m.get(W + 0x66, 1)
    reads = []
    get = m.get

    def read(a, w):
        if E <= a < E + 0x300:
            reads.append(a - E)
        return get(a, w)

    m.get = read
    result = run_worker(m, ticket, status, value)
    del m.get
    assert reads == (([0x1C0, 0x1A8] if status else [0x1C0]) if enabled else [])
    after = m.get(W + 0x58, 4)
    assert after == (before + (value if 0x1A8 in reads else 0)) & 0xFFFFFFFF
    assert result['tail_written'] == (bool(status) or not enabled)
    assert m.get(SHARED + 0xA4C + 0x28, 4) == (after if result['tail_written'] else 0)
    return dict(injected_1c0=status, injected_1a8=value, reads=list(map(hex, reads)), w58_after=after)


def diagnostics(program, decode, picture):
    # Preserve the actual packet bytes and use the firmware's own diagnostic
    # argument loaders. These labels identify source fields, not +1A8.
    m = receive_worker(program, decode, picture, mailbox_slot=0)
    m.regs.update(r13=P + 0x174 + 0x44, sp=STACK)
    out = {}
    for start, end, label, offset in ((0x3D2A, 0x3D35, 'plane_top', 0x60), (0x3D55, 0x3D63, 'strides', 0x78)):
        m.run(start, end)
        text = program[m.regs['r0'] - LOAD_BASE :].split(b'\0', 1)[0].decode().strip()
        assert text.startswith(label)
        out[label] = m.regs['r1']
        assert out[label] == struct.unpack_from('<I', picture, offset)[0]
    return out


def avc(program, decode, sample, picture):
    ticket = sample['issued_ticket']
    group = sample['group']
    m, writes = setup(program, decode, picture)
    base = m.get(W + 0x58, 4)
    cols = m.get(P + 0x98, 4)
    assert writes[4] == cols and writes[0xE8] == REF and writes[0xB4] == 1
    assert writes[0x1AC] == group * base
    assert base == 2 * m.get(P + 0x42C, 4) == 32 * cols
    assert writes[0x19C] == m.get(P + 0x428, 4) + 2 * group * cols * 384
    assert writes[8] == (1 if group == 91 else 2)
    # make_worker starts at +A69D and so cannot reproduce the +A688 seed.
    short = make_worker(program, decode, picture, mailbox_slot=0)
    assert short.get(W + 0x58, 4) == 0
    assert one(short, ticket, 1, 37)['w58_after'] == 37
    attempts = []
    for status, value in ((0, 37), (1, 0), (1, 37), (1, 0xFFFFFFFF)):
        x, _ = setup(program, decode, picture)
        attempts.append(one(x, ticket, status, value))

    def change(off, width, delta):
        copy = bytearray(picture)
        value = int.from_bytes(copy[off : off + width], 'little') + delta
        copy[off : off + width] = value.to_bytes(width, 'little')
        y, regs = setup(program, decode, bytes(copy))
        seed = y.get(W + 0x58, 4)
        check = one(y, ticket, 1, 37)
        return seed, regs, check

    # The accounting term depends on the scan width. The two reference
    # offsets use a different width path, even when both values agree.
    for off, width, delta, expected in (
        (0x10, 2, -1, base - 32),
        (0x34, 1, 1, base * 2),
        (0x60, 4, 4096, base),
        (0x78, 4, 16, base),
    ):
        seed, regs, test = change(off, width, delta)
        assert seed == expected and regs == writes and test['w58_after'] == seed + 37
    seed, wide, _ = change(0x30, 2, 16)
    assert seed == base and wide[4] == cols + 1
    assert wide[0x1AC] == group * (base + 32) and wide[0x19C] != writes[0x19C]
    seed, tiled, _ = change(0x1E8, 4, 0x100)
    assert seed == base and tiled[0xB4] == 0x40001
    assert tiled[0x1BC] == 0x6000 and tiled[0x1D8] == 4
    assert all(tiled[k] != writes[k] for k in (0x1AC, 0x19C))
    # Disabling address programming and bypassing the status poll are
    # different software branches. Do not infer real writable session modes.
    seed, no_ref, test = change(0xF, 1, -1)
    assert seed == base and not {0xE8, 0x19C, 0x1AC} & no_ref.keys()
    assert test['reads'] == ['0x1c0', '0x1a8']
    seed, bypass, skipped = change(0x256, 1, -1)
    assert seed == 0 and bypass == {0xB4: 0} and not skipped['reads']

    fields = diagnostics(program, decode, picture)
    if sample['vpu_group_base'] is not None:
        assert int(sample['vpu_group_base'], 16) == fields['plane_top'] + 16 * group * fields['strides']
    return dict(
        group=group,
        source=sample['vpu_group_base'],
        source_packet=fields,
        p98=cols,
        w58_before=base,
        header_grid_bytes=writes[8] * cols * 16,
        seed_minus_one_column=base - 32,
        seed_double_block_width=base * 2,
        vdma={hex(k): hex(v) for k, v in writes.items()},
        alternate_1e8_bit8={hex(k): hex(v) for k, v in tiled.items() if writes.get(k) != v},
        control_no_reference_addresses=test,
        control_poll_bypass=skipped,
        poll_controls=attempts,
    )


def hevc(program, decode, width, height):
    # CTU64 at both sizes. The two arithmetic fragments consume the
    # controlled scan-grid and reference-grid widths independently.
    p = 0x610000
    group = (height - 1) // 64
    m = TracedMachine(program, decode)
    m.regs = {f'r{i}': 0 for i in range(14)}
    m.regs.update(lr=0, r0=p, sp=STACK)
    m.memory.update(dict.fromkeys(range(p, p + 0x500), 0))
    m.put(p + 0x183, 1, 1)
    m.put(p + 0x184, 2, (width + 63) // 64)
    m.put(p + 0x1A4, 2, width)
    m.put(p + 0x1A6, 2, height)
    m.put(p + 0x1A8, 2, 0x0606)
    m.put(p + 0x1EC, 2, 0x121)
    m.put(SHARED + 0x2A0, 4, REF)
    m.put(STACK, 4, group)
    m.run(0xBF55, 0xBFF8)
    m.run(0xC129, 0xC23B)
    m.regs.update(r11=p, r9=group * 4)
    m.run(0x37883, 0x37979)
    m.run(0x37BAD, 0x37BBA)
    cols = (width + 15) // 16
    rows = (height + 15) // 16 - 4 * group
    assert m.get(E + 4, 4) == cols and m.get(E + 8, 4) == rows
    assert m.get(E + 0x1AC, 4) == group * 4 * cols * 16 and m.get(E + 0xE8, 4) == REF
    units = m.get(p + 0x98, 4)
    before = m.get(p + 0x164, 4)
    assert before == 64 * units and units == 4 * ((width + 63) // 64)
    m.regs.update(r0=p + 0x10C)
    m.sample(E + 0x1C0, 1)
    m.sample(E + 0x1A8, 37)
    m.put(p + 0x16D, 1, 1)
    m.accesses.clear()
    m.run(0x36EF0, 0x36F09)
    assert m.accesses == [('read', E + 0x1C0, 1), ('read', E + 0x1A8, 37)]
    assert m.get(p + 0x164, 4) == before + 37
    return dict(
        group=group,
        scan_units=units,
        reference_cols=cols,
        reference_rows_in_group=rows,
        header_grid_bytes=cols * rows * 16,
        w58_before=before,
        w58_after_37=before + 37,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', required=True, type=Path)
    parser.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error('Run without -O so replay assertions are active.')
    program = read_avc_program(args.dat)
    region = read_program_region(args.dat)
    other = region[: struct.unpack_from('<I', region, 0x60)[0]]
    shared = program[0x37D28:0x37D41]
    assert len(shared) == 25 and shared == other[0x3710C:0x37125]
    assert program.count(shared) == other.count(shared) == 1
    segments, profile = read_segments_and_profile(args.dat)
    session = session_options(segments, profile, 'H.264', 1, 1)
    assert session['fps_q16'] == 1571553 and session['bitrate_bps'] == 101711872
    cases = {}
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        a, b = program_decoder(lib, program), program_decoder(lib, other)
        names = dict(avc=status_dump(program, a, 0x1007), hevc=labels(other, b))
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            _, captures = capture_tickets(program, a, session, packets[0], 0, 0)
            cases[mode] = dict(
                avc=[avc(program, a, s, pic) for s, pic in captures],
                hevc_ctu64_control=hevc(other, b, host.width, host.height),
            )
    print(
        json.dumps(
            dict(scope=__doc__, diagnostics=names, shared_poll_bytes=len(shared), cases=cases), indent=2
        )
    )


if __name__ == '__main__':
    main()
