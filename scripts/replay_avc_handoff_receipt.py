"""Replay AVC OUTPUT handoff, publication and receiver matching for two input descriptors.

Use the GFX100S 2.13 DAT image and the project's decoder. Picture dispatch is
captured separately with free-ring controls. Replays share the native report
queue and OUTPUT tail, not a concurrent machine. Lanes rotate by ticket, local
credits, active input descriptors, the time and statistics markers, empty SDMA,
locks, profiling, MMIO and scheduling are controls. The A1 geometry is synthetic.
No YC transaction, read-return timing, ARM release or on-camera mode is modeled.
"""

import argparse
import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_input_release import FRAME, STEP, QUEUE, packets_from, shared_receiver, run_receiver
from replay_avc_sps_slot import read_bytes
from replay_avc_src_reissue import clone, signed_byte
from replay_avc_live_stripe_tail import END, ENTRY_SIZE, WORKER, PRIVATE, make_worker
from replay_avc_src_join import DONE, CREDIT, TAIL, READY, RAW
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets, setup
from replay_avc_yc_ticket_ranges import ticket_window
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

WAKE = SHARED + 0x570
TIMER = 0xFF02B004


def dispatch_picture(m, info, seq, base):
    saved = {}
    run = m.run
    local = int(info['core_picture'], 16)

    # Snapshot every successful scheduler return, not only ticket_window's samples.
    def observe(start, stop, *args, **kwargs):
        result = run(start, stop, *args, **kwargs)
        if m.exit_pc == 0x9834:
            g = m.get(local + 0x240, 2) - m.get(local + 2, 2) - 1
            saved[g] = read_bytes(m, local, ENTRY_SIZE)
        return result

    m.run = observe
    try:
        end, _ = ticket_window(m, info, seq, base, 0)
    finally:
        del m.run
    assert list(saved) == list(range(end - base)), (list(saved), end)
    return saved


def mailbox(program, decode, pic, g, prior, seq=0, base=0):
    w = make_worker(program, decode, pic, mailbox_slot=0)
    assert w.get(WORKER + 0x5C, 2) == g and w.get(WORKER + 0x63, 1) == (base + g) & 15
    assert w.get(WORKER + 0x50, 4) == seq and w.get(WORKER + 0x66, 1) == 0
    w.put(CREDIT, 1, (g + base) // 4 + 1)
    w.put(DONE, 2, (g + base) // 4)
    w.put(0xFF02B000, 4, g % 4)
    w.put(TIMER, 4, 0x44000000 + base + g)
    w.put(ENGINE + 0x1C0, 4, 1)
    w.put(ENGINE + 0x1A8, 4, g + 1)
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


def transfer(dst, src):
    for addr in range(SHARED, SHARED + 0x1020):
        dst.memory[addr] = src.memory[addr]


def output(w, start=0x37B0C, stop=END):
    # Keep the progress service inside the ticket wait, including its nested
    # OUTPUT check. Empty SDMA queues, profiling counters and IRQ state are controls.
    controls = {0x37B34, 0x11CE1, 0x11D1A, 0x11D2A, 0x11DDB, 0xA5D7, 0x37885, 0x37A7D, 0x37ABE}
    watched = {
        0x37B0C,
        0x37D2D,
        0x37D35,
        0x37B5E,
        0x37DC3,
        0x37D1A,
        0x37D1E,
        0x37A24,
        0x37E0C,
        0x37D76,
        0xA5B9,
        0xA5C1,
        0xA5CE,
        0xA5DE,
        0x37DCE,
    }
    marks = []
    for _ in range(32):
        trace = w.run(start, controls | {stop}, watch=watched, budget=10000)
        marks.extend(pc for pc, _, _ in trace)
        pc = w.exit_pc
        if pc == stop:
            return marks
        size, asm = w.decode(pc)
        if pc == 0x37B34:
            signed_byte(w, pc)
        elif pc == 0x37885:
            assert asm.split() == ['sexth', 'r4']
            n = w.regs['r4'] & 0xFFFF
            w.regs['r4'] = n if n < 0x8000 else n | 0xFFFF0000
        elif pc in (0x11CE1, 0x11D1A, 0x37A7D, 0x37ABE):
            assert asm.startswith(('mfcr', 'clri'))
            w.regs['r11' if pc == 0x11CE1 else 'r3'] = 0
        else:
            assert asm.startswith(('mtcr', 'seti'))
        start = pc + size
    raise RuntimeError('Did not reach OUTPUT stop')


def park(w):
    assert w.get(WORKER + 0x61, 1) == 1
    w.put(PRIVATE + 0x14, 4, CORE + 0x19A0)
    for addr in (0xFF0210E4, 0xFF0210FC, 0xFF021C20, 0x44240 + 24):
        w.put(addr, 4, 0)
    marks = output(w, stop=0x37E0C)
    assert marks == [0x37B0C, 0x37D2D, 0x37D35, 0x37B5E, 0x37A24, 0x37B0C]
    assert w.get(WORKER + 0x61, 1) == 0 and w.get(READY + 1, 1) == 1
    w.put(ENGINE + 0x1C0, 4, 0)


def consume_snapshot(w, words, expect, *, frame_seq=(0, 1), wake=None):
    """Independent receiver scheduling at this instruction boundary."""
    m = shared_receiver(w.program, w.decode, words)
    for index, sequence in enumerate(frame_seq):
        m.put(FRAME + STEP * index + 8, 4, sequence)
    transfer(m, w)
    if wake is not None:
        m.put(WAKE, 1, wake)
    watches = {0x11D71, 0x6F83, 0x7059, 0x7086, 0x4086, 0x70D8}
    reads = []
    get = m.get

    def read(addr, width):
        if TAIL <= addr < TAIL + 4 or ENGINE <= addr < ENGINE + 0x300:
            reads.append(addr)
        return get(addr, width)

    m.get = read
    try:
        path = run_receiver(m, 0x6F60, 0x7107, watches)
    finally:
        del m.get
    assert not reads
    slots = [r['r11'] for pc, _, r in path if pc == 0x6F83]
    matched = [(r['r12'] - FRAME) // STEP for pc, _, r in path if pc == 0x7086]
    assert matched == expect and len(matched) == len(slots)
    assert sum(pc == 0x4086 for pc, _, r in path) == len(expect)
    assert sum(pc == 0x11D71 for pc, _, r in path) == len(expect)
    assert sum(pc == 0x70D8 for pc, _, r in path) == len(expect)
    data, notice = packets_from(m, [0, 0])
    assert data == [v for i in expect for v in (0x480BB9, *words[i])]
    assert notice == [0x7D5] * len(expect)
    for slot, index in zip(slots, matched):
        dest = 0x473D4 + 0x324 * (frame_seq[index] & 15)
        assert read_bytes(m, dest, 68) == read_bytes(w, RAW + 68 * slot, 68)
        assert m.get(FRAME + STEP * index, 4) == 3
    return dict(
        slots=slots,
        matched=matched,
        header_count=len(data) // 19,
        notices=list(map(hex, notice)),
        slots_after=list(read_bytes(m, READY, 2)),
    )


def stages(w, words):
    # Stop before each store. Each receiver is independent, so it cannot clear
    # the pending flag in the ongoing producer replay.
    start = 0x37B0C
    rows = []
    pcs = []
    for stop, expect in (
        (0xA5C1, []),
        (0xA5CE, []),
        (0xA5DE, [0]),
        (0x37D1A, [0]),
        (0x37D1E, [0]),
        (END, [0]),
    ):
        pcs += output(w, start, stop)
        start = stop
        receiver = consume_snapshot(w, words, expect)
        rows.append(
            dict(
                before=hex(stop) if stop != END else 'returned',
                state=w.get(READY + 1, 1),
                wake=w.get(WAKE, 1),
                notify=w.get(0xFF02B040, 4),
                active=w.get(SHARED + 0x109, 1),
                tail=hex(w.get(TAIL, 4)),
                done=w.get(DONE, 2),
                receiver=receiver,
            )
        )
        if stop in (0xA5C1, 0xA5CE):
            rows[-1]['forced_wake_receiver'] = consume_snapshot(
                w, words, [0] if stop == 0xA5CE else [], wake=1
            )
    assert [row['state'] for row in rows] == [1, 2, 2, 2, 2, 2]
    assert [row['wake'] for row in rows] == [0, 0, 1, 1, 1, 1]
    assert [row['notify'] for row in rows] == [0, 0, 0, 1, 1, 1]
    assert [row['active'] for row in rows] == [1, 1, 1, 255, 255, 255]
    assert pcs[-8:] == [0x37DC3, 0xA5B9, 0xA5C1, 0xA5CE, 0xA5DE, 0x37DCE, 0x37D1A, 0x37D1E]
    return rows


def scheduler_window(w, last):
    """Probe only the wrapping ticket comparison at +292E7, not the whole scheduler."""
    m = clone(w)
    frozen = last - 17
    # A final ticket would see the same predecessor byte with 16 groups
    # missing. While it is frozen, check all earlier contiguous admissions.
    m.put(TAIL, 1, frozen & 15)
    blocked = []
    for ticket in range(frozen + 1, last + 1):
        m.regs.update(r11=ticket, sp=STACK)
        m.run(0x292E0, {0x290F0, 0x292F4})
        if m.exit_pc == 0x290F0:
            blocked.append(ticket)
    assert blocked == [last - 1]
    return dict(
        frozen=frozen,
        first_blocked=blocked[0],
        tail_byte=frozen & 15,
        would_match_terminal_if_block_bypassed=((last - 1) & 15) == (frozen & 15),
    )


def hold(initial, final, words, *, count=4):
    """Allow later lanes to sample ready while the oldest one is stalled."""
    last = max(initial)
    first = last + 1 - count
    previous = initial[first]
    chain = clone(initial[first])
    chain.put(ENGINE + 0x1C0, 4, 0)
    assert output(chain) == [0x37B0C, 0x37D2D]
    assert chain.get(WORKER + 0x61, 1) == 1 and chain.get(TAIL, 4) == previous.get(TAIL, 4)
    pending = []
    for g in range(first + 1, last + 1):
        later = clone(initial[g])
        transfer(later, previous)
        park(later)
        assert later.regs['r12'] == (g - 1) & 15 and later.get(TAIL, 4) == previous.get(TAIL, 4)
        pending.append(later)
    assert not consume_snapshot(pending[-1], words, [])['notices']
    chain.put(ENGINE + 0x1C0, 4, 1)
    chain.regs.update(r0=WORKER, sp=STACK, lr=LOAD_BASE + END)
    output(chain)
    order = [chain.get(TAIL, 1)]
    for g, later in enumerate(pending, first + 1):
        transfer(later, chain)
        assert later.get(ENGINE + 0x1C0, 4) == 0
        marks = output(later, 0x37E0C)
        assert 0x37D2D not in marks and 0x37D35 not in marks
        assert later.get(TAIL, 1) == g & 15 and (0x37DC3 in marks) == (g == last)
        order.append(later.get(TAIL, 1))
        chain = later
    assert read_bytes(chain, RAW + 68, 68) == read_bytes(final, RAW + 68, 68)
    return dict(
        held_group=first,
        ready_before_predecessor=list(range(first + 1, last + 1)),
        resumed_with_status=0,
        repolls=0,
        advance=order,
        receiver=consume_snapshot(chain, words, [0]),
    )


def identity(terminal, previous, words):
    """Impossible combinations isolate field dependencies, not scheduler outcomes."""
    raw = RAW + 68
    last = terminal.get(WORKER + 0x5C, 2)
    # Keep predecessor and terminal decision, but change the local picture
    # sequence and group. The native return still refers to the sequence
    # established during group 0, while the new group changes the tail refy.
    alt = clone(terminal)
    alt.put(WORKER + 0x50, 4, 1)
    seq_only = clone(alt)
    output(seq_only)
    assert seq_only.get(raw, 4) == 0 and seq_only.get(TAIL + 2, 2) == 2 * (last + 1)
    alt.put(WORKER + 0x5C, 2, last - 1)
    output(alt)
    assert alt.get(raw, 4) == 0 and alt.get(TAIL + 2, 2) == 2 * last
    same = consume_snapshot(alt, words, [0])
    alt.put(raw, 4, 16)
    different = consume_snapshot(alt, words, [1], frame_seq=(0, 16))
    # Force the terminal flag one group early. Unmodified mailbox entries
    # have this flag only on the last group.
    premature = clone(previous)
    assert premature.get(WORKER + 0x5E, 1) == 0
    premature.put(WORKER + 0x5E, 1, 1)
    assert 0x37DC3 in output(premature)
    early = consume_snapshot(premature, words, [0])
    return dict(
        changed_worker_sequence_only=consume_snapshot(seq_only, words, [0]),
        changed_worker_sequence_and_group=same,
        changed_tail_refy=alt.get(TAIL + 2, 2),
        forced_report_sequence_16_same_low_nibble=different,
        forced_terminal_one_group_early=early,
        ring_comparison=scheduler_window(terminal, last),
    )


def other_producer(m, seq):
    """Check the second publishing call site, not the body of its conversion."""
    slot = 0x471FC + 0x324 * seq
    flag = m.get(slot + 0x160, 4)
    assert flag == m.get(slot + 0x27C, 2) == 0x121
    for value in (flag, 1):
        x = clone(m)
        x.regs.update(r1=slot, r12=slot, r13=seq * 0x324, r11=0)
        x.put(slot + 0x27C, 2, value)
        x.run(0x5264, 0x5268)
        x.run(0x5274, 0x5278)
        assert x.get(slot + 0x160, 4) == value
        x.run(0x6253, {0x3577, 0x6270})
        assert x.exit_pc == (0x3577 if value == 1 else 0x6270)
    return dict(flags=hex(flag), normal_stop='0x6270', forced_flags_1_stop='0x3577')


def trial(program, decode, saved, words):
    n = len(saved[0])
    assert n in (68, 92) and n == len(saved[1])
    prior = None
    initial = {}
    frames = []
    for seq, frame in enumerate(saved):
        slot = 1 - seq
        raw = RAW + 68 * slot
        for g, pic in frame.items():
            ticket = n * seq + g
            w = mailbox(program, decode, pic, g, prior, seq, n * seq)
            assert w.get(TAIL, 1) == (ticket - 1) & 15
            assert w.get(WORKER + 0x5E, 1) == int(g == n - 1)
            if seq == 0 and g >= n - 4:
                initial[g] = clone(w)
            marks = output(w)
            assert marks[:4] == [0x37B0C, 0x37D2D, 0x37D35, 0x37B5E]
            assert marks[-2:] == [0x37D1A, 0x37D1E]
            assert marks.count(0x37D2D) == 1
            assert (0x37D76 in marks) == (g == 0)
            assert (0x37DC3 in marks) == (g == n - 1)
            assert w.get(TAIL, 1) == ticket & 15 and w.get(DONE, 2) == ticket // 4 + 1
            assert w.get(READY + slot, 1) == 1 + int(g == n - 1)
            assert w.get(raw, 4) == seq and w.get(raw + 0x28, 4) == (g + 1) * (g + 2) // 2
            if seq and g == n - 2:
                only_a = consume_snapshot(w, words, [0])
            prior = w
        assert w.get(raw + 0x20, 4) == w.get(TIMER, 4)
        frames.append(
            dict(
                sequence=seq,
                first_ticket=seq * n,
                last_ticket=ticket,
                report_slot=slot,
                status_reads_per_lane=[n // 4] * 4,
                output_only_on=n - 1,
                report_words=list(map(hex, struct.unpack('<17I', read_bytes(w, raw, 68)))),
                synthetic_stats_sum=w.get(raw + 0x28, 4),
                timer_marker=hex(w.get(TIMER, 4)),
                job=hex(words[seq][0]),
                yc_vpu=hex(words[seq][7]),
            )
        )
        if not seq:
            a = prior
    both = consume_snapshot(prior, words, [0, 1])
    assert both['slots'] == [1, 0] and only_a['slots_after'] == [1, 0]
    delayed = clone(prior)
    delayed.put(READY + 1, 1, 1)
    withheld = consume_snapshot(delayed, words, [])
    assert withheld['slots_after'] == [2, 1]
    return dict(
        frames=frames,
        forced_first_slot_unready=withheld,
        after_first_report_while_second_reserved=only_a,
        both_reports_one_wake=both,
        publication=stages(clone(initial[n - 1]), words),
        out_of_order=hold(initial, a, words),
        direct_predecessor_held=hold(initial, a, words, count=2),
        counterfactuals=identity(initial[n - 1], initial[n - 2], words),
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
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            saved = []
            alternate = []
            base = 0
            for seq, packet in enumerate(packets[:2]):
                m, info = setup(program, decode, startup, packet, seq)
                assert m.get(int(info['core_picture'], 16) + 0x58, 2) == host.height
                alternate.append(other_producer(m, seq))
                saved.append(dispatch_picture(m, info, seq, base))
                base += len(saved[-1])
            words = [list(struct.unpack('<18I', packet)) for packet in packets[:2]]
            cases[mode] = trial(program, decode, saved, words)
            cases[mode]["other_producer_gate"] = alternate
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == '__main__':
    main()
