"""GFX100S 2.13 AVC dispatch ownership and OUTPUT mailbox handoff.

Arbitration order, hardware IDs, frame availability, ring credit, earlier scan
completion, MMIO status and wakeups are controlled. Initialize each selected ME
publication separately with the dispatched local picture. Exercise the OUTPUT
mailbox, task activation and waits, skipping pixel loops and cache maintenance.
No physical assignment, interrupt delivery, bus timing or YC result is measured.
"""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from replay_avc_live_stripe_tail import PRIVATE as P
from replay_avc_live_stripe_tail import WORKER as W
from replay_avc_live_stripe_tail import receive_worker
from replay_avc_mbi_channels import run as scan
from replay_avc_progress import SDMA
from replay_avc_sps_slot import GLOBAL, read_bytes
from replay_avc_src_reissue import admit, arm_job, clone
from replay_avc_stripe_ready import reference
from replay_avc_yc_group import (
    CONTEXT,
    CORE,
    ENGINE,
    SHARED,
    STACK,
    arm_packets,
    configure_source,
    setup,
)
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

Q = CORE + 0x7B4
PIC = CORE + 0x2EC
SYS = 0xFF02B000
MAIL = CORE + 0xCAC
CT = CORE + 0x2E0


def step(m, start, stops):
    sites = {0x11CE1, 0x11D1A, 0x11D2A, 0x29220, 0x2930F, 0x29358}
    for _ in range(28):
        m.run(start, sites | stops)
        pc = m.exit_pc
        if pc in stops:
            return pc
        n, s = m.decode(pc)
        if pc == 0x11CE1:
            m.regs['r11'] = 2
        elif pc == 0x11D1A:
            m.regs['r3'] = 0
        elif pc == 0x29220:
            m.regs['r4'] = (((m.regs['r4'] & 65535) ^ 32768) - 32768) & 0xFFFFFFFF
        else:
            assert s.startswith(('mtcr', 'seti'))
        start = pc + n
    raise RuntimeError(hex(pc))


def enter(m, core, history, continuation):
    m.put(SYS, 4, core)
    m.put(CORE + 8, 1, core)
    m.put(CORE + 0x1F4, 2, history[1])
    m.put(CORE + 0x1F6, 2, max(0, history[1] - 1))
    m.put(Q, 12, history[0])
    m.regs.update(r0=Q, r1=PIC, sp=STACK, r9=PIC, r11=CONTEXT, r8=PIC, lr=0)
    if continuation:
        m.put(PIC, 0x264, history[2])
    else:
        m.run(0x8AC7, 0x8B4D)
    assert m.get(Q + 4, 1) == 1
    m.regs.update(r13=CONTEXT if continuation else Q, r8=PIC, r11=CONTEXT, sp=STACK)
    m.run(0x2BCC7 if continuation else 0x989C, 0x29210)
    assert m.regs['r0'] == Q and m.regs['r1'] == PIC, (m.regs, core, history)
    return step(m, 0x29210, {0x290F0, 0x292F4, 0x293D1, 0x293DF})


def send(m, info, g, count):
    x = clone(m)
    x.regs.update(r9=PIC, r11=CONTEXT, sp=STACK, lr=0)
    configure_source(x, x.decode, info)
    x.put(CONTEXT + 0x100, 2, 0)
    x.put(CONTEXT + 0x106, 1, 0)
    x.put(CONTEXT - 8, 4, count)
    x.put(CONTEXT - 4, 4, 0)
    for off in (0, 4, 8):
        x.put(CT + off, 4, count)
    x.run(0x9850, 0x2B39C)
    # One entry. Hold either consumer one behind, then withhold both.
    if count:
        for mask in (1, 2, 3):
            z = clone(x)
            for bit in (1, 2):
                if bit & mask:
                    z.put(CT + 4 * bit, 4, count - 1)
            z.run(0x2B39C, 0x290F0)
            assert z.regs['r1'] == 0x18 and z.get(CT, 4) == count
            for bit in (1, 2):
                z.put(CT + 4 * bit, 4, count)
            z.run(0x2BD29, 0x2B40E)
            assert z.get(CT, 4) == count + 1
    x.run(0x2B39C, 0x2B40E)
    if count:
        assert read_bytes(z, MAIL, 0x264) == read_bytes(x, MAIL, 0x264)
    assert x.get(CONTEXT + 0x74, 4) == g and x.get(CT, 4) == count + 1
    return read_bytes(x, MAIL, 0x264)


def schedule(frames, job, order=(0, 1, 2, 3), *, owners=None):
    """Return first four and last eight A mailboxes, and optional first four B mailboxes."""
    assert sorted(order) == list(range(4)) and 1 <= len(frames) <= 2
    slots = admit(frames[0][0].program, frames[0][0].decode, job)
    assert slots[-1] == (4, 4)
    packets = {}
    if owners is None:
        owners = []
    history = [(0, 0)] * 4
    base = 0
    for seq, (origin, info) in enumerate(frames):
        m = clone(origin)
        published = int(info['shared_picture'], 16)
        m.put(GLOBAL + 0x42, 2, base)
        m.regs.update(r7=published, r5=SHARED, r2=0, r10=seq, sp=STACK)
        m.put(STACK + 0x10, 4, seq)
        m.run(0x11AA4, 0x11AEA)
        m.run(0x11AED, 0x11B17)
        end = m.get(GLOBAL + 0x42, 2)
        n = end - base
        assert m.get(published + 0x242, 2) == base and m.get(published + 0x240, 2) == n
        m.regs.update(r11=CONTEXT, r12=CORE, r0=0, r1=0)
        m.run(0x99D0, 0x9A06)
        assert m.get(CONTEXT + 0x1AC, 4) == Q
        m.put(CORE + 0x1EC, 4, 1)
        m.put(SHARED + 0xAD4, 4, 0)
        m.put(SHARED + 0x10A, 2, base)
        m.put(SHARED + 0x10C, 2, 0)
        m.put(SHARED + 0x54, 4, seq + 1)
        m.put(SHARED + 0x4D, 1, slots[-1][0])
        m.put(SHARED + 0x4E, 1, slots[-1][1])
        seen = [0] * 4
        for g in range(n if seq == 0 else 4):
            m.put(SHARED + 0x110, 1, max(-1, base + g - 5) & 15)
            # Probe every candidate up to the lock, with no global writes yet.
            # The only arbitration input is which of the initially eligible cores wins.
            eligible = []
            for c in order:
                pc = enter(m, c, history[c], bool(seen[c]))
                if pc == 0x292F4:
                    eligible.append(c)
                else:
                    assert pc == 0x290F0 and m.regs['lr'] == 0x1000 + 0x2922F
                    assert m.get(Q + 6, 2) + m.get(Q + 8, 1) > base + g
            assert len(eligible) == max(1, 4 - base - g)
            c = eligible[0]
            owners.append(c)
            assert enter(m, c, history[c], bool(seen[c])) == 0x292F4
            code = step(m, 0x292F4, {0x9834, 0x2B2C4, 0x290F0, 0x293DF, 0x293D1})
            assert code == (0x2B2C4 if seen[c] else 0x9834)
            assert m.get(Q + 6, 2) == base + g and m.get(Q + 8, 1) == 4 and m.get(Q + 10, 1) == 1
            assert m.get(SHARED + 0x10A, 2) == base + g + 1 and m.get(PIC + 2, 2) == n - g - 1
            assert m.get(CORE + 0x1F4, 2) == history[c][1] + 1
            history[c] = (m.get(Q, 12), m.get(CORE + 0x1F4, 2), m.get(PIC, 0x264))
            if g < 4 or g > n - 9:
                b = send(m, info.copy(), g, history[c][1] - 1)
                assert b[0] == (int(g >= 4) | 4 * int(g == n - 1)) and b[1] == (base + g) & 15
                packets[seq, g] = b
            seen[c] += 1
        if seq == 0:
            for c in order:
                assert enter(m, c, history[c], True) == 0x293D1
                m.run(0x293D1, 0x293DD)
                assert m.get(Q, 4) == 1
                history[c] = (m.get(Q, 12), m.get(CORE + 0x1F4, 2), m.get(PIC, 0x264))
        base = end
    return packets


CONS = 0x441B0


def post(m, b, count):
    for i, v in enumerate(b):
        m.put(MAIL + i, 1, v)
    m.put(CT, 4, count)
    m.put(CORE + 0x1F4, 2, count)


def wait_wake(m):
    m.regs['r2'] = 10
    m.run(0x37E37, 0x37E5D)
    assert m.get(CORE + 0x19A8, 1) == 12
    assert m.decode(0x37E60)[1] == 'wait'
    m.run(0x37E62, 0x37E67)
    m.regs['r4'] = 13


def origin_for(frames, packets, g, owners):
    core = owners[g]
    a = frames[0][0]
    seed = packets[0, owners.index(core)]
    m = receive_worker(a.program, a.decode, seed, mailbox_slot=0)
    reference(m, seed[0x258], 0x60000000)
    m.put(SYS, 4, core)
    m.put(0xFF02A004, 4, 0)
    m.put(CONS, 8, 0)
    post(m, seed, 1)
    m.regs.update(r0=P, sp=STACK)
    m.run(0x38530, 0x38B8F)
    regs = m.regs.copy()
    m.run(0xA5FF, 0xA857)
    m.regs = regs
    m.run(0x38B05, 0x387F3)
    count = owners[: g + 1].count(core)
    # The first group initializes geometry. Skip intervening groups and
    # supply their consumed packet count before the selected continuation.
    m.put(CONS, 4, count - 1)
    post(m, packets[0, g], count)
    m.run(0x38A48, 0x388E3)
    assert m.get(P + 0x3E6, 2) == g and m.get(CT + 4, 4) == count
    m.put(SHARED + 0x110, 4, (g - 1) & 15)
    m.put(CORE + 0x1F6, 2, count - 1)
    m.put(CORE + 0x2C0, 1, count)
    m.put(CORE + 0x1F4, 2, count)
    for off in (0xD8, 0xE4, 0xFC, 0xC20):
        m.put(SDMA + off, 4, 0)
    return m, count


def drive(m, start, stop):
    sites = {0x37B34, 0x11CE1, 0x11D1A, 0x11D2A, 0x11DDB, 0xA5D7, 0x37885, 0x379BC, 0x37A60}
    watch = {0x37D2D, 0x37D35, 0x37D1A, 0x37DC3, 0x389CD, 0x385E6, 0x38ADA, 0x38969, 0x38616}
    seen = []
    for _ in range(80):
        events = m.run(start, sites | {stop}, watch=watch, budget=15000)
        seen.extend(pc for pc, _, _ in events)
        pc = m.exit_pc
        if pc == stop:
            return seen
        n, s = m.decode(pc)
        if pc == 0x37885:
            m.regs['r4'] = (((m.regs['r4'] & 65535) ^ 32768) - 32768) & 0xFFFFFFFF
        elif pc == 0x37B34:
            assert m.regs['r4'] in (0, 1)
        elif pc == 0x11CE1:
            m.regs['r11'] = 4
        elif pc == 0x11D1A:
            m.regs['r3'] = 0
        else:
            assert s.startswith(('seti', 'mtcr'))
        start = pc + n
    raise RuntimeError(hex(pc))


def identity(m):
    return [m.get(W + off, w) for off, w in ((0x50, 4), (0x5C, 2), (0x61, 1), (0x63, 1))]


def out(frames, packets, owners, g, next_id, late):
    m, count = origin_for(frames, packets, g, owners)
    b = packets[next_id]
    cross = bool(next_id[0])
    if not late:
        post(m, b, count + 1)
    path = drive(m, 0x389C8, 0x37E34 if late or cross else 0x388E3)
    expected = [0x389CD] + (
        [0x38969, 0x37D2D] if late else [0x385E6, 0x38616] + ([0x38ADA, 0x37D2D] if cross else [])
    )
    assert path == expected
    old = identity(m)
    assert old == [0, g, 1, g & 15]
    assert read_bytes(m, W, 72) == packets[0, g][0x44:0x8C]
    assert m.get(CT + 4, 4) == count + int(not late)
    assert m.get(P + 0x3E6, 2) == (g if late else next_id[1])
    if not late:
        assert read_bytes(m, P + 0x1B8, 72) == b[0x44:0x8C]
    if not (late or cross):
        # Enter the actual scan and inject one completed column operation. The
        # subsequent poll must still identify the predecessor. Skip to scan exit.
        scan(m, 0x388E3, 0x37F1C)
        m.run(0x37F1C, 0x37F2F)
        assert drive(m, 0x38216, 0x383A1) == [0x37D2D] and identity(m) == old
        m.run(0x383CD, 0x38AD5)
        assert drive(m, 0x38AD5, 0x37E34) == [0x37D2D]
    if late:
        post(m, b, count + 1)
    wait_wake(m)
    assert drive(m, 0x37E6A, 0x37E34) == [0x37D2D]
    assert m.get(SHARED + 0x110, 1) == (g - 1) & 15 and m.get(CORE + 0x1F6, 2) == count - 1
    assert identity(m) == old and not m.get(ENGINE + 0x1C0, 4)
    wait_wake(m)
    m.put(ENGINE + 0x1C0, 4, 1)
    m.put(ENGINE + 0x1A8, 4, 91)
    # After +1C0 passes, an absent TRANS credit or missing predecessor
    # still holds the old tail. Neither fork reaches the next activation.
    for off, w, value, stop in (
        (CORE + 0x2C0, 1, count - 1, 0x37B39),
        (SHARED + 0x110, 1, (g - 2) & 15, 0x37E01),
    ):
        x = clone(m)
        x.put(off, w, value)
        assert drive(x, 0x37E6A, stop) == [0x37D2D, 0x37D35]
        assert x.get(CORE + 0x1F6, 2) == count - 1 and identity(x) == [0, g, 0, g & 15]
    stop = 0x38970 if late else (0x38B8F if cross else 0x389CD)
    released = drive(m, 0x37E6A, stop)
    assert released == [0x37D2D, 0x37D35] + [0x37DC3] * int(g in (67, 91)) + [0x37D1A]
    assert m.get(SHARED + 0x110, 1) == g & 15 and m.get(CORE + 0x1F6, 2) == count
    assert identity(m) == [0, g, 0, g & 15]
    if late:
        # Arrival during the empty-mailbox drain still leaves a second wait.
        assert m.get(CT + 4, 4) == count and m.get(CT, 4) == count + 1
        assert not drive(m, 0x38976, 0x37A7D)
        m.regs['r3'] = 10
        m.run(0x37A80, 0x37AB0)
        assert m.get(CORE + 0x19A8, 1) == 5 and m.decode(0x37AB3)[1] == 'wait'
        m.run(0x37AB5, 0x37ABE)
        m.regs['r3'] = 13
        m.run(0x37AC1, 0x37AD4)
        assert drive(m, 0x37AD7, 0x38B8F) == [0x385E6, 0x38616, 0x38ADA]
    if cross:
        regs = m.regs.copy()
        m.run(0xA5FF, 0xA857)
        m.regs = regs
        m.run(0x38B05, 0x387F3)
        m.run(0x387F3, 0x388E3)
        # Controlled endpoint of the next scan.
        m.run(0x389C8, 0x389CD)
    assert m.get(CT + 4, 4) == count + 1 and m.get(W + 0x61, 1) == 0
    assert drive(m, 0x389CD, 0x38A44) == [0x389CD]
    assert identity(m) == [*next_id, 1, b[1]]
    assert read_bytes(m, W, 72) == b[0x44:0x8C]
    return {
        'prior_seq_group_active_index': old,
        'first_path': list(map(hex, path)),
        'successor_ack_before_prior_tail': not late,
        'prior_retirement': list(map(hex, released)),
        'extra_wait_code': 5 if late else None,
        'next_seq_group_active_index': identity(m),
    }


def trial(frames, height, job):
    cases = []
    cap = 68 if height == 2160 else 92
    targets = (67,) if height == 2160 else (90, 91)
    for order in ((0, 1, 2, 3), (3, 0, 1, 2)):
        owners = []
        packets = schedule(frames, job, order, owners=owners)
        assert len(owners) == cap + 4 and owners[:4] == list(order) and owners[4:] == owners[:-4]
        for g in targets:
            core = owners[g]
            tickets = [i for i, c in enumerate(owners) if c == core]
            prev, old, next_ticket = tickets[-3:]
            assert old == g and prev == g - 4 and next_ticket == g + 4
            following = (1, next_ticket - cap)
            cases.append(
                {
                    'first_winners': order,
                    'core_control': core,
                    'tickets': [prev, g, next_ticket],
                    'mail_flags': [packets[key][0] for key in ((0, prev), (0, g), following)],
                    'continuation': out(frames, packets, owners, prev, (0, g), False),
                    'queued_B': out(frames, packets, owners, g, following, False),
                    'late_B': out(frames, packets, owners, g, following, True),
                }
            )
    return cases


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
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            frames = [setup(program, decode, startup, packets[seq], seq) for seq in (0, 1)]
            cases[mode] = trial(frames, host.height, job)
    print(json.dumps({'scope': __doc__, 'cases': cases}, indent=2))


if __name__ == '__main__':
    main()
