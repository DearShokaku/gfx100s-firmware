"""GFX100S 2.13 SYSCTRL +0x38 ownership tests and AVC OUTPUT queue trace.

Real firmware control flow with injected ID, CR 0x12, status, ring availability,
counter levels and scheduled losses of ownership. No interrupt or bus model.
The nominal input is 0x5E. The 0xA1 crop and target exist only in replay.
"""

import argparse
import json
import struct
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE, MASK32
from replay_avc_counter_config import Probe, SYS, scan
from replay_avc_counter_report import worker, RD, WR, STAT, triple
from replay_avc_handoff_receipt import dispatch_picture, output, transfer
from replay_avc_input_release import FRAME, QUEUE, packets_from, run_receiver, shared_receiver
from replay_avc_live_stripe_tail import END, WORKER
from replay_avc_src_join import RAW, READY, TAIL
from replay_avc_yc_group import ENGINE, SHARED, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_program_region
from replay_stock_encoder_options import session_options

LOCK = SYS + 0x38
STATUS = ENGINE + 0x1C0
# Entry PCs for AVC. The two common lock helpers and the two ring
# operations have identical instruction sequences in HEVC.
TRY = 0x11CAE
TAKE = 0x11CD8
POP = 0x11D51
PUSH = 0x11D9B


class Trace:
    """Supply a rival readback for the first N nonzero writes only."""

    def __init__(self, m, losses=0, on_loss=None):
        self.m, self.losses, self.on_loss = m, losses, on_loss
        self.events = []
        self.get, self.put = m.get, m.put

    def __enter__(self):
        self.m.get, self.m.put = self.read, self.write
        return self.events

    def __exit__(self, *_):
        del self.m.get, self.m.put

    def read(self, a, n):
        v = self.get(a, n)
        if a in (STATUS, STAT, RD, WR, LOCK):
            assert n == 4
            self.events.append(('R', a, v))
        return v

    def write(self, a, n, v):
        if a == LOCK or SYS + 0x40 <= a <= SYS + 0x5C:
            assert n == 4
            self.events.append(('W', a, v))
        if a == LOCK and v and self.losses:
            assert self.get(a, n) not in (0, v)
            self.losses -= 1
            if self.on_loss:
                self.on_loss(self)
            return
        self.put(a, n, v)


def describe(e):
    return [[op, hex(a), hex(v)] for op, a, v in e]


def inventory(raw, d, expected):
    """Only classify fixed offset references reached from the known base."""
    m = Probe(raw, d)
    accesses = set()
    for pc in range(len(raw) - 5):
        n, s = d(pc)
        if s.startswith('movn ') and s.endswith(',0xfd4fff'):
            found, _ = scan(d, m, pc + n, s.split()[1].split(',')[0])
            accesses.update((p, op) for p, op, a in found if a == 0x38)
    loads = sorted(p for p, op in accesses if op == 'ld')
    stores = sorted(p for p, op in accesses if op == 'st')
    assert (len(loads), len(stores)) == (7, 18)
    assert {0xFC, expected + 0x11CC9, expected + 0x11D21}.issubset(stores)
    # Every candidate release is preceded by an mtcr to CR 0xe in
    # the local fall-through. This says nothing about its bus semantics.
    releases = [p for p in stores if p not in (0xFC, expected + 0x11CC9, expected + 0x11D21)]
    for p in releases:
        assert any(d(i)[1].startswith('mtcr ') and d(i)[1].endswith(',0xe') for i in range(p - 14, p))
    return dict(
        reads=list(map(hex, loads)),
        requested_owners=[hex(0xFC), hex(expected + 0x11CC9), hex(expected + 0x11D21)],
        release_candidates=list(map(hex, releases)),
    )


def controlled(m, start, end, offset, signal, context, *, watch=()):
    # Service only non-emulated control-register operations at known sites.
    ops = {offset + i for i in (0x11CB5, 0x11CC7, 0x11CD2, 0x11CE1, 0x11D1A, 0x11D2A, 0x11D8E, 0x11DDB)}
    ops.update((signal + 0x1A, signal + 0x27))
    if not offset:
        ops.update((0xB220, 0xB248, 0xB204, 0xB1FB))
    seen = []
    for _ in range(40):
        path = m.run(start, ops | {end}, watch=watch)
        seen.extend(pc for pc, _, _ in path)
        pc = m.exit_pc
        if pc == end:
            return seen
        n, s = m.decode(pc)
        op, args = s.split()
        if op == 'mfcr':
            r, index = args.split(',')
            assert index == '0x12'
            m.regs[r] = context
        elif op == 'clri':
            assert args == 'r3'
            m.regs[args] = 0x51
        elif op == 'seti':
            assert m.regs[args] == 0x51
        else:
            assert op == 'mtcr' and args.endswith(',0xe') and not m.regs[args.split(',')[0]]
        start = pc + n
    raise RuntimeError('Unexpected control path')


def probe(raw, d, core, initial):
    m = Probe(raw, d)
    m.regs.update(r0=QUEUE, lr=LOAD_BASE + END)
    m.put(SYS, 4, core)
    m.put(LOCK, 4, initial)
    m.put(QUEUE + 14, 1, 2)
    return m


def ownership(raw, d, offset, signal):
    table = inventory(raw, d, offset)
    assert int(d(signal + 4)[1].split()[1], 0) == TRY + offset
    rows = []
    for core in range(4):
        # Early startup uses only ID and the same retry rule.
        boot = probe(raw, d, core, 0x35)
        boot_token = (core + 1) << 4
        with Trace(boot, 2) as history:
            boot.run(0xF1, 0x105)
        assert history == [('W', LOCK, boot_token), ('R', LOCK, 0x35)] * 2 + [
            ('W', LOCK, boot_token),
            ('R', LOCK, boot_token),
        ]
        for cr in (0, 1, 4, 5):
            token = ((core + 1) << 4) | cr
            rival = ((core + 1) << 4) | (cr ^ 1)
            for initial in (token, rival, 0):
                m = probe(raw, d, core, initial)
                # Conditional acquisition protects the waiter bitmask update.
                # Only newly acquired ownership is given up before notification.
                m.put(SHARED + 12, 1, 0b1011)
                m.put(QUEUE, 2, 0x0D02)
                nested = initial == token
                losses = 2 if initial == rival else 0
                with Trace(m, losses) as e:
                    marks = controlled(
                        m, signal, END, offset, signal, cr, watch={offset + 0x11CC9, signal + 0x22}
                    )
                assert m.get(QUEUE, 2) == 15 and m.get(LOCK, 4) == (token if nested else 0)
                expected = [('R', LOCK, initial)]
                if not nested:
                    expected += [('W', LOCK, token), ('R', LOCK, initial)] * losses + [
                        ('W', LOCK, token),
                        ('R', LOCK, token),
                        ('W', LOCK, 0),
                    ]
                assert e == expected + [('W', SYS + 0x40, 1), ('W', SYS + 0x4C, 1)], e
                assert marks == ([] if nested else [offset + 0x11CC9] * (losses + 1) + [signal + 0x22])
                if (core, cr) == (2, 5):
                    rows.append(dict(initial=hex(initial), operations=describe(e)))
    # The unconditional helper instead enters its stack diagnostic on
    # same-owner reentry. Stop before the diagnostic emitter.
    m = probe(raw, d, 2, 0x35)
    with Trace(m) as diagnostic:
        controlled(m, TAKE + offset, 0x11CFD + offset, offset, signal, 5)
    assert diagnostic == [('R', LOCK, 0x35)] and m.regs['r1'] == m.regs['sp']
    assert raw.startswith(b'Stack at %p', m.regs['r0'] - LOAD_BASE)
    table.update(conditional_trials=48, conditional_examples=rows, stack_diagnostic=hex(0x11CFD + offset))
    return table


def queues(raw, d, offset, signal):
    result = []
    for start in (PUSH, POP):
        for state in range(3):
            producer = start == PUSH
            ok = state == (0 if producer else 2)
            m = probe(raw, d, 2, 0x25)
            m.put(READY + 1, 1, state)
            with Trace(m, 2) as events:
                controlled(m, start + offset, END, offset, signal, 5)
            assert events == [('R', LOCK, 0x25)] + [('W', LOCK, 0x35), ('R', LOCK, 0x25)] * 2 + [
                ('W', LOCK, 0x35),
                ('R', LOCK, 0x35),
                ('W', LOCK, 0),
            ]
            assert m.regs['r0'] == (1 if ok else MASK32)
            assert m.get(READY + 1, 1) == (1 if ok else state)
            assert m.get(QUEUE + (13 if producer else 12), 1) == int(ok)
            assert m.get(QUEUE + (3 if producer else 1), 1) == (0 if ok else 4)
            result.append(
                dict(
                    entry=hex(start + offset),
                    slot_state=state,
                    acquired=ok,
                    slot_after=m.get(READY + 1, 1),
                    wait_mask=m.get(QUEUE + (3 if producer else 1), 1),
                )
            )
    return result


def receiver(w, words):
    m = shared_receiver(w.program, w.decode, words)
    transfer(m, w)
    m.put(FRAME + 8, 4, 0)
    m.put(LOCK, 4, 0x45)

    def blocked(trace):
        assert trace.get(READY + 1, 1) == 2 and trace.get(SHARED + 0x570, 1) == 0
        assert packets_from(m, [0, 0]) == [[], []]

    with Trace(m, 2, blocked) as events:
        sites = {0x70F7, 0x11D21, 0x11D71, 0x11D96, 0x7086, 0x4086, 0x70D8}
        path = run_receiver(m, 0x6F60, 0x7107, sites)
    marks = [p for p, _, _ in path]
    head = [0x70F7] + [0x11D21] * 3 + [0x11D71, 0x11D96]
    inputs = [0x11D21, 0x7086, 0x4086, 0x11D21, 0x11D21, 0x70D8]
    assert marks == head + inputs + [0x70F7, 0x11D21, 0x11D96], marks
    assert events[:8] == [('R', LOCK, 0x45)] + [('W', LOCK, 16), ('R', LOCK, 0x45)] * 2 + [
        ('W', LOCK, 16),
        ('R', LOCK, 16),
        ('W', LOCK, 0),
    ]
    assert not any(a in (RD, WR, STATUS, STAT) for op, a, v in events)
    assert m.get(READY + 1, 1) == 0 and m.get(LOCK, 4) == 0
    assert packets_from(m, [0, 0]) == [[0x480BB9, *words[0]], [0x7D5]]
    return dict(path=list(map(hex, marks)), delayed_head=describe(events[:8]), notice='0x7d5')


def report(raw, d, session, packets):
    m, info = setup(raw, d, session, packets[0], 0)
    pictures = dispatch_picture(m, info, 0, 0)
    count = len(pictures)
    assert count in (68, 92)
    words = [list(struct.unpack('<18I', packet)) for packet in packets[:2]]
    # Each output group restarts from independently seeded local counters.
    # Carry the native shared ring, not the synthetic lane traffic totals.
    rows = []
    w = None
    for g, pic in pictures.items():
        w = worker(raw, d, pic, 0, g, count, w)
        for a, x in ((LOCK, 0x45), (RD, 7), (WR, 9), (STAT, 23)):
            w.put(a, 4, x)
        width_term = w.get(WORKER + 0x58, 4)

        def blocked(trace):
            # Stop the first two ownership attempts after the stripe statistic
            # but before slot opening. Only the bus values should be sampled later.
            assert trace.get(READY + 1, 1) == 0 and trace.get(TAIL, 1) == 15
            assert trace.get(WORKER + 0x58, 4) == width_term + 23
            for a, x in ((STATUS, 0), (STAT, 37), (RD, 11), (WR, 16)):
                trace.put(a, 4, x)

        with Trace(w, 2, blocked) as events:
            path = output(w)
        assert events[:2] == [('R', STATUS, 1), ('R', STAT, 23)]
        if not g:
            assert events[2:] == [('R', LOCK, 0x45)] + [('W', LOCK, 16), ('R', LOCK, 0x45)] * 2 + [
                ('W', LOCK, 16),
                ('R', LOCK, 16),
                ('W', LOCK, 0),
                ('R', RD, 11),
                ('R', WR, 16),
            ]
            assert triple(w, RAW + 68) == [88, 128, width_term + 23]
        else:
            assert events[2:] == [('R', RD, 7), ('R', WR, 9)] + [('W', SYS + 0x40, 1)] * int(
                g == count - 1
            ), events
            assert w.get(LOCK, 4) == 0x45
        assert w.get(READY + 1, 1) == 1 + int(g == count - 1)
        assert (0x37DC3 in path) == (g == count - 1)
        if g in (0, 67 if count == 68 else 90, count - 1):
            rows.append(dict(group=g, report=0x37DC3 in path, events=describe(events)))
    return dict(groups=count, selected=rows, receiver=receiver(w, words))


def nested(raw, d):
    # The master marks a picture via +6F90 -> +685. Its shared word at
    # +80 undergoes a second check only after +38 acquisition succeeds.
    m = probe(raw, d, 2, 0x34)
    addr = SHARED + 0x80
    m.regs['r0'] = addr
    with Trace(m, 2) as e:
        controlled(m, 0xB21C, 0xB240, 0, 0xB512, 5)
        assert m.regs['r13'] == 0x2D and m.regs['r11'] == 0
        assert m.get(addr, 4) == 0
        # Reflect a rival claim in the window between the first test
        # and winning +38. No software tag can overwrite this claim.
        m.put(addr, 4, 0x39)
        controlled(m, 0xB240, 0xB236, 0, 0xB512, 5)
        assert m.get(addr, 4) == 0x39
        assert e[-1] == ('W', LOCK, 0)
        stop = len(e)
        controlled(m, 0xB236, 0xB234, 0, 0xB512, 5)
        assert len(e) == stop
        m.put(addr, 4, 0)
        controlled(m, 0xB234, END, 0, 0xB512, 5)
        assert m.get(addr, 4) == 0x2D and e[-1] == ('W', LOCK, 0)
        m.regs['r0'] = addr
        controlled(m, 0xB202, END, 0, 0xB512, 5)
        assert m.regs['r0'] == 1
        m.regs['r0'] = addr
        controlled(m, 0xB202, END, 0, 0xB512, 4)
        assert m.regs['r0'] == 0
        m.regs['r0'] = addr
        controlled(m, 0xB1F9, END, 0, 0xB512, 5)
        assert not m.get(addr, 4)
    assert [v for op, a, v in e if a == LOCK and op == 'W'] == [0x35] * 3 + [0, 0x35, 0]
    return dict(
        rasc_core=2,
        cr12=5,
        hardware_tag='0x35',
        software_word=hex(addr),
        software_tag='0x2d',
        rival_software_tag='0x39',
        operations=describe(e),
    )


def releases(raw, d, candidates):
    # Check all 14 immediate zero stores reachable on these local blocks
    # with explicitly initialized register arguments. +B24B uses a
    # previously loaded zero, covered by nested(). No claim of reachability
    # from a particular recording mode is made by this list.
    slices = [
        (0x153, 0x155, 0x15D, {}),
        (0x396A, 0x3970, 0x3978, {'r13': QUEUE}),
        (0x3A48, 0x3A4A, 0x3A52, {}),
        (0x49A9, 0x49AF, 0x49B7, {'r3': QUEUE}),
        (0x7927, 0x7929, 0x792C, {'r13': SYS}),
        (0x7DEF, 0x7DF6, 0x7DFE, {'r3': SHARED}),
        (0x8BF3, 0x8BF9, 0x8C06, {'r11': QUEUE}),
        (0xB52A, 0xB52C, 0xB534, {}),
        (0xB57B, 0xB57D, 0xB580, {'r1': SYS}),
        (0x11549, 0x1154B, 0x1154E, {'r12': SYS}),
        (0x11D47, 0x11D49, 0x11D4C, {'r1': SYS}),
        (0x11D8C, 0x11D8E, 0x11D96, {}),
        (0x11DD9, 0x11DDB, 0x11DE3, {}),
        (0x2930D, 0x2930F, 0x29317, {}),
    ]
    assert set(candidates) == {hex(p) for a, b, p, r in slices} | {'0xb24b'}
    for pc, mt, store, regs in slices:
        m = probe(raw, d, 2, 0x35)
        m.regs.update(regs)
        n, s = d(mt)
        assert s.startswith('mtcr ') and s.endswith(',0xe')
        arg = s.split()[1].split(',')[0]
        m.regs[arg] = 0x79
        assert d(pc)[1].split() == ['mov', arg + ',0']
        m.run(pc, mt)
        assert m.regs[arg] == 0
        with Trace(m) as e:
            m.run(mt + n, store + d(store)[0])
        assert e == [('W', LOCK, 0)]
    return dict(immediate_zero=len(slices), loaded_zero='0xb24b')


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('--dat', type=Path, required=True)
    cli.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = cli.parse_args()
    if not __debug__:
        cli.error('Run without -O to enable assertions.')
    region = read_program_region(args.dat)

    def program(off):
        length = int.from_bytes(region[off + 0x60 : off + 0x64], 'little')
        return region[off : off + length]

    avc, hevc = program(0x68000), program(0)
    for a, b, k in ((TRY, 0x11CF0, 0x96C), (0x11D1A, 0x11DE8, 0x96C), (0xB51A, 0xB562, 0x1930)):
        assert avc[a:b] == hevc[a + k : b + k]
    segments, profile = read_segments_and_profile(args.dat)
    session = session_options(segments, profile, 'H.264', 1, 1)
    assert session['fps_q16'] == 1571553 and session['bitrate_bps'] == 101711872
    result = dict(scope=__doc__, cases={})
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        for name, raw, k, s in (('avc', avc, 0, 0xB512), ('hevc', hevc, 0x96C, 0xCE42)):
            d = program_decoder(lib, raw)
            result[name] = dict(lock=ownership(raw, d, k, s), queues=queues(raw, d, k, s))
            if name == 'avc':
                result[name]['nested'] = nested(raw, d)
                result[name]['releases'] = releases(raw, d, result[name]['lock']['release_candidates'])
                for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
                    _, packets = arm_packets(segments, profile, mode)
                    result['cases'][mode] = report(raw, d, session, packets)
            d.cache_clear()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
