"""Follow the GFX100S 2.13 AVC OUTPUT loop from published MBI words through DBL drain.

Cooperatively schedule the TRANS and OUTPUT scalar loops. FIFO samples, prior
group progress, memory allocation, device status, wakeups and counters are
controls. No physical DMA, pixel data, YC response or elapsed time is modeled.
"""

import argparse
import json
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_backend_records import worker
from replay_avc_live_stripe_tail import ENTRY_SIZE, WORKER, receive_worker
from replay_avc_live_stripe_tail import PRIVATE as P
from replay_avc_mbi_channels import run as scan_until
from replay_avc_mbi_stream import BANK, CREDIT, RING, stream
from replay_avc_progress import FLUSH, ME, ROW, SDMA, execute
from replay_avc_sdma_sources import queues
from replay_avc_sps_slot import read_bytes
from replay_avc_src_reissue import arm_job, experiment
from replay_avc_stripe_ready import reference
from replay_avc_trf_32 import detached
from replay_avc_trf_join import ISSUED, READY
from replay_avc_trf_status import TRF, prepare, spans
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

DBL = 0xFF180000


def begin(q, g):
    pic = read_bytes(q, CORE + 0xCAC, ENTRY_SIZE)
    m = receive_worker(q.program, q.decode, pic, mailbox_slot=0)
    # Normalize the mailbox to one packet, with no queued successor.
    m.put(0x441B0, 8, 0)
    m.put(CORE + 0x2E0, 4, 1)
    m.run(0x385C3, 0x385E8)
    assert m.get(0x441B0, 4) == m.get(CORE + 0x2E4, 4) == 1
    reference(m, pic[0x258], 0x60000000)
    m.regs.update(r11=P, r10=WORKER, r13=pic[0] & 1, sp=STACK)
    m.run(0x38616, 0x38ADA)
    # Previous job already drained. Reuse the original VDMA initialization,
    # omitting channel setup (checked separately) and the cache touch.
    assert not m.run(0x38ADA, 0x38B8F, watch={0x37D2D})
    saved = m.regs.copy()
    m.run(0xA5FF, 0xA857)
    m.regs = saved
    m.run(0x38B05, 0x387F3)
    m.run(0x387F3, 0x388E3)
    n = m.get(P + 0x184, 2)
    for off in (0xD8, 0xE4, 0xE8, 0xF0, 0xFC):
        m.put(SDMA + off, 4, 0)
    m.put(DBL + 8, 4, 1)
    m.put(SDMA + 0xC20, 4, 0)
    for a in range(0x441B8, 0x441C8, 4):
        m.put(a, 4, 0)
    assert m.get(P + 6, 2) == 2 * g and m.get(WORKER + 0x61, 1) == 0
    assert m.get(ENGINE + 0x1C0, 4) == 0
    return m, n


def shared(a):
    # Only the core-local credits, MBI rings, DBL slots, column
    # workspace and progress counters. Private stacks are deliberately separate.
    return (
        CREDIT <= a < CREDIT + 16
        or RING <= a < RING + 512
        or BANK <= a < BANK + 256
        or CORE + 0x1198 <= a < CORE + 0x195C
        or CORE + 0x2C0 <= a < CORE + 0x2C1
    )


def source(e):
    return e['base'] + 4 * e['position']


def words(e):
    return range(source(e), source(e) + 4 * len(e['words']), 4)


class Link:
    """Track ownership of each live word, from the scalar store to credit return."""

    def __init__(self, t, m, lanes, stall):
        self.lanes = lanes
        self.get, self.put = m.get, m.put
        self.tg, self.tw = t.get, t.put
        self.active = set()
        self.pub = [0, 0]
        self.sent = [0, 0]
        self.back = [0, 0]
        self.peak = [0, 0]
        self.xfers = []
        self.header_reads = []
        self.dbl = []
        self.progress = []
        self.ptr = self.get(P + 0xE8, 4)
        self.return_order = []
        self.stall = stall
        self.publications = []
        self.before = None
        self.status = 0
        self.device_reads = Counter()
        t.put = self.produce
        m.get, m.put = self.read, self.write

    def produce(self, a, w, v):
        if RING <= a < RING + 512:
            assert a not in self.active and w == 4
            self.active.add(a)
        if a in (CREDIT, CREDIT + 8):
            i = (a - CREDIT) // 8
            e = self.lanes[i][self.pub[i]]
            assert v == e['end'] and self.tg(a, 4) == e['start']
            assert self.tg(a, 4) - self.tg(a + 4, 4) <= 52
            self.peak[i] = max(self.peak[i], v - self.tg(a + 4, 4))
            assert self.peak[i] <= 64 and set(words(e)) <= self.active
            self.pub[i] += 1
        self.tw(a, w, v)

    def read(self, a, w):
        if a == DBL + 8 and self.stall and self.scan() == (len(self.lanes[0]) - 1, 1) and not self.status:
            self.status += 1
            self.before = self.snapshot()
            return 0
        if a >= SDMA:
            self.device_reads[a] += 1
        if RING <= a < RING + 512:
            assert a in self.active and w == 4
            self.header_reads.append(a)
        return self.tg(a, w) if shared(a) else self.get(a, w)

    def scan(self):
        return self.get(P + 4, 2), self.get(P + 8, 1)

    def write(self, a, w, v):
        if a == self.ptr:
            self.progress.append(v)
            if v >= 400 * (16 + len(self.lanes[0])):
                self.publications.append(self.snapshot())
        if a in (SDMA + 0x5D4, SDMA + 0x5E4):
            i = (a - SDMA - 0x5D4) // 16
            assert self.back[i] == self.sent[i] < self.pub[i]
            e = self.lanes[i][self.sent[i]]
            assert self.scan() == (e['x'], i)
            assert self.get(a - 4, 4) == source(e) and v == 0x1000000 + 4 * len(e['words'])
            assert self.tg(e['credit'] + 4, 4) == e['start']
            assert self.tg(e['bank'], 4) == e['marker'] and self.tg(e['bank'] + 4, 2) == e['index']
            assert [self.tg(b, 4) for b in words(e)] == e['words']
            self.xfers.append(e['order'])
            self.sent[i] += 1
        if a in (CREDIT + 4, CREDIT + 12):
            i = (a - CREDIT - 4) // 8
            assert self.back[i] + 1 == self.sent[i]
            e = self.lanes[i][self.back[i]]
            assert self.scan() == (e['x'] + 1, i)
            assert v == e['end'] and self.tg(a, 4) == e['start']
            assert [self.tg(b, 4) for b in words(e)] == e['words']
            for b in words(e):
                self.active.remove(b)
            self.back[i] += 1
            self.return_order.append(e['order'])
        if a == DBL + 0x10:
            self.dbl.append((self.scan(), v, self.get(DBL + 0x20, 4) & 63))
        if shared(a):
            self.tw(a, w, v)
        else:
            self.put(a, w, v)

    def snapshot(self):
        return dict(
            progress=self.progress[-1],
            scan=self.scan(),
            dbl_writes=len(self.dbl),
            submitted=self.sent[: len(self.lanes)],
            returned=self.back[: len(self.lanes)],
            consumed=[self.tg(ln[0]['credit'] + 4, 4) for ln in self.lanes],
            owned_words=len(self.active),
        )

    def check(self, events, n):
        assert self.sent == self.pub == self.back and not self.active
        assert self.xfers == list(range(len(events)))
        assert sorted(self.return_order) == self.xfers
        # Each effective position reads the header twice. A source descriptor
        # names all the words; the scalar OUTPUT loop does not load the tail.
        assert self.header_reads == [source(e) for e in events for _ in range(2)]
        assert not any(ENGINE <= a < ENGINE + 0x400 or TRF <= a < TRF + 0x100 for a in self.device_reads)
        commands = 2 * (n + 1) + 4
        assert len(self.dbl) == commands
        assert all(v for xy, v, idx in self.dbl[:-4]) and not any(v for xy, v, idx in self.dbl[-4:])
        valid = [(xy, v, idx) for xy, v, idx in self.dbl if xy[0] < n and xy[1] < len(self.lanes)]
        assert len(valid) == len(events)
        for ((x, i), v, idx), e in zip(valid, events):
            assert (x, i, idx) == (e['x'], e['phase'], e['index'])
        assert self.progress == [(17 + i) * 400 for i in range(n)] + [0xFFFFFFFF]
        full, sentinel = self.publications
        assert self.status == int(self.stall)
        assert sentinel['dbl_writes'] == commands and not sentinel['owned_words']
        if self.stall:
            assert self.before['progress'] == full['progress'] - 400
            assert full == dict(self.before, progress=full['progress'])
            assert full['dbl_writes'] == commands - 6
            assert full['owned_words'] == (5 if n == 243 else 0)
            assert full['consumed'] == ([768, 820] if n == 243 else [768])
        else:
            assert full['dbl_writes'] == commands and not full['owned_words']
        assert full['progress'] == (n + 16) * 400
        rows = []
        for lane in self.lanes:
            e = lane[-1]
            i = e['phase']
            assert self.tg(e['credit'] + 4, 4) == self.tg(e['credit'], 4) == e['end']
            rows.append(
                dict(
                    y=e['y'],
                    count=self.sent[i],
                    payload_bytes=sum(len(u['words']) * 4 for u in lane),
                    peak_unreturned_including_padding=self.peak[i],
                    last_source=hex(source(e)),
                    last_descriptor=hex(SDMA + 0x5D0 + 16 * i),
                    last_bytes=4 * len(e['words']),
                    cursor=[e['start'], e['end']],
                    last_header=hex(e['words'][0]),
                )
            )
        return dict(
            rows=rows,
            header_reads=len(self.header_reads),
            dbl_writes=commands,
            numeric_and_sentinel=self.publications,
            before_wait=self.before,
            all_addresses_words_and_returns_match=True,
        )


def wake(m):
    # Supply just a wakeup and two artificial CR10 reads. The program
    # writes the wait code, clears it and retries +37B0C.
    assert m.get(ENGINE + 0x30, 4) == 0x10 and m.decode(0x37E34)[1].startswith('mfcr')
    m.regs['r2'] = 10
    m.run(0x37E37, 0x37E5D)
    assert m.get(m.get(P + 0x14, 4) + 8, 1) == 12
    assert m.decode(0x37E60)[1] == 'wait'
    m.run(0x37E62, 0x37E67)
    m.regs['r4'] = 13


def tail(m, g):
    # Separate the job being scanned from the one eligible for a tail
    # update. The 72-byte copy and the activation flag are written AFTER
    # the scan. With no next packet, follow the actual empty-mailbox path.
    m.put(0xFF02A004, 4, 0)
    m.put(SHARED + 0x110, 4, (g - 1) & 15)
    assert m.get(P + 0x16D, 1) == 0 and m.get(CORE + 0x2C0, 1) == 1
    assert not m.run(0x389C8, 0x38969, watch={0x37D2D})
    assert m.get(P + 0x16D, 1) == 1 and m.get(WORKER + 0x5C, 2) == g
    assert m.get(WORKER + 0x66, 1) == m.get(ENGINE + 0x1C0, 4) == 0
    for start in (0x38969, 0x37E6A):
        marks = m.run(start, 0x37E34, watch={0x37D2D, 0x37D35, 0x37D1A})
        assert [pc for pc, _, _ in marks] == [0x37D2D]
        assert m.get(SHARED + 0x110, 1) == (g - 1) & 15 and m.get(CORE + 0x1F6, 2) == 0
        wake(m)
    # Simulate the status changing and the statistics register. Keep the
    # TRANS credit and the worker copied by the preceding scan.
    m.put(ENGINE + 0x1C0, 4, 1)
    m.put(ENGINE + 0x1A8, 4, 321)
    start = 0x37E6A
    sites = {0x37B34, 0x11CE1, 0x11D1A, 0x11D2A, 0x11DDB, 0xA5D7}
    hits = []
    for _ in range(80):
        marks = m.run(
            start, sites | {0x3896E}, watch={0x37D2D, 0x37D35, 0x37B5E, 0x37DC3, 0x37D1A}, budget=15000
        )
        hits.extend(pc for pc, _, _ in marks)
        pc = m.exit_pc
        if pc == 0x3896E:
            break
        size, asm = m.decode(pc)
        if pc == 0x37B34:
            assert m.regs['r4'] == 1
        elif pc in (0x11CE1, 0x11D1A):
            assert asm.startswith(('mfcr', 'clri'))
            m.regs['r11' if pc == 0x11CE1 else 'r3'] = 0
        else:
            assert asm.startswith(('mtcr', 'seti'))
        start = pc + size
    assert m.exit_pc == 0x3896E and hits == [0x37D2D, 0x37D35, 0x37B5E] + ([0x37DC3] if g == 67 else []) + [
        0x37D1A
    ]
    assert m.get(SHARED + 0x110, 1) == g & 15 and m.get(CORE + 0x1F6, 2) == 1
    return dict(
        vdma_1c0_controls=[0, 0, 1],
        tail_indices=[(g - 1) & 15, (g - 1) & 15, g & 15],
        final_path=list(map(hex, hits)),
    )


def last_inputs(m, t, e):
    """Perturb one copy at a time in detached final-column states only."""
    assert len(e['words']) == 5 and m.exit_pc == 0x38078
    base = detached(m)
    base.memory.update((a, v) for a, v in t.memory.items() if shared(a))
    addr = source(e)
    field = e['bank'] + 4

    def readout(focus=None):
        v = detached(base)
        if focus == 'ring_index':
            v.put(addr, 4, v.get(addr, 4) ^ (1 << 16))
        elif focus == 'bank_index':
            v.put(field, 2, v.get(field, 2) ^ 1)
        elif focus == 'ring_length':
            v.put(addr, 4, v.get(addr, 4) - (1 << 24))
        scan_until(v, 0x38078, 0x38216)
        channel = SDMA + 0x5D0 + 16 * e['phase']
        assert v.get(channel, 4) == addr
        return [v.get(channel + 4, 4), v.get(DBL + 0x20, 4) & 63]

    controls = {
        focus or 'reference': readout(focus) for focus in (None, 'ring_index', 'bank_index', 'ring_length')
    }
    assert controls['reference'] == controls['ring_index'] == [0x01000014, e['index']]
    assert controls['bank_index'] == [0x01000014, e['index'] ^ 1]
    assert controls['ring_length'] == [0x01000010, e['index']]
    return dict(row=e['y'], sdma_command_and_dbl_low6=controls)


def output_wake(m, reason):
    # The wait service ran already. Supply clock samples and one wake, then
    # let the caller retry the local slot or the device readiness poll.
    m.regs['r3'] = 10
    m.run(0x37A80, 0x37AB0)
    assert m.get(CORE + 0x19A8, 1) == reason and m.decode(0x37AB3)[1] == 'wait'
    m.run(0x37AB5, 0x37ABE)
    m.regs['r3'] = 20
    return 0x37AC1


def scan_pair(q, g, lanes, stall, *, on_dbl_wait=None, initial=None, row_source=None):
    """Stop before retiring the predecessor. Optionally run a peer during the DBL wait."""
    events = sorted((e for lane in lanes for e in lane), key=lambda e: e["order"])
    m, n = begin(q, g) if initial is None else initial
    t, _ = prepare(worker(q, g) if row_source is None else row_source)
    tg = t.get
    values = iter(word for e in events for word in e['words'])
    markers = iter([0, 0] + [e['marker'] for e in events] + [0])

    def tr(a, w):
        if a == TRF + 8:
            return 9
        if a in (TRF + 0x84, TRF + 0x8C):
            return 2
        if a == TRF + 0x6C:
            return next(values)
        if a == TRF + 0x48:
            return next(markers)
        return tg(a, w)

    link = Link(t, m, lanes, stall)
    t.get = tr
    t.execute(0x2CF79, 0x2C434)
    tp = 0x2C434
    xp = 0x388E3
    stat = Counter()
    probes = []
    # Alternate on local slot waits. TRANS wait accounting and hardware
    # wake latency are skipped. Both threads must pass their own rechecks.
    for _ in range(140):
        while tp != 0x2D102:
            t.run(tp, {0x2C2C0, 0x2CE9F, 0x2C838, 0x2C8B4, 0x2D102}, budget=16000)
            tp = t.exit_pc
            if tp == 0x2C2C0:
                assert t.regs['r0'] == 14 and t.regs['lr'] == LOAD_BASE + 0x2CBDD
                stat['trans_' + hex(t.regs['r0'])] += 1
                tp = t.regs['lr'] - LOAD_BASE
                break
            if tp == 0x2CE9F:
                stat['trans_mbi'] += 1
                tp = 0x2CEA4
                break
            if tp == 0x2D102:
                spans(t, True)
                t.execute(0x2D102, 0x2D642)
                t.execute(0x2D642, 0x2D626)
                break
            reg = t.decode(tp)[1].split()[1]
            v = t.regs[reg] & 255
            t.regs[reg] = v if v < 128 else v | 0xFFFFFF00
            tp += 2
        while xp != 0x389C8:
            m.run(
                xp,
                {0x376FD, 0x37797, 0x377A6, 0x37885, 0x3822F, 0x37E7F, 0x37A7D, 0x389C8, 0x38078},
                budget=25000,
            )
            xp = m.exit_pc
            if xp == 0x38078:
                col, phase = link.scan()
                if col == n - 1 and not stall:
                    probes.append(last_inputs(m, t, lanes[phase][col]))
                m.run(xp, 0x3807B)
                xp = 0x3807B
                continue
            if xp == 0x37A7D:
                assert m.regs["r1"] == 11 and stall and link.before
                stat['out_dbl_ldr'] += 1
                if on_dbl_wait is not None:
                    on_dbl_wait(m, link)
                xp = output_wake(m, 11)
                continue
            if xp == 0x37E7F:
                assert m.regs['r0'] == 8
                stat['out_' + hex(m.regs['r0'])] += 1
                execute(m, 0x37E7F, 0x37A7D)
                xp = output_wake(m, 8)
                break
            if xp == 0x389C8:
                break
            op, reg = m.decode(xp)[1].split()
            assert op in ('sextb', 'sexth')
            mask = 0xFF if op == 'sextb' else 0xFFFF
            v = m.regs[reg] & mask
            m.regs[reg] = v if v <= mask // 2 else v | (0xFFFFFFFF - mask)
            xp += 2
        if tp == 0x2D102 and xp == 0x389C8:
            break
    assert tp == 0x2D102 and xp == 0x389C8
    assert next(values, None) is next(markers, None) is None
    assert [tg(a, 2) for a in (ME, ROW, FLUSH, READY, ISSUED)] == [n, n, n, n, n + 16]
    row = link.check(events, n)
    del t.get, t.put, m.get, m.put
    # Preserve the shared view for any subsequent service inside a
    # retirement wait, including the column counters used by +377AD.
    m.memory.update((a, v) for a, v in t.memory.items() if shared(a))
    assert len(probes) == (0 if stall else len(lanes))
    assert stat['out_dbl_ldr'] == int(stall)
    return m, dict(**row, waits=stat, isolated_controls=probes)


def run_pair(q, g, lanes, stall):
    m, row = scan_pair(q, g, lanes, stall)
    return dict(**row, empty_mailbox=tail(m, g))


def test(q, g):
    # Get independent per-coordinate expectations. The second TRANS
    # execution shares memory with OUTPUT and has no injected consumer.
    _, lanes = stream(q, g)
    fast = run_pair(q, g, lanes, False)
    held = run_pair(q, g, lanes, True)
    assert fast['rows'] == held['rows']
    return dict(group=g, ready=fast, one_dbl_wait=held, lower_bounds_ms=dict(last_row=None, all_yc=None))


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
        for mode in ('stock_5E', 'A1_custom_crop_and_target_3882x2912'):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            saved = {}
            experiment(
                m, info, host.height, job, observe=lambda g, a, b, saved=saved: saved.update({g: (a, b)})
            )
            g = (host.height - 1) // 32
            q = queues(*saved[g], g)[0]
            cases[mode] = test(q, g)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == '__main__':
    main()
