"""GFX100S 2.13 AVC: distinguish dispatch and completed OUTPUT using the same notification.

Exercise native dispatch, ordered OUTPUT, master interrupt and receiver paths
on the two geometries. Work credits, queue availability, core assignment,
interrupt bits, device readiness, counter inputs and scheduling are controls.
No hardware connection from an MMIO store to an interrupt is assumed.
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from replay_avc_counter_report import worker
from replay_avc_receipt_gates import arm_pair
from replay_avc_handoff_receipt import dispatch_picture, output, transfer
from replay_avc_input_release import FRAME, STEP, INPUT_REPLY, NOTICE, packets_from, shared_receiver
from replay_avc_master_gates import replay_master
from replay_avc_mbi_irq import Machine, MASTER, TASK
from replay_avc_sps_slot import GLOBAL
from replay_avc_src_join import TAIL, READY
from replay_avc_live_stripe_tail import END
from replay_avc_src_reissue import clone
from replay_avc_yc_group import CORE, ENGINE, SHARED, STACK, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

SYS = 0xFF02B000
HOST = SYS + 0x28
DOOR = SYS + 0x40
TARGET = SHARED + 0x1C
DISPATCH = SHARED + 0x56F
REPORT = SHARED + 0x570
ROLE = LOAD_BASE + 0x3D2A6
MASTER_IRQ = 1 << 23
HOST_IRQ = 1 << 18


@contextmanager
def watch(m):
    get, put, decode = m.get, m.put, m.decode
    custom = {k: vars(m)[k] for k in ("get", "put") if k in vars(m)}
    events = []
    pc = None

    def decode_at(x):
        nonlocal pc
        pc = x
        return decode(x)

    def read(a, w):
        v = get(a, w)
        if a in (SYS + 0x20, SYS + 0x24, MASTER) or ENGINE <= a < ENGINE + 0x400:
            events.append((pc, "r", a, v))
        return v

    def write(a, w, v):
        if (
            a in (DISPATCH, REPORT, INPUT_REPLY, NOTICE, TAIL, TASK + 0x6C)
            or READY <= a < READY + 2
            or HOST <= a < DOOR + 32
            or a == SYS + 0x64
        ):
            if pc == 0x2934F:
                assert (
                    get(m.regs["r9"] + 2, 2) == 0
                    and get(m.regs["r9"] + 1, 1) == (get(SHARED + 0x10A, 2) - 1) & 15
                )
            events.append((pc, "w", a, v))
        put(a, w, v)

    m.get, m.put, m.decode = read, write, decode_at
    try:
        yield events
    finally:
        del m.get, m.put
        vars(m).update(custom)
        m.decode = decode


def labels(m):
    d = {}
    m.regs["r12"] = SHARED
    for pc, field, reg, a, n in (
        (0xB98F, "master_core", "r1", TARGET, 1),
        (0xB99B, "master_allocated", "r1", TARGET + 1, 1),
        (0xB9A7, "master_signals", "r1", SHARED + 0x56C, 4),
    ):
        m.run(pc, 0xAFCC)
        assert m.program.startswith(("SESSION_RAM." + field + " ").encode(), m.regs["r0"] - LOAD_BASE)
        assert m.regs[reg] == m.get(a, n)
        d[field] = m.regs[reg]
    assert m.regs["r2"] == m.get(REPORT, 4) and m.regs["r3"] == m.get(REPORT + 4, 4)
    d["master_signals"] = [hex(m.regs["r" + str(i)]) for i in range(1, 4)]
    return d


def snapshot(program, decode, words, w, master):
    m = shared_receiver(program, decode, words)
    transfer(m, w)
    for seq in (0, 1):
        m.put(FRAME + STEP * seq + 8, 4, seq)
    m.put(TARGET, 1, master)
    m.put(TARGET + 1, 1, 1)
    m.put(SYS, 4, master)
    # Carry the last observed store as a control, separately from IRQ status.
    m.put(DOOR + 4 * master, 4, w.get(DOOR + 4 * master, 4))
    m.put(ROLE, 1, 1)
    m.put(LOAD_BASE + 0x3D0F8, 4, 0)
    m.put(CORE + 0x1F8, 4, 0)
    for off in (0x3A380, 0x3A400, 0x3A480):
        m.put(off, 1, 0)
    for a in (INPUT_REPLY, NOTICE, 0x1007E000):
        m.put(a + 2, 2, 0)
        m.put(a - 0x1000 + 2, 2, 0)
    return m


def irq(m, status, *, primary=True):
    # Master RASC interrupt entry 0, no error, watchdog, dump or special
    # command pending. Inject status independently from any notification.
    t = Machine(m)
    t.put(MASTER, 4, status)
    t.put(ROLE, 1, int(primary))
    t.put(TASK + 0x6C, 4, 0)
    t.put(LOAD_BASE + 0x3D2A5, 1, 0)
    t.put(LOAD_BASE + 0x3D2A4, 1, 0)
    t.put(GLOBAL + 0x54, 1, 0)
    t.put(LOAD_BASE + 0x3D0FC, 1, 0)
    assert t.get(SHARED + 0xAE1, 1) == t.get(SHARED + 0x569, 1) == 0
    assert t.get(SHARED + 0x7D, 1) == t.get(SHARED + 0x7C, 1)
    c = t.get(SYS, 4)
    before = [t.get(a, 1) for a in (DISPATCH, REPORT)]
    t.all_writes.clear()
    with watch(t) as log:
        t.reach(0x11C26, 0x11C3A)
    assert t.decode(t.exit_pc)[1] == "rte"
    assert log[0] == (0x11484, "r", MASTER, status)
    assert all(k == "w" for _, k, _, _ in log[1:])
    assert t.values(DOOR + c * 4) == ([0] if status & MASTER_IRQ else [])
    assert t.values(SYS + 0x2C) == ([0] if status & HOST_IRQ and primary else [])
    assert t.values(TASK + 0x6C) == ([1] if status & MASTER_IRQ else [])
    called = primary and bool(
        status & HOST_IRQ or (status & MASTER_IRQ and (m.get(SHARED + 0x56C, 4) or m.get(REPORT, 4)))
    )
    assert t.get(GLOBAL + 0x54, 1) == t.get(LOAD_BASE + 0x3D2A4, 1) == int(called)
    after = [t.get(a, 1) for a in (DISPATCH, REPORT)]
    assert after == [0 if called else before[0], before[1]]
    assert bool(t.get(LOAD_BASE + 0x3D2A5, 1)) == bool(status & (HOST_IRQ | MASTER_IRQ))
    result = dict(
        injected=hex(status),
        primary=primary,
        before=before,
        after=after,
        handler_11314=called,
        writes=[[hex(p), hex(a), v] for p, k, a, v in log if k == "w"],
    )
    # Interrupt returns on this core. Continue with the pre-interrupt register file.
    m.memory.update(t.memory)
    return result


def collect(m, words, expected, *, already_sent=False):
    # Select the ordinary elected master's loop. Host command FIFO empty,
    # no encode-output packet waiting on a separate consumer. Independent of IRQ timing.
    assert m.get(ROLE, 1) == 1 and m.get(TARGET, 1) == 0
    m.regs.update(r8=SHARED, r5=GLOBAL, sp=STACK)
    with watch(m) as log:
        path = replay_master(m, 0x6DEF, 0x7107)
    replies = packets_from(m, [0, 0])
    assert replies == ([[0x480BB9, *words[0]], [0x7D5]] if expected or already_sent else [[], []])
    assert path.count(0x7086) == int(expected)
    assert not any(k == "r" for _, k, a, v in log)
    flow = [(pc, a, v) for pc, k, a, v in log if a in (REPORT, INPUT_REPLY, NOTICE, HOST)]
    assert flow == (
        [
            (0x6F74, REPORT, 0),
            (0xAC95, INPUT_REPLY, 19),
            (0xACB2, HOST, 1),
            (0xAC95, NOTICE, 1),
            (0xACB2, HOST, 1),
        ]
        if expected
        else []
    ), flow
    return dict(
        writes=[[hex(pc), hex(a), v] for pc, a, v in flow],
        notices=list(map(hex, replies[1][int(already_sent) :])),
    )


def format_log(events):
    return [[hex(p), k, hex(a), hex(v)] for p, k, a, v in events]


def wake_cases(m):
    # Deliveries are controls. Neither a notification store nor one of the
    # candidate interrupt bits enforces a hardware order in this interpreter.
    events = {}
    for status in (0, HOST_IRQ, MASTER_IRQ, MASTER_IRQ | HOST_IRQ):
        for role in (True, False):
            probe = clone(m)
            events[f"{status:#x}/role{int(role)}"] = irq(probe, status, primary=role)
    return events


def gate(snapshot, words, status, expect):
    m = clone(snapshot)
    fields = labels(clone(m))
    branch = irq(m, status)
    assert m.get(REPORT, 1) == int(expect)
    reply = collect(m, words, expect)
    assert m.get(REPORT, 1) == 0
    return dict(signals=fields["master_signals"][:2], irq=branch, receiver=reply)


def idle(snapshot):
    # Five dbne iterations (task 1 skipped), local IRQ-disabled section,
    # no watchdog. Keep task presence and task status independent.
    results = []
    for flags in range(8):
        for states in range(8):
            for guard in (0, 1):
                m = clone(snapshot)
                m.put(LOAD_BASE + 0x3D2A5, 1, 0)
                m.put(SHARED + 0x46, 1, guard)
                m.put(SYS + 4, 4, 0xFFFFFFF0)
                m.put(CORE + 0x24, 4, 0)
                m.put(SYS + 0x64, 4, 0)
                m.put(TASK + 0x40, 4, 0x80)
                m.put(MASTER + 4, 4, 0x84041A)
                for i in range(2, 5):
                    m.put(CORE + 0x19AC + i, 1, (flags >> (i - 2)) & 1)
                    m.put(TASK + 4 * i, 4, 4 * ((states >> (i - 2)) & 1))
                m.regs.update(r8=SHARED)
                with watch(m) as hits:
                    m.run(0x75D6, 0xB478)
                    m.regs["r4"] = 0
                    m.run(0xB47B, 0x7622)
                    assert m.regs["r2"] == 0 and m.decode(0x7625)[1] == "wait"
                    active = flags == states == 7 and not guard
                    assert m.get(SYS + 0x64, 4) == int(active) and m.get(TASK + 0x40, 4) == 0x81
                    m.put(SYS + 4, 4, 0x20)
                    m.run(0x7627, 0xB49A)
                    m.regs["r4"] = 0
                    m.run(0xB49D, 0x765D)
                assert m.get(CORE + 0x24, 4) == 48 and m.get(TASK + 0x40, 4) == 0x80
                assert hits == ([(0x760E, "w", SYS + 0x64, 1)] if active else []) + [
                    (0x7636, "w", SYS + 0x64, 0)
                ]
                if active:
                    results.append((flags, states, guard))
    for status in (MASTER_IRQ, HOST_IRQ):
        m = clone(snapshot)
        irq(m, status)
        m.run(0x75D6, {0x765D, 0xB478})
        assert m.exit_pc == 0x765D
    return dict(
        combinations=128,
        raising_64=results,
        wait_control_ticks=48,
        skip_wait_after_irq=[hex(MASTER_IRQ), hex(HOST_IRQ)],
    )


def delayed(w, words, segments, profile, full):
    # The old dispatch interrupt is still pending, but the report flag
    # has just become visible. Run the reader before the second store.
    output(w, stop=0xA5DE)
    assert w.get(DOOR, 4) == 1 and w.get(REPORT, 1) == 1
    m = snapshot(w.program, w.decode, words, w, 0)
    first_irq = irq(m, MASTER_IRQ)
    first = collect(m, words, True)
    assert m.get(READY + 1, 1) == m.get(REPORT, 1) == m.get(DOOR, 4) == 0
    # Reuse the ARM pairing control, which separately supplies output and other
    # consumer completions. No inter-processor timing or bus order is implied.
    data, notice = packets_from(m, [0, 0])
    assert data == [0x480BB9, *words[0]] and notice == [0x7D5]
    host = arm_pair(segments, profile, full, data)
    assert host["slot"] == "0x1a0000000" and host["measured_clock_samples"] == 0
    # Return shared memory only, preserving the sender's private stack.
    transfer(w, m)
    w.put(DOOR, 4, 0)
    assert output(w, start=0xA5DE) == [0xA5DE, 0x37DCE, 0x37D1A, 0x37D1E]
    transfer(m, w)
    assert w.get(DOOR, 4) == 1
    m.put(DOOR, 4, w.get(DOOR, 4))
    later_irq = irq(m, MASTER_IRQ)
    again = collect(m, words, False, already_sent=True)
    assert not again["writes"] and not again["notices"]
    return dict(first_irq=first_irq, first=first, later_irq=later_irq, again=again, arm_control=host)


def routing(origin, info, w, words):
    # Independent local dispatch controls. Only the master selector varies.
    result = []
    for master in range(4):
        m = clone(origin)
        m.put(TARGET, 1, master)
        with watch(m) as events:
            pics = dispatch_picture(m, info.copy(), 0, 0)
        assert [e for e in events if DOOR <= e[2] < DOOR + 32] == [(0x2935F, "w", DOOR + 4 * master, 1)]
        assert m.get(DISPATCH, 1) == 1 and m.get(REPORT, 1) == 0
        sender = clone(w)
        sender.put(TARGET, 1, master)
        sender.put(DISPATCH, 1, 0)
        with watch(sender) as late:
            output(sender)
        assert [e for e in late if DOOR <= e[2] < DOOR + 32] == [(0xA5DE, "w", DOOR + 4 * master, 1)]
        r = snapshot(m.program, m.decode, words, sender, master)
        result_irq = irq(r, MASTER_IRQ)
        assert r.get(DOOR + 4 * master, 4) == 0 and r.get(REPORT, 1) == 1
        result.append(
            dict(
                master=master,
                group=len(pics) - 1,
                shared_destination=hex(DOOR + 4 * master),
                ack=result_irq["writes"][0],
            )
        )
    return result


def trial(program, decode, session, pics, segments, profile):
    words = [list(struct.unpack("<18I", p)) for p in pics[:2]]
    m, info = setup(program, decode, session, pics[0], 0)
    m.put(TARGET, 1, 0)
    m.put(TARGET + 1, 1, 1)
    m.put(DISPATCH, 1, 0)
    origin = clone(m)
    with watch(m) as activity:
        saved = dispatch_picture(m, info, 0, 0)
    cap = len(saved)
    last = cap - 1
    deliveries = [row for row in activity if row[2] == DISPATCH or DOOR <= row[2] < DOOR + 32]
    assert deliveries == [(0x2934F, "w", DISPATCH, 1), (0x2935F, "w", DOOR, 1)]
    assert m.get(DISPATCH, 1) == 1 and m.get(REPORT, 1) == 0
    assert int.from_bytes(saved[last][2:4], "little") == 0
    # Keep the native dispatcher and OUTPUT replays separate. The former
    # captures local pictures, the latter consumes one per ticket.
    p = None
    selected = {}
    for i, pic in saved.items():
        w = worker(program, decode, pic, 0, i, cap, p)
        if i == last:
            break
        with watch(w) as trail:
            marks = output(w)
        assert 0xA5DE not in marks and all(a != REPORT and not DOOR <= a < DOOR + 32 for _, _, a, _ in trail)
        if i == last - 1:
            selected[i] = format_log(trail)
        p = w
    assert w.get(TAIL, 1) == (last - 1) & 15 and w.get(READY + 1, 1) == 1
    for a, n in ((DISPATCH, 1), (TARGET, 1), (TARGET + 1, 1), (DOOR, 4)):
        w.put(a, n, m.get(a, n))
    # The scheduler's signal is present even when the terminal OUTPUT
    # status returns zero. No report or counter sample should follow.
    pending = clone(w)
    pending.put(ENGINE + 0x1C0, 4, 0)
    with watch(pending) as blocked:
        assert output(pending) == [0x37B0C, 0x37D2D]
    assert blocked == [(0x37D2D, "r", ENGINE + 0x1C0, 0)]
    assert pending.get(DISPATCH, 1) == 1 and pending.get(REPORT, 1) == 0
    assert pending.get(TAIL, 1) == (last - 1) & 15 and pending.get(DOOR, 4) == 1
    double = delayed(clone(w), words, segments, profile, cap == 92)
    routes = routing(origin, info, w, words)
    raw = snapshot(program, decode, words, pending, 0)
    assert raw.get(DISPATCH, 1) == 1 and not raw.get(REPORT, 1)
    separate = clone(raw)
    early = irq(separate, MASTER_IRQ)
    assert not separate.get(DISPATCH, 1) and not separate.get(DOOR, 4)
    first = collect(separate, words, False)
    # Keep the earlier interrupt pending. Sample independently before
    # each store in the native terminal publication.
    stops = {}
    pos = 0x37B0C
    path = []
    with watch(w) as log:
        for end in (0xA5C1, 0xA5CE, 0xA5DE, 0x37D1A, END):
            path += output(w, start=pos, stop=end)
            stops[end] = snapshot(program, decode, words, w, 0)
            pos = end
    assert path[-5:] == [0xA5CE, 0xA5DE, 0x37DCE, 0x37D1A, 0x37D1E], path
    assert [(pc, v) for pc, k, a, v in log if a in (READY + 1, REPORT, DOOR)] == [
        (0xA5C1, 2),
        (0xA5CE, 1),
        (0xA5DE, 1),
    ]
    selected[last] = format_log(log)
    stages = {}
    for pc, x in stops.items():
        assert x.get(TAIL, 1) == (last - int(pc != END)) & 15
        assert x.get(READY + 1, 1) == (1 if pc == 0xA5C1 else 2)
        stages[hex(pc)] = gate(x, words, MASTER_IRQ, pc not in (0xA5C1, 0xA5CE))
    # Separate service of the two notifications: carry the cleared dispatch
    # flag over to the independently replayed completed report.
    post = clone(stops[END])
    post.put(DISPATCH, 1, separate.get(DISPATCH, 1))
    second = gate(post, words, MASTER_IRQ, True)
    # The same master poll may run before the injected IRQ. Do not
    # infer a physical wakeup time from this counterfactual.
    poll = gate(post, words, 0, True)
    return dict(
        last_group=last,
        unready=format_log(blocked),
        routes=routes,
        interleaved=double,
        dispatcher=format_log(deliveries),
        groups=selected,
        first=dict(irq=early, receiver=first),
        second=second,
        delayed_irq_before=stages,
        no_irq_master_already_scheduled=poll,
        interrupt_controls=wake_cases(stops[END]),
        idle_controls=idle(raw),
        bounds_ms=dict(row=None, all_yc=None),
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    cli.add_argument(
        "--rasc-src", type=Path, default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit"
    )
    args = cli.parse_args()
    if not __debug__:
        cli.error("Run without -O to retain checks.")
    segments, profile = read_segments_and_profile(args.dat)
    session = session_options(segments, profile, "H.264", 1, 1)
    assert session["fps_q16"] == 1571553 and session["bitrate_bps"] == 101711872
    program = read_avc_program(args.dat)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for mode in ("stock_5E", "A1_custom_crop_and_target_3882x2912"):
            _, pics = arm_packets(segments, profile, mode)
            cases[mode] = trial(program, decode, session, pics, segments, profile)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == "__main__":
    main()
