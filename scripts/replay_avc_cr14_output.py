"""Pause AVC OUTPUT and master FIFO publication at native CR14 instruction boundaries.

The scalar interpreter stops before every observed MTCR. Advancing past one
is an explicit control, with no model of retirement, memory ordering or DMA.
Compare alternative visibility cuts with the same early dispatcher signal.
Credits, readiness, core rotation, IRQs, host service and reuse are controls.
"""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import struct
from tempfile import TemporaryDirectory

import unicorn
from replay_avc_counter_report import worker
from replay_avc_handoff_receipt import dispatch_picture, output, transfer
from replay_avc_input_release import packets_from
from replay_avc_live_stripe_tail import END
from replay_avc_receipt_gates import arm_pair
from replay_avc_src_join import TAIL, READY
from replay_avc_src_reissue import clone
from replay_avc_sysctrl_notify import (
    DISPATCH,
    DOOR,
    HOST,
    MASTER_IRQ,
    REPORT,
    SYS,
    TARGET,
    collect,
    irq,
    snapshot,
    watch,
)
from replay_avc_yc_group import ENGINE, arm_packets, setup
from replay_encoder_completion import Completion, INPUT_FIFO, STATUS_FIFO
from replay_encoder_surfaces import exercise as read_surfaces
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options


@contextmanager
def observe(m, callback):
    # Count only actual stop PCs, not instructions decoded to compute skip lengths.
    run = m.run
    old = vars(m).get("run")
    seen = []

    def traced(*args, **kwargs):
        marks = run(*args, **kwargs)
        pc = m.exit_pc
        if pc != END:
            n, asm = m.decode(pc)
            if asm.startswith("mtcr") and asm.endswith(",0xe"):
                reg = asm.split()[1].split(",")[0]
                assert n == 3 and m.regs[reg] == 0
                seen.append(pc)
                callback(pc)
        return marks

    m.run = traced
    try:
        yield seen
    finally:
        vars(m).pop("run", None)
        if old is not None:
            m.run = old


def host_reader(host, words):
    results = []
    copied = []

    def after(cpu, pc, size, opaque):
        assert host.get(0x01C4DC18, "18I") == tuple(words)
        assert host.get(words[0] + 0x7A0C, "I") == (42,)
        copied.append(hex(pc))

    h = host.cpu.hook_add(unicorn.UC_HOOK_CODE, after, begin=0x12083C0, end=0x12083C0)

    def receive(frame, notice):
        if not results:
            assert frame == [0x480BB9, *words] and not notice
            host.fifo(INPUT_FIFO, 8, frame[0] & 0xFFFF, frame[1:])
        else:
            assert frame == [0x480BB9, *words] and notice == [0x7D5]
            host.fifo(STATUS_FIFO, 0, notice[0], ())
        host.call(0x12078AC)
        assert copied == (["0x12083c0"] if results else []) and not host.free_requests
        results.append(dict(arm_seen=copied.copy(), free_requests=0))
        if len(results) == 2:
            host.cpu.hook_del(h)

    return receive, results


def master(m, words, expected, reader=None):
    cuts = []
    pulses = []
    put = m.put

    def pulse(a, n, v):
        if a == HOST:
            pulses.append(v)
        put(a, n, v)

    def held(pc):
        first, second = packets_from(m, [0, 0])
        cut = dict(pc=hex(pc), cursors=[len(first), len(second)], report=m.get(REPORT, 1))
        cut["prior_host_writes"] = len(pulses)
        if pc == 0x11D8E:
            cut.update(
                queue_result=hex(m.regs["r0"]), owner=hex(m.get(SYS + 0x38, 4)), slot=m.get(READY + 1, 1)
            )
        if pc == 0xB1FB and first and reader:
            assert m.regs["r0"] == 0xFF000024 and m.get(0xFF000024, 4) != 0
            reader(first, second)
        cuts.append(cut)

    m.put = pulse
    try:
        with observe(m, held) as seen:
            report = collect(m, words, expected)
    finally:
        del m.put
    if expected:
        assert seen == [
            0x11D8E,
            0xB248,
            0xB1FB,
            0x6CE,
            0xB248,
            0xB1FB,
            0xACA6,
            0xB248,
            0xB1FB,
            0xACA6,
            0x11D8E,
        ]
        assert [x["cursors"] for x in cuts] == [[0, 0]] * 5 + [[19, 0]] * 3 + [[19, 1]] * 3
        assert [x["prior_host_writes"] for x in cuts] == [0] * 7 + [1] * 3 + [2]
        assert cuts[0]["queue_result"] == "0x1" and cuts[0]["slot"] == 1 and cuts[0]["owner"] == "0x10"
        assert cuts[-1]["queue_result"] == "0xffffffff"
    else:
        assert not seen and not pulses
    return dict(stops=cuts, trace=report)


def trial(program, decode, segments, profile, session, mode):
    _, pics = arm_packets(segments, profile, mode)
    host = Completion(segments, read_surfaces(segments, profile, mode, 2)["result"], "AVC")
    for i, serial in enumerate((42, 149)):
        host.register(i, serial=serial)
    host.start_vpu_jobs(0, 1)
    words = [list(struct.unpack("<18I", p)) for p in pics[:2]]
    m, info = setup(program, decode, session, pics[0], 0)
    m.put(TARGET, 1, 0)
    m.put(TARGET + 1, 1, 1)
    m.put(DISPATCH, 1, 0)
    saved = dispatch_picture(m, info, 0, 0)
    cap = len(saved)
    last = cap - 1
    assert cap in (68, 92) and m.get(DISPATCH, 1) == m.get(DOOR, 4) == 1
    previous = None
    runs = {}
    for i, pic in saved.items():
        w = worker(program, decode, pic, 0, i, cap, previous)
        if i == last:
            for a, n in ((DISPATCH, 1), (TARGET, 1), (TARGET + 1, 1), (DOOR, 4)):
                w.put(a, n, m.get(a, n))
        if i in (last, 90):
            stop = clone(w)
            stop.put(ENGINE + 0x1C0, 4, 0)
            with observe(stop, lambda pc: None) as blocked:
                assert output(stop) == [0x37B0C, 0x37D2D]
            assert not blocked and stop.get(TAIL, 4) == previous.get(TAIL, 4)
        with observe(w, lambda pc: None) as hits, watch(w) as log:
            if i != last:
                output(w)
            else:
                output(w, stop=0xA5C1)
                before = clone(w)
                output(w, start=0xA5C1, stop=0xA5CE)
                flag = clone(w)
                output(w, start=0xA5CE, stop=0xA5D7)
        assert hits == ([0x11DDB] if i == 0 else [0xA5D7] if i == last else [])
        if i == 90:
            assert w.get(TAIL, 4) == 0xB6000A
        if hits or i in (67, 90, 91):
            runs[i] = dict(
                stops=list(map(hex, hits)),
                tail=hex(w.get(TAIL, 4)),
                core=w.get(SYS, 4),
                stores=[
                    [hex(pc), hex(a), hex(v)]
                    for pc, k, a, v in log
                    if k == "w" and a in (READY + 1, REPORT, DOOR, TAIL)
                ],
            )
        previous = w
    assert decode(0xA5D7)[1].split() == ["mtcr", "r4,0xe"]
    assert w.exit_pc == 0xA5D7 and w.get(READY + 1, 1) == 2 and w.get(REPORT, 1) == 1
    assert w.get(TAIL, 1) == (last - 1) & 15
    assert not any(a in (DOOR, TAIL) and k == "w" for pc, k, a, v in log)
    reader, arm = host_reader(host, words[0])
    cuts = {}
    for name, view, expect in (
        ("neither_store", before, False),
        ("slot_only", flag, False),
        ("slot_and_signal", w, True),
    ):
        peer = snapshot(program, decode, words, view, 0)
        irq(peer, MASTER_IRQ)
        cuts[name] = master(peer, words, expect, reader if expect else None)
    assert len(arm) == 2
    pair = arm_pair(segments, profile, cap == 92, packets_from(peer, [0, 0])[0])
    # Merge the master's updates before *allowing* the terminal MTCR to
    # retire. The next two native stores must not yield a duplicate notice.
    transfer(w, peer)
    w.put(DOOR, 4, peer.get(DOOR, 4))
    assert not w.get(DOOR, 4)
    with watch(w) as release:
        output(w, start=0xA5DA)
    assert [(pc, a, v) for pc, k, a, v in release if k == "w"] == [
        (0xA5DE, DOOR, 1),
        (0x37D1A, TAIL, 0x880003 if last == 67 else 0xB8000B),
    ]
    assert w.get(TAIL, 1) == last & 15
    transfer(peer, w)
    peer.put(DOOR, 4, w.get(DOOR, 4))
    irq(peer, MASTER_IRQ)
    assert not collect(peer, words, False, already_sent=True)["notices"]
    return dict(
        output_groups=cap,
        output=runs,
        early_irq=cuts,
        arm_polls=arm,
        independent_reuse_control=pair,
        resumed=[[hex(pc), hex(a), hex(v)] for pc, k, a, v in release if k == "w"],
        row_bound_ms=None,
        all_yc_bound_ms=None,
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
            cases[mode] = trial(program, decode, segments, profile, session, mode)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == "__main__":
    main()
