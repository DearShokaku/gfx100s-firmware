"""Trace RASC mtcr ...,0xe around the 2.13 AVC TRANS and OUTPUT scans.

Trace the coupled scan up to OUTPUT +389C8, excluding retirement and peers'
control forks. Reached mtcr instructions are decoder stops, followed by
explicit skips. A detached replay covers the bypassed TRANS wait service.
The harness schedules the group 91 scan before resuming group 90's DBL wait.
Original code supplies the call sites and stores. Register effects, waits,
wakeups, producer readiness, MMIO, hardware locks and timing are not modeled.
The trace is a cooperative schedule with simulated TRF and DBL/SDMA inputs.
"""

from collections import Counter
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rasc_frame_validation import LOAD_BASE
from rasc_level_selection import LevelMachine
from replay_avc_handoff_mail import schedule
from replay_avc_handoff_scan import continuation, active_trans, drain
from replay_avc_mbi_output import scan_pair
from replay_avc_mbi_stream import stream, CREDIT as MBI
from replay_avc_progress import SDMA
from replay_avc_row_dma import PICTURE
from replay_avc_sdma_sources import queues
from replay_avc_src_join import CREDIT
from replay_avc_src_reissue import arm_job, clone, experiment
from replay_avc_trf_32 import detached
from replay_avc_trf_status import RECORD
from replay_avc_yc_group import CORE, SHARED, arm_packets, setup
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options

NATIVE = LevelMachine.run
WAIT = 0x2C2C0
CR = {
    0x2BE6C,
    0x2C0C4,
    0x2C306,
    0x2CE9F,
    0x2CEF1,
    0x2D236,
    0x2D49D,
    0x2D4B7,
    0x2D4CA,
    0x301EC,
    0x379BC,
    0x37A60,
    0x37AB0,
    0x37AD4,
    0x37E5D,
    0x38973,
}
WATCH = {
    0x2CCBB,
    0x37890,
    0x301BF,
    0x2D20B,
    0x2D211,
    0x2D217,
    0x2D21D,
    0x2D221,
    0x2D224,
}
IRQ = 0xFF023000

STORES = {
    0x2CCF8,
    0x2CC23,
    0x2C0BE,
    0x2D232,
    0x2D622,
    0x301CA,
    0x301D4,
    0x301DE,
    0x301E8,
    0x301F1,
    0x3022B,
    0x37750,
    0x38147,
    0x382D4,
    0x383B7,
    0x383BE,
    0x37903,
    0x37964,
    0x3796B,
    0x37979,
    0x379AC,
    0x379B3,
    0x379C6,
    0x3794F,
    0x37A1C,
    0x37A20,
}


class Trace:
    def __init__(self, g):
        self.g = g
        self.progress = SHARED + 0x114 + 24 * (g & 15)
        self.events = []
        self.roles = {}
        self.wait = Counter()
        self.reasons = Counter()
        self.resume = {}

    def row_wait(self, m):
        # The coupled scanner bypasses the TRANS wait service. Run that
        # service in a detached copy with the same argument up to mtcr or
        # the timed delay, without applying its writes to the live scanner.
        code = m.regs["r0"]
        x = detached(m)
        NATIVE(x, WAIT, 0x2C2D8)
        x.regs["r2"] = 10
        NATIVE(x, 0x2C2DB, {0x2C306, 0x2C31F})
        assert x.get(RECORD + 8, 1) == code & 255
        if code >> 8:
            assert x.exit_pc == 0x2C31F
            NATIVE(x, x.exit_pc, 0x2C314)
        else:
            assert (
                x.exit_pc == 0x2C306
                and x.regs["r4"] == 0
                and x.decode(0x2C309)[1] == "wait"
            )
            NATIVE(x, 0x2C30B, 0x2C314)
        x.regs["r2"] = 13
        NATIVE(x, 0x2C317, m.regs["lr"] - LOAD_BASE)
        assert x.get(RECORD + 8, 1) == 0 and x.regs["sp"] == m.regs["sp"]
        self.wait[hex(code)] += 1

    def run(self, m, start, stop, watch=(), budget=4096):
        # Bind by identity. scan_pair and drain fork control probes which
        # must not contribute to counts or inherit the pending resume PC.
        if start == (0x2D512 if self.g == 91 else 0x2CF79):
            self.roles.setdefault("t", m)
        if start == 0x388E3:
            self.roles.setdefault("x", m)
        role = next((k for k, v in self.roles.items() if v is m), None)
        if role is None:
            return NATIVE(m, start, stop, watch, budget)
        if role in self.resume:
            assert self.resume.pop(role) == start
        hits = NATIVE(m, start, stop, set(watch) | CR | STORES | WATCH, budget)
        for pc, op, r in hits:
            if pc in CR:
                raise AssertionError("mtcr executed unexpectedly")
            if pc in STORES:
                _, ins = op.split()
                src, b, off = ins.replace("[", "").replace("]", "").split(",")
                addr = (r[b] + int(off, 0)) & 0xFFFFFFFF
                self.events.append((pc, addr, r[src]))
            elif pc in WATCH:
                if pc == 0x2CCBB:
                    assert r["r1"] == 52
                self.events.append((pc, 0, r["r4"]))
        pc = m.exit_pc
        if pc == 0x37A7D:
            self.events.append((pc, 0, m.regs["r1"]))
        if pc == WAIT:
            self.row_wait(m)
            self.events.append((pc, m.regs["lr"] - LOAD_BASE, m.regs["r0"]))
        if pc in CR:
            op = m.decode(pc)[1]
            assert op.startswith("mtcr") and op.endswith(",0xe")
            self.resume[role] = pc + 3
            if pc == 0x37AB0:
                assert m.decode(pc + 3)[1] == "wait"
                self.reasons[m.get(CORE + 0x19A8, 1)] += 1
                self.resume[role] = pc + 5
            reg = op.split()[1].split(",")[0]
            assert m.regs[reg] == 0
            self.events.append((pc, 0, 0))
        return [row for row in hits if row[0] in watch]

    def wrapped(self):
        def observe(m, *args, **kw):
            return self.run(m, *args, **kw)

        return patch.object(LevelMachine, "run", observe)

    def report(self, stall):
        g = self.g
        n = 240 if g == 67 else 243
        nr = {67: 1, 90: 2, 91: 0}[g]
        seq = [pc for pc, _, _ in self.events]
        pos = {p: i for i, p in enumerate(seq)}

        def vals(pc):
            return [v for p, a, v in self.events if p == pc]

        def stores(pc):
            return [(a, v) for p, a, v in self.events if p == pc]

        def interleave(pattern, count):
            selected = set(pattern)
            assert [pc for pc in seq if pc in selected] == pattern * count

        hits = Counter(p for p in seq if p in CR)
        waits = {67: 78, 90: 59, 91: 34}[g]
        expected = {0x37AB0: waits + int(stall) + int(g == 91)}
        reasons = {8: waits}
        if stall:
            reasons[11] = 1
        if nr:
            expected.update({0x2C0C4: 2 * nr, 0x2D236: nr})
        else:
            expected.update({0x301EC: n, 0x379BC: 279})
            reasons[22] = 1
        assert not self.resume and hits == expected and self.reasons == reasons
        assert self.wait == ({"0xe": waits} if nr else {"0xe": waits, "0xfa0d": 1})
        assert stores(0x2D622) == [(CREDIT, 1)]
        assert stores(0x3794F) == [(self.progress, (17 + i) * 400) for i in range(n)]
        assert stores(0x37A1C) == [(self.progress, 0xFFFFFFFF)]
        assert stores(0x37A20) == ([] if nr else [(self.progress + 4, 0xFFFFFFFF)])
        assert vals(0x383B7) + vals(0x383BE) == [0] * 4
        assert pos[0x3794F] < pos[0x37A1C] and pos[0x383BE] < pos[0x37A1C]
        assert (pos[0x383BE] > pos[0x3794F]) == stall
        if stall:
            assert vals(0x37A7D)[-1] == 11
            assert pos[0x3794F] < pos[0x37A7D] < pos[0x37AB0] < pos[0x383BE]
        assert set(vals(0x37890)) == {int(g == 91)}
        cursors = list(range(1, n + 1))
        data = dict(
            group=g,
            progress_address=hex(self.progress),
            final_numeric=vals(0x3794F)[-1],
            reached_skipped_zero_mtcr={hex(k): hits[k] for k in sorted(hits)},
            skipped_37ab0_wait_reasons={hex(k): v for k, v in self.reasons.items()},
            no_stop_in_scanned_paths=[
                hex(pc) for pc in sorted(CR - set(hits) - {0x2C306})
            ],
            bypassed_trans_wait_args=self.wait,
            detached_2c306_mtcr_then_wait=waits,
            output_d4=vals(0x37890)[0],
        )
        if nr:
            interleave(
                [
                    0x2D20B,
                    0x2C0BE,
                    0x2C0C4,
                    0x2D211,
                    0x2D217,
                    0x2C0BE,
                    0x2C0C4,
                    0x2D21D,
                    0x2D221,
                    0x2D224,
                    0x2D232,
                    0x2D236,
                ],
                nr,
            )
            assert vals(0x2D224) == [0] * nr
            assert [a for a, v in stores(0x2C0BE)] == [
                SDMA + 0x8A4 + 8 * i + j for i in range(nr) for j in [0, 16]
            ]
            ptr = self.roles["t"].get(PICTURE + 0x1C8, 4)
            assert stores(0x2D232) == [
                (ptr + 4 * (2 * g + i), 0x790080 + 0x100000 * i) for i in range(nr)
            ]
            assert len(vals(0x2CCBB)) == n * nr and max(vals(0x2CCBB)) <= 52
            for i in range(nr):
                last = [v for a, v in stores(0x38147) if a == SDMA + 0x5D4 + i * 16]
                assert len(last) == n and last[-1] == 0x1000014
                sent = [v for a, v in stores(0x2CCF8) if a == MBI + i * 8]
                assert len(sent) == n and sent[-1] == 768 + 64 * i
            assert stores(0x382D4) == [
                (MBI + 4 + i * 8, 768 + 64 * i) for i in range(nr)
            ]
            assert (
                pos[0x2CCF8]
                < pos[0x2CC23]
                < pos[0x2D236]
                < pos[0x2D622]
                < pos[0x38147]
                < pos[0x382D4]
                < pos[0x37A1C]
            )
            assert (pos[0x382D4] > pos[0x3794F]) == (stall and g == 90)
            assert pos[0x37903] < pos[0x3794F]
            interleave([0x37964, 0x3796B, 0x37979], n)
            assert vals(0x37964) == cursors and vals(0x3796B) == [
                x % 32 for x in cursors
            ]
            assert stores(0x37979) == [(IRQ + 0x6C, 1)] * n
            data.update(
                row_pointer_stores=[[hex(a), hex(v)] for a, v in stores(0x2D232)],
                max_precheck_gap_at_2ccbb=max(vals(0x2CCBB)),
                final_mbi_returns=vals(0x382D4),
            )
        else:
            assert not set(seq) & {0x2CCF8, 0x2D232, 0x38147, 0x382D4, 0x37903}
            assert vals(0x301BF) == [103200] * n + [103600]
            interleave(
                [0x301CA, 0x301D4, 0x301DE, 0x301E8, 0x301EC, 0x301F1, 0x3022B], n
            )
            assert vals(0x301CA) == [v + 16 for v in cursors]
            assert vals(0x301D4) == vals(0x301DE) == vals(0x301E8) == cursors
            assert stores(0x301F1) == stores(0x3022B) == [(IRQ + 0x70, 1)] * n
            out = vals(0x379AC)
            interleave([0x379AC, 0x379B3, 0x379BC, 0x379C6], len(out))
            assert (
                out == sorted(out)
                and sorted(set(out)) == cursors
                and out[-2:] == [n, n]
            )
            assert vals(0x379B3) == [v % 32 for v in out]
            cursor_stops = [i for i, pc in enumerate(seq) if pc == 0x379BC]
            assert cursor_stops[-2] < pos[0x383B7] < pos[0x383BE] < cursor_stops[-1]
            assert stores(0x379C6) == [(IRQ + 0x6C, 1)] * len(out)
            assert (
                pos[0x301EC]
                < pos[0x37750]
                < pos[0x383BE]
                < pos[0x379BC]
                < pos[0x3794F]
                < pos[0x37A20]
                < pos[0x2D622]
            )
            data.update(
                injected_predecessor_tail=vals(0x301BF)[-2:],
                repeated_output_cursors=len(out) - n,
                last_three_output_cursors=out[-3:],
                trans_credit_deferred_by_harness=True,
            )
        # The ordering across the two workers is determined by scan_pair/drain.
        data["last_occurrence_order"] = [
            hex(pc)
            for pc in sorted(pos, key=pos.get)
            if pc in CR | STORES | {0x301BF, 0x37A7D}
        ]
        return data


def controls(m):
    # Isolate the two branches using synthetic register inputs, outside the scan.
    for gap, stop in ((52, 0x2CCBF), (53, 0x2CE9F)):
        x = detached(m)
        x.regs.update(r1=52, r4=gap)
        x.put(IRQ + 0x4C, 4, 0)
        NATIVE(x, 0x2CCBB, {0x2CCBF, 0x2CE9F})
        assert x.exit_pc == stop
        if gap == 53:
            assert (
                x.regs["r3"] == 0
                and x.get(IRQ + 0x4C, 4) == 8
                and x.decode(0x2CEA2)[1] == "wait"
            )
    for flag, stop in ((0, 0x2D226), (1, 0x2D252)):
        x = detached(m)
        x.regs["r4"] = flag
        NATIVE(x, 0x2D224, {0x2D226, 0x2D252})
        assert x.exit_pc == stop
    return dict(
        gap_52_53_at_2ccbb=["0x2ccbf", "0x2ce9f"],
        flag_0_1_at_2d224=["0x2d226", "0x2d252"],
    )


def test(saved, g, packets):
    q = queues(*saved[g], g)[0]
    _, lanes = stream(q, g)
    out = {"branch_controls": controls(q)}
    for stall in (False, True):
        initial = continuation(clone(q), g, packets)
        ts = active_trans(q, g, packets)
        ts.run(0x2D512, 0x2CF79)
        obs = Trace(g)

        def peer(m, link):
            snap = link.snapshot()
            assert snap["progress"] == 103600 and snap["owned_words"] == 5
            assert obs.events[-1] == (0x37A7D, 0, 11)
            trace = Trace(91)
            # Nested schedule overrides parent tracing for the spill group.
            with trace.wrapped():
                _, t, _ = drain(clone(saved[91][1]), link.progress, packets)
                t.run(0x2D622, 0x2D626)
            assert link.snapshot() == snap
            out["peer"] = trace.report(False)
            out["peer"]["group90_at_37a7d_before_37ab0"] = snap

        with obs.wrapped():
            _, row = scan_pair(
                q,
                g,
                lanes,
                stall,
                initial=initial,
                row_source=ts,
                on_dbl_wait=peer if g == 90 and stall else None,
            )
        case = obs.report(stall)
        case["numeric_and_sentinel"] = row["numeric_and_sentinel"]
        if g == 90 and stall:
            assert (
                out["peer"]["group90_at_37a7d_before_37ab0"]
                == case["numeric_and_sentinel"][0]
            )
        out["stall" if stall else "ready"] = case
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument(
        "--rasc-src",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit",
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled.")
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    startup = session_options(segments, profile, "H.264", 1, 1)
    job = arm_job(segments, profile)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for pc in CR:
            assert decode(pc)[1].split()[0] == "mtcr" and decode(pc)[1].endswith(",0xe")
        for mode in (
            "stock_5E",
            "A1_custom_crop_and_target_3882x2912",
        ):
            host, packets = arm_packets(segments, profile, mode)
            m, info = setup(program, decode, startup, packets[0], 0)
            mail = schedule([(clone(m), info)], job)
            saved = {}
            experiment(
                m,
                info,
                host.height,
                job,
                observe=lambda g, a, b, saved=saved: saved.update({g: (a, b)}),
            )
            g = (host.height - 1) // 32
            cases[mode] = test(saved, g, mail)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == "__main__":
    main()
