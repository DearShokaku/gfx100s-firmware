"""Discriminate address, beat and burst counting with synthetic AVC bus samples.

Only the slot geometry and A/A' association come from the original 2.13
firmware replay. Request timing, core IDs, ownership, reference traffic and
all sample values are synthetic, not a prediction of chip behavior.
"""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from match_avc_counter_samples import MASK, READ, WRITE, compare_samples
from replay_avc_handoff_bounds import earlier
from replay_avc_yc_trace_controls import control, native_geometry
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options


def fixture(g, kind, placement):
    data = control(g, "after_frame")
    yield dict(
        data[0],
        complete_counter_domain=True,
        empty_at_start=True,
        continuous_counters=True,
        timestamp_error_ticks=1,
    )
    lane = g["group"] % 4
    units = g["width"] * g["height"] // 4
    bottom, old, *start, end = data[-6:]
    assert bottom["id"] == 9 and old["id"] == 8

    def snap(r, w):
        # Keep a nonzero baseline and cross a wrap in both counters.
        for a, v in ((READ, r), (WRITE, w)):
            yield dict(kind="counter", addr=a, core=lane, value=(MASK - 2 + v) & MASK)

    def tag(e):
        if e["kind"] == "ar":
            return dict(e, core=e["ticket"] % 4, traffic="yc")
        return e

    def extra(k, idx, service, amount, owner):
        # Distinct requests outside A, on an auxiliary port. The YC write
        # belongs to a different surface. The tracked A' command is MMIO.
        return dict(
            kind=k,
            port="aux",
            id=idx,
            burst="INCR",
            addr=0x200000000 + idx * 4096,
            beat_bytes=8,
            beats=amount,
            core=owner,
            traffic=service,
            input_frame=None,
        )

    def beat(k, idx, last):
        if k == "w":
            return dict(kind=k, port="aux", strobe=255, last=last)
        return dict(kind=k, port="aux", id=idx, resp="OKAY", last=last)

    def sequence():
        yield from snap(0, 0)
        for e in data[1:5]:
            yield tag(e)
        for e in earlier(g):
            yield tag(e)
        for e in data[5:-6]:
            yield tag(e)
        # A has two 8-byte source reads outstanding, one in group 0
        # and one at the first tile of the bottom pair.
        yield extra("ar", 1, "reference", 3, lane)
        yield extra("ar", 2, "other", 2, lane)
        yield extra("aw", 1, "reference", 3, lane)
        yield extra("aw", 2, "other", 2, (lane + 1) % 4)
        yield extra("aw", 3, "yc", 1, lane)
        yield beat("r", 1, False)
        yield beat("w", 1, False)
        # Independent hand calculations in units of eight bytes.
        if kind == "address":
            yield from snap(units + 3, 5)
        elif kind == "beat":
            yield from snap(units - 2 + 1, 1)
        elif kind == "burst":
            yield from snap(units - 2, 0)
        elif kind == "inconsistent":
            yield from snap(units + 100, 100)
        else:
            assert kind == "end_only"
        for k in ("r", "w"):
            for idx in (1, 2):
                yield beat(k, idx, False)
                yield beat(k, idx, True)
        yield beat("w", 3, True)
        for idx in (2, 3, 1):
            yield dict(kind="b", port="aux", id=idx, resp="OKAY")
        if placement == "before_row":
            yield from start
        yield bottom
        if placement == "between":
            yield from start
        yield old
        if placement == "after_frame":
            yield from start
        yield from snap(units + 3, 5)
        yield end

    for tick, event in enumerate(sequence(), 1):
        yield dict(event, tick=tick, clock="fixture")


def verify(g):
    out = []
    expected = {"address": ("ar", "aw"), "beat": ("r", "w"), "burst": ("rlast", "b")}
    for kind in ("end_only", *expected, "inconsistent"):
        for placement in (
            ("after_frame", "between", "before_row")
            if kind == "end_only"
            else ("after_frame",)
        ):
            v = compare_samples(fixture(g, kind, placement))
            t = v["timing_from_transactions"]
            assert t["origin"] == "synthetic_control"
            assert t["row_completing_beat"]["addr"] == hex(g["final_pair"])
            assert t["last_source_beat"]["addr"] == hex(g["physical_yc"])
            margins = t["row_margin"]["ticks"], t["frame_margin"]["ticks"]
            assert v["visible_frame_covered"]
            bounds = v["observed_lower_bounds"]
            assert [bounds[k]["ticks"] for k in ("row", "frame")] == [
                x - 2 for x in margins
            ]
            assert (
                tuple(x > 0 for x in margins)
                == {
                    "after_frame": (True, True),
                    "between": (True, False),
                    "before_row": (False, False),
                }[placement]
            )
            for i, (a, names) in enumerate(
                ((READ, "yc+reference"), (WRITE, "reference+other"))
            ):
                phases = (
                    [pair[i] for pair in expected.values()]
                    if kind == "end_only"
                    else ([] if kind == "inconsistent" else [expected[kind][i]])
                )
                assert v["compatible"][hex(a)] == sorted(
                    f"{phase}/all/{names}" for phase in phases
                ), v
            out.append(
                dict(
                    samples=kind,
                    restart=placement,
                    models=v["compatible"],
                    margin_ticks=margins,
                    lower_ticks_at_one_tick_error=[
                        bounds[k]["ticks"] for k in ("row", "frame")
                    ],
                )
            )
    # A sample sharing a tick with another event cannot be ordered unambiguously.
    for index, fields in (
        (0, {"complete_counter_domain": False}),
        (2, {"tick": 1}),
        (1, {"core": 4}),
    ):
        bad = (
            dict(e, **fields) if i == index else e
            for i, e in enumerate(fixture(g, "address", "between"))
        )
        try:
            compare_samples(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid capture was not rejected")

    # Deliberately omit a matching AR/R pair outside the last group. The
    # row can still be checked, but there is no full-frame coverage proof.
    def hole():
        for e in fixture(g, "address", "between"):
            if e["kind"] in ("ar", "r") and e["id"] == 8:
                continue
            yield e

    partial = compare_samples(hole())
    assert not partial["visible_frame_covered"]
    assert partial["observed_lower_bounds"]["row"] is not None
    assert partial["observed_lower_bounds"]["frame"] is None
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument(
        "--rasc-src",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit",
    )
    parser.add_argument(
        "--example",
        action="store_true",
        help="stream the controlled A1 beat example as JSONL",
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled.")
    segments, profile = read_segments_and_profile(args.dat)
    program = read_avc_program(args.dat)
    session = session_options(segments, profile, "H.264", 1, 1)
    assert session["fps_q16"] == 1571553 and session["bitrate_bps"] == 101711872
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for full in (True,) if args.example else (False, True):
            g = native_geometry(program, decode, segments, profile, session, full)
            if args.example:
                for e in fixture(g, "beat", "between"):
                    print(json.dumps(e, separators=(",", ":")))
                return
            cases["controlled_A1" if full else "stock_5E"] = dict(
                geometry=g, controls=verify(g)
            )
    print(
        json.dumps(
            dict(
                scope=__doc__,
                device_samples=0,
                row_lower_bound_ms=None,
                frame_lower_bound_ms=None,
                cases=cases,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
