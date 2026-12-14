"""Exercise CR14 comparisons using native input geometry and synthetic YC responses.

Only instruction encodings, geometry and restart programming are checked against
the DAT here. All interface timings, core assignments, CR14 entry/retirement and
read identities are controls. No particular hardware order is assumed.
"""

import argparse
from itertools import chain
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from match_avc_cr14_trace import compare
from replay_avc_handoff_bounds import earlier
from replay_avc_yc_trace_controls import control, native_geometry
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import build_decoder, program_decoder, read_avc_program
from replay_stock_encoder_options import session_options


def fixture(g, row_at, frame_at, *, full=True, issue_at=None, repeat=False, err=1):
    data = control(g, "after_frame")
    bottom, old, hi, lo, start, end = data[-6:]
    assert bottom["id"] == 9 and old["id"] == 8 and data[5]["id"] == 9
    assert g["ticket"] == g["group"]
    yield dict(
        data[0],
        empty_at_start=True,
        attributed_cores=True,
        observed_retirement=True,
        timestamp_error_ticks=err,
    )

    def assign(e, t):
        if e["kind"] == "ar":
            e = dict(e, core=e["ticket"] % 4, group=e["ticket"])
        return dict(e, tick=t, clock="fixture")

    prefix = chain(data[1:5], earlier(g) if full else (), data[5 + int(issue_at is not None) : -6])
    for base, e in enumerate(prefix, 1):
        yield assign(e, base)

    # Both schedules and the relative tick scale are arbitrary. Model an
    # immediately visible report, then allow the master to run concurrently.
    suffix = [(row_at, bottom), (frame_at, old), (98, hi), (99, lo), (100, start), (140, end)]
    if repeat:
        # A late repeat uses the original ID and address after every probe.
        suffix.extend([(88, data[4]), (108, old)])
    if issue_at is not None:
        suffix.append((issue_at, data[5]))
    for token, pc, group, core, t, u in (
        ("trans", 0x2D236, g["group"], g["group"] % 4, 40, 50),
        ("output", 0xA5D7, 67 if g["group"] == 67 else 91, 3, 60, 80),
        ("pop", 0x11D8E, None, 0, 64, 72),
    ):
        mark = dict(
            kind="cr14", token=token, pc=pc, group=group, core=core, value=0, input_frame=g["source_frame"]
        )
        suffix.extend([(t, dict(mark, phase="enter")), (u, dict(mark, phase="retire"))])
    for t, e in sorted(suffix, key=lambda item: item[0]):
        yield assign(e, base + t)


def check(g, export):
    out = {}
    reference = None
    for name, t, u in (("before", 20, 28), ("split", 84, 108), ("after", 108, 124)):
        stream = fixture(g, t, u)
        if export and name == "split":
            with export.open("w") as f:
                for e in stream:
                    print(json.dumps(e, separators=(",", ":")), file=f)
            with export.open() as f:
                result = compare(json.loads(line) for line in f)
        else:
            result = compare(stream)
        assert result["visible_frame_covered"]
        times = result["timing_from_transactions"]
        assert result["observed_lower_bounds"]["row"]["ticks"] == 98 - t
        assert result["observed_lower_bounds"]["frame"]["ticks"] == 98 - u
        assert times["row_completing_beat"]["addr"] == hex(g["final_pair"])
        assert times["last_source_beat"]["addr"] == hex(g["physical_yc"])
        p = {s["token"]: s for s in result["samples"]}
        signature = [(s["token"], s["enter"], s["retire"]) for s in result["samples"]]
        signature.append((times["restart_tick"], times["source_bursts"], times["source_return_beats"]))
        if reference is None:
            reference = signature
        assert reference == signature
        for token, sample in p.items():
            assert sample["counterexample_any_core"] == (name != "before")
            assert sample["counterexample_same_core"] == (
                name != "before" and (token != "output" or g["group"] == 67)
            )
        out[name] = result

    repeat = compare(fixture(g, 20, 28, repeat=True))
    assert repeat["visible_frame_covered"] and not any(
        s["counterexample_any_core"] for s in repeat["samples"]
    )
    assert repeat["observed_lower_bounds"]["row"]["ticks"] == 78
    assert repeat["observed_lower_bounds"]["frame"]["ticks"] == -10
    assert repeat["timing_from_transactions"]["last_source_beat"]["ar_tick"] > max(
        s["retire"] for s in repeat["samples"]
    )
    out["post_retirement_repeat"] = repeat

    # Smaller controls use only the terminal group plus one earlier tile.
    # Never report an all-visible margin in that case.
    tests = {}
    for name, kwargs in (
        ("same_tick", dict(row_at=80)),
        ("within_error", dict(row_at=82)),
        ("late_ar", dict(row_at=92, issue_at=86)),
        ("no_error_budget", dict(row_at=108, err=None)),
    ):
        result = compare(fixture(g, frame_at=124, full=False, **kwargs))
        bounds = result["observed_lower_bounds"]
        assert not result["visible_frame_covered"] and bounds["frame"] is None
        probe = next(s for s in result["samples"] if s["token"] == "output")
        assert (bounds["row"] is None) == (name == "no_error_budget")
        late = probe["late_older_read_by_core"]
        assert late is None if name == "no_error_budget" else set(late) == {"0"}
        tests[name] = dict(output_late_by_core=late, bounds=bounds)
    small = list(fixture(g, 84, 108, full=False))
    i = next(i for i, e in enumerate(small) if e.get("token") == "output" and e["phase"] == "retire")
    bad = {}
    for name, index, change in (
        ("wrong_core", i, dict(core=2)),
        ("wrong_group", i, dict(group=g["group"] - 1)),
        ("clock", i, dict(clock="other")),
        ("orphan", i, dict(token="missing")),
        ("issue_only", 0, dict(observed_retirement=False)),
        ("lost", -1, dict(lost=1)),
        ("invalid_response", -6, dict(resp="SLVERR")),
    ):
        sample = small.copy()
        sample[index] = dict(sample[index], **change)
        try:
            compare(sample)
        except ValueError as exc:
            bad[name] = str(exc)
        else:
            raise AssertionError(f"accepted invalid case: {name}")
    return dict(
        geometry=g,
        synthetic=out,
        ambiguity=tests,
        rejected=bad,
        device_lower_bounds_ms=dict(row=None, frame=None),
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    cli.add_argument(
        "--rasc-src", type=Path, default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit"
    )
    cli.add_argument("--export", type=Path, help="write split controls as JSONL")
    args = cli.parse_args()
    if not __debug__:
        cli.error("Run without -O to retain checks.")
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
    segments, profile = read_segments_and_profile(args.dat)
    session = session_options(segments, profile, "H.264", 1, 1)
    assert session["fps_q16"] == 1571553 and session["bitrate_bps"] == 101711872
    program = read_avc_program(args.dat)
    cases = {}
    with TemporaryDirectory() as tmp:
        decode = program_decoder(build_decoder(args.rasc_src, tmp), program)
        for pc in (0x2D236, 0xA5D7, 0x11D8E):
            _, asm = decode(pc)
            assert asm.startswith("mtcr") and asm.endswith(",0xe")
        for full, mode in enumerate(("stock_5E", "A1_custom_crop_and_target_3882x2912")):
            g = native_geometry(program, decode, segments, profile, session, bool(full))
            cases[mode] = check(g, args.export / (mode + ".jsonl") if args.export else None)
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))


if __name__ == "__main__":
    main()
