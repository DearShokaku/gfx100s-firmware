"""Small CR14 trace tests that do not require firmware or an emulator."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from match_avc_cr14_trace import compare  # noqa: E402
from match_avc_yc_transactions import DEST_HI, DEST_LO, START  # noqa: E402


def sample(ar=10, last=30, error=1):
    # Only the final visible pair. Its first tile shares an ID with an
    # unrelated, older read. Hold the final response across the CR14 event.
    base = 0x1A0000000
    size = 1456 * 15872
    row = base + size - 15872
    yield dict(
        kind="capture",
        origin="synthetic_control",
        clock="test",
        hz=1_000_000,
        width=3882,
        height=2912,
        pair_pitch=15872,
        physical_yc=base,
        allocation_bytes=size,
        complete_source_port=True,
        attributed_generations=True,
        source_frame="A",
        next_frame="next",
        known_frames=["A", "next"],
        observed_retirement=True,
        empty_at_start=True,
        attributed_cores=True,
        timestamp_error_ticks=error,
    )

    def emit(kind, tick, **kw):
        return dict(kind=kind, tick=tick, clock="test", **kw)

    def start(tick, job):
        for a, v in ((DEST_HI, base >> 32), (DEST_LO, base & 0xFFFFFFFF), (START, 1)):
            yield emit("mmio", tick, addr=a, data=v, strobe=15, job_frame=job)

    yield from start(0, "A")
    cursor = row + 8
    while cursor < row + 3882 * 4:
        n = min(256, (4096 - cursor % 4096) // 8, (row + 3882 * 4 - cursor) // 8)
        yield emit(
            "ar",
            1,
            port="p",
            id=2,
            addr=cursor,
            beat_bytes=8,
            beats=n,
            burst="INCR",
            input_frame="A",
            group=90,
            core=2,
        )
        for i in range(n):
            yield emit("r", 1, port="p", id=2, resp="OKAY", last=i + 1 == n)
        cursor += 8 * n

    for t, frame in ((2, None), (ar, "A")):
        yield emit(
            "ar",
            t,
            port="p",
            id=1,
            addr=row,
            beat_bytes=8,
            beats=1,
            burst="INCR",
            input_frame=frame,
            group=90,
            core=2,
        )
    yield emit("r", 14, port="p", id=1, resp="OKAY", last=True)
    for phase, tick in (("enter", 15), ("retire", 20)):
        for token, pc, core, group in (("t", 0x2D236, 2, 90), ("o", 0xA5D7, 3, 91)):
            yield emit(
                "cr14",
                tick,
                phase=phase,
                token=token,
                pc=pc,
                group=group,
                core=core,
                input_frame="A",
                value=0,
            )
    yield emit("r", last, port="p", id=1, resp="OKAY", last=True)
    yield from start(40, "next")
    yield emit("end", 41, lost=0, source_generation_closed=True)


class Cr14Tests(unittest.TestCase):
    def test_local_and_other_core(self):
        result = compare(sample())
        trans, output = result["samples"]
        self.assertTrue(trans["counterexample_same_core"])
        self.assertFalse(output["counterexample_same_core"])
        self.assertTrue(output["counterexample_any_core"])
        self.assertEqual(output["late_older_read_by_core"]["2"]["ar_tick"], 10)
        self.assertEqual(result["observed_lower_bounds"]["row"]["ticks"], 8)
        self.assertIsNone(result["observed_lower_bounds"]["frame"])

    def test_ambiguous_endpoints(self):
        for kw in (dict(ar=13), dict(last=22), dict(last=20)):
            with self.subTest(**kw):
                self.assertFalse(compare(sample(**kw))["samples"][0]["counterexample_any_core"])

    def test_unknown_error(self):
        x = compare(sample(error=None))
        self.assertIsNone(x["samples"][0]["late_older_read_by_core"])
        self.assertIsNone(x["observed_lower_bounds"]["row"])

    def test_reject_mismatches(self):
        for change in (dict(core=2), dict(group=90), dict(token="wrong"), dict(clock="async")):
            data = list(sample())
            event = next(e for e in data if e.get("token") == "o" and e["phase"] == "retire")
            event.update(change)
            with self.subTest(**change), self.assertRaises(ValueError):
                compare(data)
        with self.assertRaises(ValueError):
            compare([*sample(), None])
