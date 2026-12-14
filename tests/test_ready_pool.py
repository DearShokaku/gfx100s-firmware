"""Region budgets and register split controls independent of the camera DAT."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from outer_rows import tagged, compare_view, allocation, project  # noqa: E402
from ready_pool import (  # noqa: E402
    BANK,
    PITCH,
    PREFIX,
    STARTS,
    WORK,
    layout,
    pitch_drift,
    split_address,
)


class ReadyPool(unittest.TestCase):
    def test_packed_width_is_not_the_movie_pitch(self):
        self.assertEqual(
            pitch_drift(2912, 3968, PITCH),
            dict(extra_per_row=256, last_row_delta=745216, span_delta=745472),
        )
        self.assertEqual(pitch_drift(2912, 3968, 7936)["span_delta"], 0)
        self.assertEqual(pitch_drift(2912, 4096, PITCH)["span_delta"], 0)
        self.assertEqual(2912 * PITCH - (BANK // 5 - PREFIX), 4612224)

    def test_prefix_changes_capacity(self):
        for rows, n, size, old in (
            (2912, 8, 24465408, 25006080),
            (2940, 8, 24694784, 25235456),
            (2956, 6, 24825856, 25366528),
        ):
            for prefix, count, capacity in [(0, n, size), (PREFIX, 6, old)]:
                with self.subTest(rows=rows, prefix=prefix):
                    plan = layout(rows, prefix)
                    self.assertEqual(plan["count"], count)
                    self.assertEqual(plan["slot_bytes"], capacity)
                    self.assertLess(plan["unassigned_per_bank"], capacity)

    def test_bias_carries_into_workspace(self):
        plan = layout(2912, 0)
        self.assertEqual(plan["nominal_end"], 2912 * PITCH + 32)
        self.assertEqual(plan["scratch_row"], 2913)
        used = plan["scratch_row"] * PITCH + WORK
        self.assertLessEqual(used, plan["slot_bytes"])
        self.assertLess(plan["slot_bytes"] - used, 4096)
        self.assertEqual(layout(2956, 0, 7936)["count"], 8)

    def test_alternation_and_boundaries(self):
        for rows in (2912, 2940, 2956):
            for prefix in (0, PREFIX):
                plan = layout(rows, prefix)
                ends = list(STARTS)
                for i, (addr, size) in enumerate(plan["regions"]):
                    k = i % 2
                    self.assertEqual(addr, ends[k])
                    self.assertEqual(size % 4096, 0)
                    ends[k] = addr + size
                    self.assertLessEqual(ends[k], STARTS[k] + BANK)

    def test_high_bits_survive_register_split(self):
        self.assertEqual(split_address(STARTS[1]), (0x1000000, 1))
        for address in (0, (1 << 32) - 1, 1 << 32, (1 << 34) - 1):
            lo, hi = split_address(address)
            self.assertEqual(lo | (hi << 32), address)
            self.assertLess(lo, 1 << 32)

    def test_movie_pitch_reaches_only_current_bottom(self):
        view = (6, 0, 3882, 2912)
        buf = bytearray(tagged(1, 2912, pitch=PITCH))
        self.assertEqual(compare_view(buf, 1, 32, view, pitch=PITCH), [])
        self.assertEqual(
            compare_view(buf, 1, 32, view, pitch=7936), list(range(1, 2912))
        )
        buf[-PITCH:] = tagged(2, 2912, pitch=PITCH)[-PITCH:]
        self.assertEqual(compare_view(buf, 1, 32, view, pitch=PITCH), [2911])

    def test_outer_projection_at_recording_pitch(self):
        plan = allocation(2956, WORK, pitch=PITCH)
        self.assertEqual(plan["capacity"], layout(2956, 0)["slot_bytes"])
        offset = plan["source_offset"]
        self.assertEqual(offset, 0x58020)
        self.assertEqual(
            project(
                2956, offset, [(0, 1456), (1456, 1456)], (6, 0, 3882, 2912), pitch=PITCH
            ),
            [(44, 1499), (1500, 2955)],
        )
        with self.assertRaises(ValueError):
            project(
                2956, offset, [(0, 1456), (1456, 1456)], (6, 0, 3882, 2912), pitch=7936
            )

    def test_invalid_inputs(self):
        for address in (-1, 1 << 34):
            with self.assertRaises(ValueError):
                split_address(address)
        for args in ((0, 0), (2912, 1), (2956, 0, 4096)):
            with self.assertRaises(ValueError):
                layout(*args)
        for args in ((0, 3968, PITCH), (2912, 0, PITCH), (2912, 4096, 7936)):
            with self.assertRaises(ValueError):
                pitch_drift(*args)


if __name__ == "__main__":
    unittest.main()
