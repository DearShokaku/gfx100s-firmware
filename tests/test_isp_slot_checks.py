"""Synthetic RAW allocation tests with no firmware dependency."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from isp_slot_checks import layout, compact  # noqa: E402

PITCH = 7936
IMAGE = PITCH * 2912
SCRATCH = 0x92940


class WorkspaceTests(unittest.TestCase):
    def test_uhd_covers_the_descriptor_and_work_area(self):
        value = layout(2340 * 8192, SCRATCH, 19783680, 66 * 8192 + 128, 2208, 8192)
        self.assertTrue(value["fits"])
        self.assertEqual(value["remaining"], 14016)
        self.assertIsNone(value["overlapping_pitch_rows"])

    def test_bigger_reservation_alone_leaves_overlap(self):
        for size in (IMAGE, IMAGE + 0x93000):
            value = layout(2340 * PITCH, SCRATCH, size, 0, 2912, PITCH)
            self.assertEqual(value["overlapping_pitch_rows"], [2340, 2415])
            self.assertEqual(value["overlapping_bytes"], SCRATCH)
            self.assertFalse(value["fits"])

    def test_move_alone_requires_new_capacity(self):
        for delta in (-1, 0, 1):
            value = layout(IMAGE, SCRATCH, IMAGE + SCRATCH + delta, 0, 2912, PITCH)
            self.assertEqual(value["remaining"], delta)
            self.assertIsNone(value["overlapping_pitch_rows"])
            self.assertEqual(value["fits"], delta >= 0)
        self.assertEqual(
            layout(IMAGE, SCRATCH, IMAGE + 0x93000, 0, 2912, PITCH)["remaining"], 1728
        )

    def test_one_byte_intersection_counts(self):
        value = layout(IMAGE - 1, SCRATCH, IMAGE + SCRATCH, 0, 2912, PITCH)
        self.assertEqual(value["overlapping_bytes"], 1)
        self.assertEqual(value["overlapping_pitch_rows"], [2911, 2911])

    def test_compact_tail_cannot_be_used_with_the_diagnostic_outer_frame(self):
        value = layout(IMAGE, SCRATCH, IMAGE + 0x93000, 0, 2956, PITCH)
        self.assertEqual(value["overlapping_bytes"], 44 * PITCH)
        self.assertEqual(value["overlapping_pitch_rows"], [2912, 2955])
        self.assertFalse(value["fits"])

    def test_invalid_bounds_and_disjoint_rows(self):
        with self.assertRaises(ValueError):
            layout(0, SCRATCH, IMAGE, 0, 2912, 0)
        self.assertEqual(compact([]), [])
        self.assertEqual(
            compact([0, 1, 2347, 2348, 2381, 2382, 2911]),
            [[0, 1], [2347, 2348], [2381, 2382], [2911, 2911]],
        )
        with self.assertRaises(ValueError):
            compact([6, 6])


if __name__ == "__main__":
    unittest.main()
