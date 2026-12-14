"""Synthetic scaler and movie format checks, with no DAT or emulator dependency."""

import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from movie_mode_checks import WILD, limits, select_rate, step_q12  # noqa: E402


class RateTests(unittest.TestCase):
    rows = [
        (1, WILD, WILD, WILD, WILD, 3, 3, 3, WILD, 3, 3),
        (WILD, WILD, 0, WILD, WILD, WILD, WILD, WILD, WILD, 2, 3),
        (WILD, WILD, 1, WILD, WILD, WILD, WILD, WILD, WILD, 2, 3),
    ]

    def test_rate_fallback_and_precedence(self):
        for fmt in (0, 1):
            for rate, dest in ((4, 2), (5, 3)):
                self.assertEqual(
                    select_rate(self.rows, (0, 0, fmt, 1, 1, rate)), (fmt + 1, dest)
                )
                self.assertEqual(
                    select_rate(self.rows, (1, 0, fmt, 0, 0, rate)), (0, 3)
                )
        self.assertEqual(select_rate(self.rows, (0, 0, 2, 1, 1, 5)), (None, 5))
        self.assertEqual(select_rate(self.rows, (0, 0, 3, 1, 1, 4)), (None, 4))

    def test_skipped_cell_does_not_end_search(self):
        self.assertEqual(
            select_rate([self.rows[1], self.rows[0]], (1, 0, 0, 0, 0, 0)), (1, 3)
        )
        self.assertEqual(select_rate(self.rows, (1, 0, 0, 0, 0, 3)), (None, 3))

    def test_invalid_rate(self):
        for key in (-1, 6):
            with self.assertRaises(ValueError):
                select_rate(self.rows, (0, 0, 0, 0, 0, key))


class ScalerTests(unittest.TestCase):
    def test_half_pixel_edges(self):
        for w, h, x, y, rows in ((3868, 2176, 40, 64, 2208), (3882, 2912, 12, 0, 2912)):
            for dx, dy in ((0, 0), (1, 0), (0, 1)):
                got = limits((x + dx, y + dy, w, h), (3888, rows))
                self.assertEqual(got, ([3888 + dx, rows + dy], dx == dy == 0))

    def test_alignment_is_not_valid_width(self):
        crop = (6, 0, 3882, 2912)
        self.assertTrue(limits(crop, (3888, 2912))[1])
        self.assertFalse(limits(crop, (3882, 2912))[1])
        self.assertEqual(
            limits((20, 32, 3868, 2176), (3888, 2912)), ([3878, 2192], True)
        )

    def test_endpoint_spacing(self):
        self.assertEqual(step_q12(3868, 3840), 4125)
        self.assertEqual(step_q12(2176, 2160), 4126)
        self.assertEqual(step_q12(3882, 2880), 5521)
        self.assertEqual(step_q12(2912, 2160), 5522)
        self.assertEqual(step_q12(2912, 2912), 4096)
        with self.assertRaises(ValueError):
            step_q12(2912, 1)
        with self.assertRaises(ValueError):
            limits((-1, 0, 3882, 2912), (3888, 2912))


if __name__ == "__main__":
    unittest.main()
