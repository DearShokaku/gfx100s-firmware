"""Adversarial controls for the static A1 source projection. No DAT required."""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from outer_rows import (  # noqa: E402
    allocation,
    compare_view,
    marked,
    project,
    tagged,
    PITCH,
    HEIGHT,
    OUTER,
)

WINDOW = (6, 0, 3882, 2912)
HALVES = [(0, 1456), (1456, 1456)]


class OuterRows(unittest.TestCase):
    def test_all_origins_include_the_last_outer_row(self):
        for rows, off, size in (
            (2956, 349216, 24068096),
            (2940, 222240, 23941120),
            (2912, 32, 23719936),
        ):
            with self.subTest(rows=rows):
                plan = allocation(rows, 0x92940)
                self.assertEqual((plan["source_offset"], plan["capacity"]), (off, size))
                self.assertEqual(plan["nominal_end"] - plan["image_bytes"], 32)
                self.assertEqual(plan["image_bytes"] - plan["aligned_read_end"], 128)
                self.assertEqual(plan["scratch_row"], rows + 1)
                self.assertGreaterEqual(plan["tail_bytes"], 0)
                self.assertEqual(
                    project(rows, off, HALVES, WINDOW), [(44, 1499), (1500, 2955)]
                )

    def test_address_alone_is_ambiguous(self):
        off = 0x36420
        self.assertEqual(
            project(2940, off, HALVES, WINDOW),
            project(2956, off, [(16, 1456), (1472, 1456)], WINDOW),
        )
        with self.assertRaises(ValueError):
            project(2956, off, HALVES, WINDOW)

    def test_gaps_overlap_zero_and_truncation(self):
        for starts in (
            [(0, 0), (0, 0)],
            [(0, 1456), (1455, 1456)],
            [(0, 1456), (1457, 1455)],
            [(0, 1456), (1456, 1455)],
        ):
            with self.subTest(starts=starts), self.assertRaises(ValueError):
                project(2956, 349216, starts, WINDOW)
        with self.assertRaises(ValueError):
            project(2956, 349216 + 44 * PITCH, HALVES, WINDOW)

    def test_last_row_overwrite(self):
        raw = bytearray(tagged(1, OUTER))
        self.assertEqual(
            struct.unpack_from("<HH", raw, 2955 * PITCH + 38), (4096 + 2955, 19)
        )
        self.assertEqual(
            struct.unpack_from("<HH", raw, 2955 * PITCH + 7798), (4096 + 2955, 3899)
        )
        self.assertEqual(compare_view(raw, 1, 349216, WINDOW), [])
        raw[-PITCH:] = marked(3, 2955)
        self.assertEqual(compare_view(raw, 1, 349216, WINDOW), [2911])

    def test_stale_tail_and_shifted_row_or_column(self):
        raw = tagged(2, OUTER)
        mixed = raw[: -16 * PITCH] + tagged(1, HEIGHT)[-16 * PITCH :]
        self.assertEqual(
            compare_view(mixed, 2, 349216, WINDOW), list(range(2896, 2912))
        )
        for shift in (-PITCH, 2, -2):
            self.assertEqual(len(compare_view(raw, 2, 349216 + shift, WINDOW)), HEIGHT)
        with self.assertRaises(ValueError):
            compare_view(raw, 2, 349216 + PITCH, WINDOW)

    def test_guard_and_boundary_values(self):
        for rows in (2911, 2957):
            with self.assertRaises(ValueError):
                allocation(rows, 600384)
        with self.assertRaises(ValueError):
            marked(1, OUTER)
        with self.assertRaises(ValueError):
            marked(16, 0)
        with self.assertRaises(ValueError):
            project(2956, 349216, HALVES, (0, 0, 3882, 2912))
