"""Check transfer and readback boundaries without any firmware bytes."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apply_checks import classify_transfer, compare_window  # noqa: E402


START = [(8, 0x104FF), (28, 0), (12, 0), (16, 0x028F2940), (20, 0), (24, 8), (4, 1)]
CLOSED = START + [(0, 0)]


class ApplyTests(unittest.TestCase):
    def test_precheck_not_counted(self):
        self.assertEqual(classify_transfer(START, [0] * 10, None, None), "pending")
        self.assertEqual(classify_transfer(CLOSED, [0] * 11, 0, 0), "idle_after_start")

    def test_entry_busy_not_accepted(self):
        self.assertEqual(classify_transfer([], [1], 0x81, 0), "rejected_busy")
        with self.assertRaises(ValueError):
            classify_transfer([], [1], 0, 0)

    def test_busy_resets_count(self):
        trace = [0] * 10 + [1] + [0] * 9
        self.assertEqual(classify_transfer(START, trace, None, None), "pending")
        self.assertEqual(
            classify_transfer(CLOSED, trace + [0], 0, 0), "idle_after_start"
        )
        with self.assertRaises(ValueError):
            classify_transfer(CLOSED, trace, 0, 0)

    def test_corrupt_descriptor_or_close(self):
        for i in range(len(CLOSED)):
            with self.subTest(i=i), self.assertRaises(ValueError):
                classify_transfer(CLOSED[:i] + CLOSED[i + 1 :], [0] * 11, 0, 0)

    def test_invalid_samples(self):
        for samples in ([], [0, 2], [0] * 12):
            with self.assertRaises(ValueError):
                classify_transfer(CLOSED, samples, 0, 0)

    def test_mode_byte_not_window(self):
        self.assertEqual(
            compare_window(0xA1, [(1, 0xAA), (64, 255), (65, 15)]), "unobserved"
        )

    def test_window_and_start(self):
        for mode, raw, verdict in (
            (0x5E, [119, 4, 160, 8], "match"),
            (0xA1, [83, 0, 96, 11], "match"),
            (0xA1, [83, 0, 204, 3], "mismatch"),
            (0xA1, [84, 0, 96, 11], "mismatch"),
        ):
            self.assertEqual(compare_window(mode, list(enumerate(raw, 6))), verdict)

    def test_short_duplicate_or_nonbyte(self):
        for bad in (
            [(6, 83)],
            [(6, 83), (6, 83), (7, 0), (8, 96), (9, 11)],
            [(6, 83), (7, 0), (8, 352), (9, 11)],
        ):
            with self.assertRaises(ValueError):
                compare_window(0xA1, bad)
