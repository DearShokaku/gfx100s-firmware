"""Synthetic controls for window coherence and the nominal RAW row."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from latch_checks import last_line, row_evidence, window_sample  # noqa: E402


def replies(data):
    return [
        (key, value, 0, "request_1") for key, value in enumerate(bytes.fromhex(data), 6)
    ]


def slot_one():
    return dict(
        primary="0x106e56000",
        packet_primary="0x106e56000",
        secondary="0x101084080",
        width=3882,
        pitch=8192,
        rows=2912,
        event_span=2912 * 8192,
    )


class WindowTests(unittest.TestCase):
    def test_presets(self):
        for data, fields in (
            ("77 04 A0 08", (1143, 2208)),
            ("53 00 CC 03", (83, 972)),
            ("53 00 60 0B", (83, 2912)),
        ):
            self.assertEqual(window_sample(replies(data)), fields)

    def test_incomplete_or_busy(self):
        row = replies("53 00 60 0B")
        for bad in (
            row[1:],
            row[::-1],
            row[:3] + row[:1],
            row[:3] + [(9, 11, 0x81, "request_1")],
        ):
            with self.assertRaises(ValueError):
                window_sample(bad)

    def test_split_read(self):
        row = replies("53 00 CC")
        with self.assertRaisesRegex(ValueError, "boundary"):
            window_sample(row + [(9, 11, 0, "ready_0")])


class RowTests(unittest.TestCase):
    def test_last_line(self):
        f = slot_one()
        self.assertEqual(last_line(f), (0x102742080, 0x102743ED4))
        f.update(secondary="0xbb020080", width=4096, rows=2204, event_span=8192 * 2204)
        self.assertEqual(last_line(f), (0xBC156080, 0xBC158080))

    def test_invalid_layout(self):
        for bad in (
            dict(width=4097),
            dict(rows=0),
            dict(event_span=2912),
            dict(secondary="0x3ffffffff"),
        ):
            with self.assertRaises(ValueError):
                last_line(dict(slot_one(), **bad))

    def test_missing_identity(self):
        f = slot_one()
        writes = [(7, 0x102742080, 8192)]
        self.assertEqual(row_evidence(f, None, writes), "no_sensor_frame_id")
        f["packet_primary"] = "0xc0df2000"
        self.assertEqual(row_evidence(f, 7, writes), "address_conflict")

    def test_truncated_address_or_previous_frame(self):
        f = slot_one()
        self.assertEqual(
            row_evidence(f, 7, [(7, 0x02742080, 8192), (6, 0x102742080, 8192)]),
            "no_matching_writes",
        )
        with self.assertRaises(ValueError):
            row_evidence(f, 7, [(7, 0x3FFFFFFFF, 2)])

    def test_one_missing_byte(self):
        f = slot_one()
        lo, hi = last_line(f)
        first = (7, lo, 4096)
        tail = (7, lo + 4097, 4095)
        self.assertEqual(row_evidence(f, 7, [first, first, tail]), "incomplete")
        self.assertEqual(
            row_evidence(f, 7, [tail, first, (7, lo + 4095, 3)]), "covered"
        )
        self.assertEqual(row_evidence(f, 7, [(7, lo, hi - lo)]), "covered")

    def test_other_generation_in_slot(self):
        f = slot_one()
        lo, hi = last_line(f)
        self.assertEqual(
            row_evidence(f, 7, [(7, lo, hi - lo), (8, hi - 1, 1)]), "mixed_generations"
        )
        self.assertEqual(row_evidence(f, 7, [(7, lo, hi - lo), (8, hi, 1)]), "covered")


if __name__ == "__main__":
    unittest.main()
