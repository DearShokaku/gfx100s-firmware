"""Descriptor identity, address width and split controls without firmware."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from plane_checks import event_plane  # noqa: E402


class PlaneTests(unittest.TestCase):
    def setUp(self):
        self.a = 0x106E56000
        self.b = 0x101084080
        self.slot = struct.pack(
            "<Q4IQ4I", self.a, 28, 3968, 28, 3968, self.b, 2912, 3882, 2912, 4096
        )
        self.receipt = struct.pack("<QII8x", self.a, 28, 3968)

    def check(self, address, rows=2912, pitch=8192, slot=1):
        event = struct.pack(
            "<I4xQHH4xII", slot, address, 1456, 1456, pitch, rows * pitch
        )
        return event_plane(1, self.slot, self.receipt, event)

    def test_planes_share_split_but_not_span(self):
        self.assertEqual(
            self.check(self.b),
            dict(plane="secondary", allocated_rows=2912, split_minus_rows=0),
        )
        self.assertEqual(
            self.check(self.a, 28, 7936),
            dict(plane="primary", allocated_rows=28, split_minus_rows=2884),
        )

    def test_different_slot_and_truncated_address(self):
        with self.assertRaisesRegex(ValueError, "slot index"):
            self.check(self.b, slot=0)
        with self.assertRaisesRegex(ValueError, "unmatched"):
            self.check(self.b & 0xFFFFFFFF)

    def test_stale_primary(self):
        self.receipt = struct.pack("<QII8x", 0xC0DF2000, 28, 3968)
        with self.assertRaisesRegex(ValueError, "1549"):
            self.check(self.b)

    def test_short_or_aliased(self):
        self.slot = self.slot[:24] * 2
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.check(self.a, 28, 7936)
        self.slot = self.slot[:24]
        with self.assertRaisesRegex(ValueError, "length"):
            self.check(self.a, 28, 7936)

    def test_wrong_geometry(self):
        for address, rows, pitch in [
            (self.a, 2912, 8192),
            (self.b, 2911, 8192),
            (self.b, 2912, 7936),
        ]:
            with self.assertRaisesRegex(ValueError, "geometry"):
                self.check(address, rows, pitch)

    def test_stock_split_difference(self):
        self.slot = struct.pack(
            "<Q4IQ4I", self.a, 334, 11760, 334, 11776, self.b, 2204, 4096, 2204, 4096
        )
        self.receipt = struct.pack("<QII8x", self.a, 334, 11760)
        event = struct.pack("<I4xQHH4xII", 1, self.b, 1104, 1104, 8192, 8192 * 2204)
        self.assertEqual(
            event_plane(1, self.slot, self.receipt, event)["split_minus_rows"], 4
        )


if __name__ == "__main__":
    unittest.main()
