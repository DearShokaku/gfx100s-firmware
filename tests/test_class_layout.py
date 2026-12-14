"""Geometry, slot identity and alignment controls. No firmware is required."""

import struct
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from class_layout import coverage, inspect_descriptor, ldf_control, make_geometry  # noqa: E402
from outer_rows import marked  # noqa: E402
from ready_pool import layout, PREFIX  # noqa: E402


def record(i):
    base = (0xBAF9C000, 0x101000000)[i % 2] + (i // 2) * 25366528
    cpu = (0xBAF9C000, 0xD3000000)[i % 2] + (i // 2) * 25366528
    return bytearray(
        struct.pack(
            "<IIQQ6I",
            1 + i % 2,
            cpu,
            base + 0xDC0A0,
            base,
            23855104,
            8192,
            7774,
            2912,
            0x20001,
            0,
        )
    )


class MovieLayout(unittest.TestCase):
    def setUp(self):
        self.plan = layout(2956, PREFIX)
        self.row = bytearray(58)
        struct.pack_into("<2H", self.row, 0, 3968, 2956)
        struct.pack_into("<8H", self.row, 20, 16, 44, 3887, 2912, 19, 44, 3882, 2912)
        self.template = struct.pack("<I", 4) + bytes(284)
        self.starts = [
            dict(x=0, y=y, width=3888, height=1456, pitch=8192, source="0x1010dc0a0")
            for y in (0, 1456)
        ]

    def test_geometry(self):
        geom = make_geometry(self.template, self.row, 3023)
        self.assertEqual(struct.unpack_from("<I", geom)[0], 3)
        self.assertEqual(struct.unpack_from("<6I", geom, 40), (3887, 2912, 3, 2, 0, 0))
        self.assertEqual(struct.unpack_from("<2I", geom, 136), (4096, 3023))
        self.assertEqual(self.template[0], 4)

    def test_bad_geometry_and_short_workspace(self):
        with self.assertRaises(ValueError):
            make_geometry(self.template, self.row, 3022)
        self.row[0x1C] = 18
        with self.assertRaises(ValueError):
            make_geometry(self.template, self.row, 3023)

    def test_aliases_in_six_slots(self):
        for i in range(6):
            cpu, device, src, scratch = inspect_descriptor(record(i), self.plan, i)
            self.assertEqual(device, self.plan["regions"][i][0])
            self.assertEqual(src - device, 0xDC0A0)
            self.assertEqual(scratch, 3023 * 8192)
            self.assertEqual(cpu == device, i % 2 == 0)

    def test_high_bits_and_alias_are_independent(self):
        for off in (0, 4, 8, 12, 20, 24, 28, 32, 36, 40):
            desc = record(1)
            desc[off] ^= 1
            with self.subTest(offset=off), self.assertRaises(ValueError):
                inspect_descriptor(desc, self.plan, 1)
        with self.assertRaises(ValueError):
            inspect_descriptor(record(1), self.plan, 0)

    def test_bottom_start_includes_view_margin(self):
        self.assertEqual(coverage(self.starts, 0x1010DC0A0), 0x10279A0A6)

    def test_split_overlap_or_gap(self):
        for y, h in ((1455, 1460), (1457, 1456), (1456, 1452), (1456, 1457), (1456, 0)):
            self.starts[1].update(y=y, height=h)
            with self.subTest(y=y, height=h), self.assertRaises(ValueError):
                coverage(self.starts, 0x1010DC0A0)

    def test_twelve_distinct_bottom_markers(self):
        tags = [
            struct.unpack_from("<H", marked(i, 2955, pitch=8192), 38)[0]
            for i in range(1, 13)
        ]
        self.assertEqual(len(set(tags)), 12)
        self.assertEqual((tags[0], tags[6], tags[-1]), (0x1B8B, 0x7B8B, 0xCB8B))

    def test_ldf_dimension_control(self):
        profile = bytearray(0x16000)
        struct.pack_into(
            "<8H", profile, 0x15BAD, 940, 1650, 1952, 1112, 1952, 1960, 1112, 1112
        )
        before = bytes(profile)
        self.assertEqual(
            ldf_control(profile, (1456, 1456)),
            (940, 1260, 1952, 1456, 1952, 1960, 1456, 1456),
        )
        self.assertEqual(before, profile)
        with self.assertRaises(ValueError):
            ldf_control(profile, (1455, 1457))


if __name__ == "__main__":
    unittest.main()
