"""Firmware-independent checks for the start-of-movie evidence."""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from transition_checks import MMIO, preset, timing, window  # noqa: E402


def writes(s, n, p, q):
    result = []
    for i in range(2):
        base = MMIO + 16 * i
        result.extend(
            [
                (base, s | ((1 - i) << 16)),
                (base + 8, p | (27 << 16)),
                (base + 12, q | (27 << 16)),
                (base + 4, n | (2 << 16)),
                (MMIO + 32, 7),
            ]
        )
    return result


def commands(start, height):
    values = struct.pack("<HH", start, height)
    return [(0, 0)] * 251 + list(enumerate(values, 6))


class TransitionTests(unittest.TestCase):
    def test_same_period_different_banks(self):
        for bank in ((2748, 3228, 930, 932), (3300, 3762, 798, 800)):
            self.assertEqual(timing(writes(*bank)), (bank, 3003000))

    def test_reject_equal_ticks_but_mixed_banks(self):
        a = writes(2748, 3228, 930, 932)
        b = writes(3300, 3762, 798, 800)
        for bad in ([], a[:5], a[:5] + b[5:], a[5:] + a[:5], a[:-1] + [(MMIO + 32, 0)]):
            with self.assertRaises(ValueError):
                timing(bad)

    def test_short_write_and_endianness(self):
        for pair in ((83, 2912), (1143, 2208)):
            block = b"".join(
                struct.pack(">BHBI", 0x81, k, v, 1) for k, v in commands(*pair)
            )
            self.assertEqual(window([[(7, 1)], preset(block), [(2, 0)]]), pair)
        for bad in (b"", block[:-1], b"\x80" + block[1:]):
            with self.assertRaises(ValueError):
                preset(bad)

    def test_reject_cached_or_overwritten_height(self):
        full = commands(83, 2912)
        for bad in (
            [],
            [[(8, 96), (9, 11)]],
            [full, full],
            [full, [(8, 0)]],
            [full[:-1] + [(8, 0)]],
        ):
            with self.assertRaises(ValueError):
                window(bad)
