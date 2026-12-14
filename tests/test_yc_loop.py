"""Independent YC ownership and 30-frame marker checks. No firmware needed."""

from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from outer_rows import marked, marker_words, OUTER, VIEW_X  # noqa: E402
from yc_trace import verify  # noqa: E402

REGIONS = ["0x1a0000000", "0x1a16ad000"]


def job(frame, slot):
    return [
        (event, frame, slot, REGIONS[slot - 1])
        for event in (
            "submit",
            "thumbnail" if frame == 1 else "skip",
            "display",
            "encode",
            "release",
        )
    ]


class Timeline(unittest.TestCase):
    def test_reordered_display_and_same_slot_retry(self):
        a, b, c = job(1, 1), job(2, 2), job(3, 2)
        trace = (
            a[:2]
            + [a[3]]
            + b[:3]
            + [("wait", 3, None, None)]
            + b[3:]
            + c
            + [a[2], a[-1]]
        )
        self.assertEqual(verify(trace, REGIONS), (2, [2, 3, 1]))

    def test_live_slot_and_wrong_physical_address(self):
        a, b = job(1, 1), job(2, 1)
        with self.assertRaisesRegex(ValueError, "live slot"):
            verify(a[:-1] + b + [a[-1]], REGIONS)
        with self.assertRaisesRegex(ValueError, "Unknown surface"):
            verify(a[:-1] + [("release", 1, 1, REGIONS[1])], REGIONS)

    def test_old_frame_receipt_and_duplicate(self):
        a, b = job(1, 1), job(2, 1)
        with self.assertRaisesRegex(ValueError, "Stale owner"):
            verify(a + b[:-2] + a[-2:], REGIONS)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            verify(a[:3] + a[2:], REGIONS)

    def test_all_three_consumers_required_in_this_route(self):
        a = job(1, 1)
        for i in (1, 2, 3):
            with (
                self.subTest(omitted=a[i][0]),
                self.assertRaisesRegex(ValueError, "Incomplete"),
            ):
                verify(a[:i] + a[i + 1 :], REGIONS)
        with self.assertRaisesRegex(ValueError, "Unfinished"):
            verify(a[:-1], REGIONS)

    def test_unrelated_wake_cannot_authorize_reuse(self):
        a, b, c = job(1, 1), job(2, 2), job(3, 2)
        wait = [("wait", 3, None, None)]
        with self.assertRaisesRegex(ValueError, "Unexpected wait"):
            verify(a[:3] + wait, REGIONS)
        with self.assertRaisesRegex(ValueError, "Wrong waiter"):
            verify(a[:3] + b[:3] + wait + b[3:] + job(4, 2), REGIONS)
        with self.assertRaisesRegex(ValueError, "live slot"):
            verify(a[:3] + b[:3] + wait + c, REGIONS)

    def test_edge_markers_across_multiple_rotations(self):
        tags = set()
        for frame in range(1, 64):
            for x in (VIEW_X, VIEW_X + 3882 - 2):
                y = OUTER - 1
                row = marked(frame, y, pitch=8192)
                pair = struct.unpack_from("<2H", row, 2 * x)
                self.assertEqual(pair, marker_words(frame, y, x))
                self.assertEqual((pair[0] >> 12) | ((pair[1] >> 12) << 4), frame)
                self.assertEqual((pair[0] & 4095, pair[1] & 4095), (y, x))
                self.assertNotIn(pair, tags)
                tags.add(pair)
        self.assertEqual(marker_words(15, 0, 19), (0xF000, 19))
        with self.assertRaises(ValueError):
            marker_words(1, 0, 4096)
