"""IIFP statistics, address and task-order controls without a firmware image."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from iifp_checks import (
    classify,
    difference,
    group_address,
    split_tables,
    uniform_inputs,
)  # noqa: E402


class StatisticsTests(unittest.TestCase):
    def test_dense_planes(self):
        blocks = dict(uniform_inputs(700000, 200000, 5000))
        self.assertEqual([len(b) for b in blocks.values()], [0x870, 0x870, 0x480])
        for offset, field in [(0xFE0, 700000), (0x1860, 200000)]:
            word = int.from_bytes(blocks[offset], "little")
            # Check boundaries across 32-bit words and 16-sample groups.
            for i in (0, 1, 15, 16, 191, 383, 575):
                self.assertEqual((word >> (30 * i)) & 0x3FFFFFFF, field)
            self.assertEqual(word >> (30 * 576), 0)
        self.assertEqual(blocks[0x20E0], (5000).to_bytes(2, "little") * 576)

    def test_reject_field_overflow(self):
        for inputs in ((1 << 30, 0, 1), (3, -1, 0), (5, 1, 65536)):
            with self.subTest(inputs=inputs), self.assertRaises(ValueError):
                uniform_inputs(*inputs)

    def test_independent_stats_ring(self):
        self.assertEqual(group_address(0), 0x034F2CE0)
        self.assertEqual(group_address(6) + 0xFE0, 0x03501D60)
        self.assertLess(
            group_address(7) + 0x20E0 + 0x480, group_address(0) + 8 * 0x2570
        )
        for i in (-1, 8):
            with self.assertRaises(ValueError):
                group_address(i)

    def test_same_slot_disjoint_tables(self):
        a = split_tables(0xBC6E2000, 0xBB0200A0, 8192, 2912)
        self.assertEqual(a, (0xBC6F0C00, 0xBC732AA0))
        self.assertLess(a[0] + 0x690, a[1])
        for start in (0xBC6E0000, 0xBC6E2001):
            with self.assertRaises(ValueError):
                split_tables(start, 0xBB0200A0, 8192, 2912)
        with self.assertRaises(ValueError):
            split_tables(0xBC6E2000, 0x1BB0200A0, 8192, 2912)

    def test_no_truncation_in_table_compare(self):
        self.assertEqual(difference(b"abc", b"abc")["bytes_changed"], 0)
        self.assertEqual(
            difference(b"abc", b"AbC"), dict(bytes_changed=2, first=0, last=2)
        )
        with self.assertRaises(ValueError):
            difference(b"abc", b"ab")


class OrderTests(unittest.TestCase):
    def test_before_start_and_before_callback_are_distinct(self):
        first = [
            "A_isp_1",
            "requeue",
            "deliver",
            "submit",
            "ready_for_23",
            "table_write",
            "A_isp_2",
            "A_irq_2",
            "A_return",
        ]
        self.assertTrue(classify(first)["table_write"])
        middle = [
            "A_isp_1",
            "A_isp_2",
            "requeue",
            "deliver",
            "submit",
            "A_irq_2",
            "A_return",
            "ready_for_23",
            "table_write",
        ]
        result = classify(middle)
        self.assertTrue(result["submit"])
        self.assertFalse(result["table_write"])

    def test_unissued_is_not_a_late_submit(self):
        early = [
            "A_isp_1",
            "A_isp_2",
            "A_irq_2",
            "A_return",
            "requeue",
            "deliver",
            "ready_for_23",
        ]
        result = classify(early)
        self.assertFalse(result["deliver"])
        self.assertIsNone(result["submit"])
        self.assertIsNone(result["table_write"])

    def test_bad_event_orders(self):
        seq = [
            "A_isp_1",
            "A_isp_2",
            "A_irq_2",
            "A_return",
            "requeue",
            "deliver",
            "ready_for_23",
        ]
        for bad in (
            seq[1:],
            seq + ["A_return"],
            seq + ["submit"],
            ["table_write"] + seq,
            seq[::-1],
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                classify(bad)


if __name__ == "__main__":
    unittest.main()
