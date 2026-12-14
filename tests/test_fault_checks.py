"""Audit two prequeued RAW slots without camera firmware."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from fault_checks import check_pair  # noqa: E402


class PairTests(unittest.TestCase):
    def setUp(self):
        self.slots = [
            dict(primary="0xc0df2000", secondary="0xbb020080", pitch=8192, rows=2912),
            dict(primary="0x106e56000", secondary="0x101084080", pitch=8192, rows=2912),
        ]

    def receipt(self, i):
        return dict(
            action="consume",
            message="0x1549",
            picked=i,
            receipt_primary=self.slots[i]["primary"],
            event_secondary=self.slots[i]["secondary"],
        )

    def event(self, i, **updates):
        record = dict(
            slot=i, base=self.slots[i]["secondary"], pitch=8192, span=8192 * 2912
        )
        record.update(updates)
        return dict(action="consume", message="0x153f", forwarded=record)

    def reasons(self, *log):
        return [x["reason"] for x in check_pair(self.slots, log)]

    def test_two_slots(self):
        self.assertEqual(
            self.reasons(
                self.receipt(0), self.event(0), self.receipt(1), self.event(1)
            ),
            [],
        )

    def test_single_alternate(self):
        other = dict(action="consume", message="0x154b")
        self.assertEqual(self.reasons(other), [])
        self.assertEqual(self.reasons(self.receipt(0), other, self.event(0)), [])
        self.assertEqual(self.reasons(other, self.event(0)), ["no_matching_receipt"])

    def test_queued_primary_of_previous_slot(self):
        receipt = self.receipt(1)
        receipt["receipt_primary"] = self.slots[0]["primary"]
        self.assertEqual(
            self.reasons(receipt, self.event(1)),
            ["receipt_slot_conflict", "no_matching_receipt"],
        )

    def test_posting_is_not_consumption(self):
        row = self.receipt(0)
        row["action"] = "input"
        self.assertEqual(self.reasons(row, self.event(0)), ["no_matching_receipt"])

    def test_duplicate_forward(self):
        self.assertEqual(
            self.reasons(self.receipt(0), self.event(0), self.event(0)),
            ["duplicate_forward", "no_matching_receipt"],
        )

    def test_superseded(self):
        self.assertEqual(
            self.reasons(self.receipt(0), self.receipt(1), self.event(1)),
            ["superseded_receipt"],
        )

    def test_empty(self):
        self.assertEqual(
            self.reasons(self.event(0, base="0x0", pitch=0, span=0)),
            ["no_matching_receipt", "wrong_or_empty_source", "wrong_or_empty_layout"],
        )

    def test_short_layout_and_pitch(self):
        for update in (dict(span=8192 * 2911), dict(pitch=4096)):
            self.assertEqual(
                self.reasons(self.receipt(1), self.event(1, **update)),
                ["wrong_or_empty_layout"],
            )

    def test_upper_words(self):
        for key, reason in (
            ("receipt_primary", "receipt_slot_conflict"),
            ("event_secondary", "event_slot_conflict"),
        ):
            row = self.receipt(1)
            row[key] = hex(int(row[key], 16) & 0xFFFFFFFF)
            self.assertEqual(self.reasons(row), [reason])
        self.assertEqual(
            self.reasons(self.receipt(1), self.event(1, base="0x01084080")),
            ["wrong_or_empty_source"],
        )

    def test_invalid_indices(self):
        self.assertEqual(
            self.reasons(dict(self.receipt(0), picked=2)), ["unknown_selection"]
        )
        event = self.event(0)
        event["forwarded"]["slot"] = -1
        self.assertEqual(self.reasons(event), ["no_matching_receipt"])

    def test_incomplete_or_ambiguous(self):
        with self.assertRaises(ValueError):
            check_pair(self.slots[:1], [])
        for base in ("0", self.slots[0]["secondary"], hex(1 << 34)):
            self.slots[1]["secondary"] = base
            with self.assertRaises(ValueError):
                check_pair(self.slots, [])


if __name__ == "__main__":
    unittest.main()
