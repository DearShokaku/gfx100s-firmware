"""Job ownership checks without a firmware file."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from pressure_checks import account, address_reuse  # noqa: E402


class PressureTests(unittest.TestCase):
    def setUp(self):
        self.queues = [[], [], [10, 11, 12], list(range(2, 9)), [], []]
        self.waiting = {0x24: 1, 0x23: 9}
        self.b = dict(slot=1, raw="0x1010840a0", frame=2, ctx="0x78c16000")
        self.next_b = dict(self.b, frame=8, ctx="0x78c76000")

    def test_six_slot_wrap(self):
        result = account(7, [[], [], [], list(range(2, 8)), [], []], {0x24: 1}, [], 7)
        self.assertEqual(result["active"], list(range(1, 8)))
        self.assertEqual(address_reuse(self.b, self.next_b), 6)

    def test_before_and_after_first_receipt(self):
        busy = account(12, self.queues, self.waiting, [], 8)
        done = account(12, self.queues, {0x23: 9}, [1], 8)
        self.assertEqual((busy["queued"], busy["waiting"]), (10, 2))
        self.assertEqual((done["queued"], done["waiting"]), (10, 1))
        self.assertEqual(done["active"], busy["active"][1:])

    def test_iifp_wait(self):
        queues = [[], list(range(2, 13)), [], [], [], []]
        self.assertEqual(account(12, queues, {0x22: 1}, [], 0)["queued"], 11)

    def test_no_double_ownership_or_missing_waiter(self):
        for receipts, waiters in (([1], self.waiting), ([], {0x23: 9})):
            with self.assertRaises(ValueError):
                account(12, self.queues, waiters, receipts, 8)

    def test_wrong_order(self):
        self.queues[2] = [11, 10, 12]
        with self.assertRaises(ValueError):
            account(12, self.queues, self.waiting, [], 8)

    def test_wrong_pool_count(self):
        for count in (7, 9):
            with self.assertRaises(ValueError):
                account(12, self.queues, self.waiting, [], count)

    def test_cannot_wait_early(self):
        with self.assertRaises(ValueError):
            account(2, [[], [], [], [], [], []], {0x24: 1, 0x23: 2}, [], 1)

    def test_same_slot_needs_full_address_and_new_job(self):
        for change in (
            dict(slot=0),
            dict(raw="0x10840a0"),
            dict(frame=1),
            dict(frame=2),
            dict(ctx=self.b["ctx"]),
        ):
            with self.subTest(change=change), self.assertRaises(ValueError):
                address_reuse(self.b, dict(self.next_b, **change))


if __name__ == "__main__":
    unittest.main()
