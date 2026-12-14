"""Test requeue checks without camera firmware."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from join_checks import audit_requeue  # noqa: E402


def deliver(i=0):
    return dict(
        op="consume",
        message="0x153f",
        forwarded=dict(slot=i, base="0xbb020080", pitch=8192, span=8192 * 2912),
    )


def release(i=0):
    return dict(op="consume", message="0x158f", released_slot=i)


class RotationTests(unittest.TestCase):
    def test_matching(self):
        self.assertEqual(
            audit_requeue([deliver(), release()], 0, (0, 0, 0))["flags"], []
        )

    def test_duplicate_balanced(self):
        self.assertEqual(
            audit_requeue([deliver(), deliver(), release(), release()], 0, (0, 0, 0))[
                "flags"
            ],
            ["duplicate_delivery"],
        )

    def test_free_with_reference(self):
        check = audit_requeue([deliver(), deliver(), release()], 0, (0, 0, 1))
        self.assertEqual(check["outstanding"], 1)
        self.assertIn("free_with_reference", check["flags"])

    def test_other_slot(self):
        check = audit_requeue([deliver(), deliver(1), release(1)], 0, (4, 16, 1))
        self.assertEqual(check["returns"], 0)
        self.assertEqual(
            check["flags"],
            [
                "outstanding_delivery",
                "nonzero_state",
                "owner_present",
                "reference_present",
            ],
        )

    def test_release_queued_only(self):
        check = audit_requeue([deliver(), dict(op="release", slot=0)], 0, (0, 0, 0))
        self.assertIn("reference_mismatch", check["flags"])
        self.assertEqual(check["outstanding"], 1)

    def test_stale_return(self):
        self.assertIn(
            "unmatched_return",
            audit_requeue([release(), deliver()], 0, (0, 0, 0))["flags"],
        )

    def test_empty_event(self):
        item = deliver()
        item["forwarded"]["base"] = "0x0"
        self.assertIn(
            "empty_event", audit_requeue([item, release()], 0, (0, 0, 0))["flags"]
        )

    def test_missing_delivery(self):
        self.assertIn("missing_delivery", audit_requeue([], 0, (0, 0, 0))["flags"])
        with self.assertRaises(ValueError):
            audit_requeue([], 0, ())


if __name__ == "__main__":
    unittest.main()
