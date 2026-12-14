"""Check proposed first-slot ordering without a firmware image."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from order_checks import first_slot  # noqa: E402

CACHE = "cache_0xa1"
FULL = "preset_83_2912"
OLD = "preset_83_972"
SLOT = ["ccd_request", "success_1", "success_2", "1549_ready"]


class OrderTests(unittest.TestCase):
    def test_stock_window_has_2208_rows(self):
        for n in (2208, 2204, 2176, 2160, 2912):
            events = ["cache_0x5e", f"preset_1143_{n}", *SLOT]
            result = first_slot(0x5E, events)
            self.assertEqual(result["order"] == "before_request", n == 2208)

    def test_consume_after_cache(self):
        events = ["post_1630", CACHE, "post_162e", CACHE, "receive_1630", FULL, *SLOT]
        self.assertEqual(
            first_slot(0xA1, events), dict(order="before_request", resent_972=False)
        )

    def test_ready_without_window(self):
        events = [CACHE, "post_1630", "rows_2912", *SLOT]
        self.assertEqual(first_slot(0xA1, events)["order"], "no_window")

    def test_recovery_preserves_evidence_of_old_window(self):
        for tail, order in (([], "stale_or_wrong"), ([FULL], "before_request")):
            events = [OLD, CACHE, "receive_162e", *tail, *SLOT]
            self.assertEqual(
                first_slot(0xA1, events), dict(order=order, resent_972=True)
            )

    def test_wrong_start_later_rewrite_or_early_target(self):
        for part in ([CACHE, "preset_84_2912"], [CACHE, FULL, OLD], [FULL, CACHE]):
            self.assertEqual(first_slot(0xA1, part + SLOT)["order"], "stale_or_wrong")

    def test_late_submissions(self):
        for n, name in enumerate(
            (
                "after_request",
                "after_first_success",
                "after_second_success",
                "after_ready",
            ),
            1,
        ):
            self.assertEqual(
                first_slot(0xA1, [CACHE, *SLOT[:n], FULL, *SLOT[n:]])["order"], name
            )

    def test_mode_only(self):
        self.assertEqual(first_slot(0xA1, [CACHE, FULL])["order"], "no_request")

    def test_conflicting_or_partial_trace(self):
        for events in (
            SLOT,
            [CACHE, "cache_0x7e", *SLOT],
            [CACHE, *SLOT[:-1]],
            [CACHE, *SLOT, *SLOT],
            [CACHE, *reversed(SLOT)],
        ):
            with self.assertRaises(ValueError):
                first_slot(0xA1, events)
