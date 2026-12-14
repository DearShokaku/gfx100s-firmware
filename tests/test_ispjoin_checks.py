"""Check source geometry and queue invariants without a camera or firmware."""

import struct
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from class_layout import inspect_descriptor, make_geometry  # noqa: E402
from ispjoin_checks import check_handoff, verify_source  # noqa: E402
from ready_pool import layout, PITCH, PREFIX  # noqa: E402


def sample(stock=False):
    if stock:
        region, cpu, src, bus = 1, 0xBAF9C000, 0xBB020080, 0xBAF9C000
        rows, used, split = 2208, 2204, 1112
    else:
        region, cpu, src, bus = 2, 0xD3000000, 0x1010840A0, 0x101000000
        rows, used, split = 2912, 2912, 1456
    descriptor = bytearray(
        struct.pack(
            "<IIQQ6I",
            region,
            cpu,
            src,
            bus,
            rows * PITCH,
            PITCH,
            7774,
            rows,
            0x20001,
            0,
        )
    )
    event = dict(base=hex(bus + PREFIX), pitch=PITCH, span=used * PITCH)
    starts = [
        dict(source=hex(src), pitch=PITCH, x=0, y=y, width=3888, height=h)
        for y, h in ((0, split), (split, used - split))
    ]
    return event, descriptor, starts


class SplitSource(unittest.TestCase):
    def test_stock_end_is_four_rows_shorter_than_descriptor(self):
        v = verify_source(0x5E, *sample(True))
        self.assertEqual(
            (v["descriptor_rows"], v["rows"], v["last_y"]), (2208, 2204, 2203)
        )
        self.assertEqual((v["last_line"], v["tail"]), ("0xbc156080", 416))

    def test_high_bank_and_workspace(self):
        event, desc, starts = sample()
        v = verify_source(0xA1, event, desc, starts)
        self.assertEqual(
            (v["rows"], v["last_y"], v["last_line"], v["tail"]),
            (2912, 2911, "0x1027420a0", 384),
        )
        self.assertEqual(
            inspect_descriptor(desc, layout(2912, PREFIX), 1),
            (0xD3000000, 0x101000000, 0x1010840A0, 2979 * PITCH),
        )
        with self.assertRaises(ValueError):
            inspect_descriptor(desc, layout(2956, PREFIX), 1)

    def test_address_width_origin_and_alias(self):
        for offset, value in (
            (4, 0x01000000),
            (12, 0),
            (20, 0),
            (8, 0x010840A0 + 44 * PITCH),
        ):
            with self.subTest(offset=offset):
                event, desc, starts = sample()
                struct.pack_into("<I", desc, offset, value)
                with self.assertRaises(ValueError):
                    verify_source(0xA1, event, desc, starts)

    def test_short_event(self):
        event, desc, starts = sample()
        event["span"] -= PITCH
        with self.assertRaises(ValueError):
            verify_source(0xA1, event, desc, starts)

    def test_bad_second_start(self):
        for change in (
            dict(y=1455),
            dict(width=3882),
            dict(pitch=7936),
            dict(source="0xbb0200a0"),
            dict(height=1455),
        ):
            with self.subTest(change=change):
                event, desc, starts = sample()
                starts[1].update(change)
                with self.assertRaises(ValueError):
                    verify_source(0xA1, event, desc, starts)

    def test_2912_stored_rows_start_at_y_zero(self):
        template = struct.pack("<I", 4) + bytes(284)
        row = bytearray(58)
        struct.pack_into("<2H", row, 0, 3968, 2956)
        struct.pack_into("<8H", row, 20, 16, 44, 3887, 2912, 19, 44, 3882, 2912)
        geom = make_geometry(template, row, 2979, stored_rows=2912)
        self.assertEqual(
            struct.unpack_from("<6I", geom, 16 + 24 * 3), (3968, 2912, 19, 67, 0, 0)
        )
        for rows, scratch in [(2912, 2978), (2940, 3023)]:
            with self.assertRaises(ValueError):
                make_geometry(template, row, scratch, stored_rows=rows)


class Handoff(unittest.TestCase):
    def test_both_fifo_orders(self):
        for seq in ([0x158F, 0x1549], [0x1549, 0x158F]):
            self.assertEqual(
                check_handoff(0, seq, list(seq)),
                dict(slot=0, return_first=seq[0] == 0x158F),
            )
            with self.assertRaises(ValueError):
                check_handoff(0, seq, seq[::-1])

    def test_unmatched_pair(self):
        for seq in ([0x158F], [0x158F, 0x158F], [0x1549, 0x158F, 0x1540]):
            with self.assertRaises(ValueError):
                check_handoff(0, seq, seq)
        with self.assertRaises(ValueError):
            check_handoff(-1, [0x158F, 0x1549], [0x158F, 0x1549])
