"""Independent invariants for a split ISP submission and its RAW slot return."""

import struct

from ready_pool import PITCH, PREFIX


def verify_source(mode, event, descriptor, starts):
    """Use actual start rectangles, not the nominal descriptor height."""
    if mode not in (0x5E, 0xA1) or len(descriptor) != 48 or len(starts) != 2:
        raise ValueError("expected two starts and one mode-specific descriptor")
    stock = mode == 0x5E
    region, cpu, src, bus, span, pitch, width, rows, flags, _ = struct.unpack(
        "<IIQQ6I", descriptor
    )
    address = int(event["base"], 16)
    if (
        bus + PREFIX != address
        or not 0 < address < 1 << 34
        or src != address + (0 if stock else 32)
    ):
        raise ValueError("RAW event and ISP source disagree")
    alias = bus if bus < 1 << 32 else 0xD3000000 + bus - 0x101000000
    if region != 1 + int(bus >= 1 << 32) or cpu != alias:
        raise ValueError("CPU alias mismatch")
    if (pitch, width, rows, flags) != (
        PITCH,
        7774,
        2208 if stock else 2912,
        0x20001,
    ) or span != pitch * rows:
        raise ValueError("descriptor layout mismatch")
    count = 2204 if stock else 2912
    if (event["pitch"], event["span"]) != (pitch, count * pitch):
        raise ValueError("unexpected event extent")
    y = 0
    for item, expected in zip(starts, (1112, 1092) if stock else (1456, 1456)):
        if (
            int(item["source"], 16),
            item["pitch"],
            item["x"],
            item["y"],
            item["width"],
            item["height"],
        ) != (src, pitch, 0, y, 3888, expected):
            raise ValueError("invalid segment")
        y += expected
    end = src + (y - 1) * pitch + 2 * 3888
    if y != count or end > address + event["span"]:
        raise ValueError("ISP request exceeds event")
    return dict(
        rows=y,
        descriptor_rows=rows,
        first=hex(src),
        last_y=y - 1,
        last_line=hex(end - 2 * 3888),
        end_exclusive=hex(end),
        tail=address + event["span"] - end,
    )


def check_handoff(slot, posts, consumed):
    """Compare the worker send with the actual capture FIFO read by position."""
    if (
        len(posts) != 2
        or posts != consumed
        or posts.count(0x158F) != 1
        or posts.count(0x1549) != 1
    ):
        raise ValueError("missing, duplicate or reordered messages")
    if slot < 0:
        raise ValueError("invalid slot")
    return dict(slot=slot, return_first=posts.index(0x158F) < posts.index(0x1549))
