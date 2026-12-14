"""Independent checks for the full-height route-3 movie experiment."""

import struct

from ready_pool import PITCH, PREFIX, WORK
from outer_rows import HEIGHT, WIDTH, RAW_WIDTH, RAW_X, OUTER, VIEW_X


def make_geometry(template, row, scratch_row, *, stored_rows=OUTER):
    """Project the static middle/work rectangles onto the rows stored in the slot."""
    if len(template) != 0x120 or struct.unpack_from("<I", template)[0] != 4:
        raise ValueError("Expected the 2.13 class-4 template")
    w, h = struct.unpack_from("<2H", row)
    x, y, rw, rh, x0, y0, w0, h0 = struct.unpack_from("<8H", row, 0x14)
    if (w, h, x, y, rw, rh, x0, y0, w0, h0) != (
        3968,
        OUTER,
        RAW_X,
        44,
        RAW_WIDTH,
        HEIGHT,
        VIEW_X,
        44,
        WIDTH,
        HEIGHT,
    ):
        raise ValueError("Unexpected row 30")
    if stored_rows not in (HEIGHT, OUTER):
        raise ValueError("Unknown stored rectangle")
    if scratch_row * PITCH < PREFIX + stored_rows * PITCH + 2 * x:
        raise ValueError("Workspace intersects the descriptor")
    geom = bytearray(template)
    struct.pack_into("<I", geom, 0, 3)

    def stage(k, width, height, left, top):
        struct.pack_into(
            "<6I",
            geom,
            16 + 24 * k,
            width,
            height,
            left,
            width - w0 - left,
            top,
            height - h0 - top,
        )

    stage(0, w0, h0, 0, 0)
    for k in (1, 2, 4):
        stage(k, rw, rh, x0 - x, y0 - y)
    # Translate the outer y coordinate to the first row actually stored.
    stage(3, w, stored_rows, x0, stored_rows - h0)
    stage(5, PITCH // 2, scratch_row, x0, stored_rows - h0)
    return bytes(geom)


def inspect_descriptor(desc, plan, slot):
    """Verify both the CPU view and the 34-bit device view before mapping."""
    if len(desc) != 48 or not 0 <= slot < plan["count"]:
        raise ValueError("Invalid incoming slot")
    region, cpu, src, base, span, pitch, active, rows, flags, _ = struct.unpack(
        "<IIQQ6I", desc
    )
    expected, capacity = plan["regions"][slot]
    expected_cpu = expected if expected < 2**32 else 0xD3000000 + expected - 0x101000000
    if (region, cpu, base) != (1 + slot % 2, expected_cpu, expected):
        raise ValueError("Slot and allocation disagree")
    if (span, pitch, active, rows, flags) != (
        PITCH * HEIGHT,
        PITCH,
        2 * RAW_WIDTH,
        HEIGHT,
        0x20001,
    ):
        raise ValueError("Unexpected RAW extent")
    if (
        plan["rows"] not in (HEIGHT, OUTER)
        or plan["prefix"] != PREFIX
        or plan["pitch"] != pitch
    ):
        raise ValueError("Unexpected stored layout")
    if src != base + PREFIX + (plan["rows"] - HEIGHT) * pitch + RAW_X * 2:
        raise ValueError("Unexpected source origin")
    scratch = plan["scratch_row"] * pitch
    if not (src + span <= base + scratch and scratch + WORK <= capacity):
        raise ValueError("Workspace overlap")
    return cpu, base, src, scratch


def coverage(starts, src):
    """Verify both programmed source ranges independently of marker contents."""
    cursor = 0
    for s in starts:
        if (int(s["source"], 16), s["pitch"], s["x"], s["width"], s["y"]) != (
            src,
            PITCH,
            0,
            3888,
            cursor,
        ):
            raise ValueError("Noncontiguous ISP input")
        n = s["height"]
        if n <= 0 or n % 4:
            raise ValueError("Invalid ISP split height")
        cursor += n
    if len(starts) != 2 or cursor != HEIGHT:
        raise ValueError("Incomplete or oversized frame")
    return src + (cursor - 1) * PITCH + 2 * (VIEW_X - RAW_X)


def ldf_control(profile, split):
    """Model only the dimension fields. No optical calibration is inferred."""
    if len(split) != 2 or split[0] != split[1] or sum(split) != HEIGHT:
        raise ValueError("Need two equal halves for this comparison")
    ref = struct.unpack_from("<8H", profile, 0x15B85 + 2 * 19 + 2)
    if ref != (940, 1650, 1952, 1112, 1952, 1960, 1112, 1112):
        raise ValueError("Unexpected class-4 LDF parameters")
    h = split[0]
    return (ref[0], 0x1C0000 // h, ref[2], h, ref[4], ref[5], h, h)
