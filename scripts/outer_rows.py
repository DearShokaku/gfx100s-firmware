"""Check an A1 image projection independently of Unicorn or the firmware."""

import struct

PITCH = 7936
HEIGHT = 2912
WIDTH = 3882
OUTER = 2956
# The 58-byte geometry record's two static rectangles. The horizontal
# coordinates are hypotheses for memory, not a decoded EXZM mapping.
RAW_X = 16
VIEW_X = 19
RAW_WIDTH = 3887
ALIGNED_WIDTH = 3888
RAMP = struct.pack("<3968H", *range(3968))


def allocation(rows, scratch_bytes):
    """Protect both the full input and the recorder's pitch*height extent."""
    if not HEIGHT <= rows <= OUTER or scratch_bytes <= 0:
        raise ValueError("Invalid source or scratch size")
    start = (rows - HEIGHT) * PITCH + 2 * RAW_X
    end = start + HEIGHT * PITCH
    aligned_end = end - PITCH + 2 * ALIGNED_WIDTH
    anchor = (end + PITCH - 1) // PITCH
    capacity = (anchor * PITCH + scratch_bytes + 4095) & ~4095
    return dict(
        image_bytes=rows * PITCH,
        source_offset=start,
        nominal_end=end,
        aligned_read_end=aligned_end,
        scratch_row=anchor,
        capacity=capacity,
        tail_bytes=capacity - anchor * PITCH - scratch_bytes,
    )


def project(rows, address_offset, starts, window):
    """Projected outer-frame rows if two source windows share the stored origin."""
    if window != (6, 0, WIDTH, HEIGHT):
        raise ValueError("Unexpected half-pixel crop")
    line, byte = divmod(address_offset, PITCH)
    if byte != 2 * RAW_X or not HEIGHT <= rows <= OUTER:
        raise ValueError("Bad source origin")
    cursor = rows - HEIGHT
    intervals = []
    for y, height in starts:
        if height <= 0 or y < 0 or line + y != cursor or cursor + height > rows:
            raise ValueError("Missing, overlapping or displaced rows")
        intervals.append((OUTER - rows + cursor, OUTER - rows + cursor + height - 1))
        cursor += height
    if cursor != rows:
        raise ValueError("Truncated input")
    return intervals


def marked(frame, y):
    """Preserve column labels and identify the frame and outer row at both edges."""
    if not 1 <= frame <= 3 or not 0 <= y < OUTER:
        raise ValueError("Bad frame or line")
    row = bytearray(RAMP)
    for column in (0, VIEW_X, VIEW_X + WIDTH - 2, PITCH // 2 - 2):
        struct.pack_into("<2H", row, 2 * column, (frame << 12) | y, column)
    return row


def tagged(frame, rows):
    if not HEIGHT <= rows <= OUTER:
        raise ValueError("Bad stored height")
    return b"".join(marked(frame, y) for y in range(OUTER - rows, OUTER))


def compare_view(buffer, frame, source_offset, window):
    """Compare the selected source bytes, including both edge tags, row by row."""
    x, y, w, h = window
    if (x, y, w, h) != (6, 0, WIDTH, HEIGHT) or source_offset < 0:
        raise ValueError("Unexpected source crop")
    start = source_offset + x
    if start + (h - 1) * PITCH + 2 * w > len(buffer):
        raise ValueError("Last row outside stored frame")
    return [
        i
        for i in range(h)
        if buffer[start + i * PITCH : start + i * PITCH + 2 * w]
        != marked(frame, OUTER - HEIGHT + i)[2 * VIEW_X : 2 * (VIEW_X + w)]
    ]
