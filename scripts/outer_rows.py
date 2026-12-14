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


def allocation(rows, scratch_bytes, *, pitch=PITCH):
    """Protect both the full input and the recorder's pitch*height extent."""
    if not HEIGHT <= rows <= OUTER or scratch_bytes <= 0 or pitch not in (PITCH, 8192):
        raise ValueError("Invalid source or scratch size")
    start = (rows - HEIGHT) * pitch + 2 * RAW_X
    end = start + HEIGHT * pitch
    aligned_end = end - pitch + 2 * ALIGNED_WIDTH
    anchor = (end + pitch - 1) // pitch
    capacity = (anchor * pitch + scratch_bytes + 4095) & ~4095
    return dict(
        image_bytes=rows * pitch,
        source_offset=start,
        nominal_end=end,
        aligned_read_end=aligned_end,
        scratch_row=anchor,
        capacity=capacity,
        tail_bytes=capacity - anchor * pitch - scratch_bytes,
    )


def project(rows, address_offset, starts, window, *, pitch=PITCH):
    """Projected outer-frame rows if two source windows share the stored origin."""
    if window != (6, 0, WIDTH, HEIGHT):
        raise ValueError("Unexpected half-pixel crop")
    if pitch not in (PITCH, 8192):
        raise ValueError("Invalid pitch")
    line, byte = divmod(address_offset, pitch)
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


def marker_words(frame, y, column):
    """Use the spare high bits in both words, retaining the first 15 frame tags."""
    if not 1 <= frame <= 63 or not 0 <= y < OUTER or not 0 <= column < 4096:
        raise ValueError("Bad frame, line or column")
    return ((frame & 15) << 12) | y, ((frame >> 4) << 12) | column


def marked(frame, y, *, pitch=PITCH):
    """Preserve column labels and identify the frame and outer row at both edges."""
    if pitch not in (PITCH, 8192):
        raise ValueError("Invalid pitch")
    row = bytearray(RAMP) + bytearray([0xA5]) * (pitch - PITCH)
    for column in (0, VIEW_X, VIEW_X + WIDTH - 2, pitch // 2 - 2):
        struct.pack_into("<2H", row, 2 * column, *marker_words(frame, y, column))
    return row


def tagged(frame, rows, *, pitch=PITCH):
    if not HEIGHT <= rows <= OUTER:
        raise ValueError("Bad stored height")
    return b"".join(marked(frame, y, pitch=pitch) for y in range(OUTER - rows, OUTER))


def compare_view(buffer, frame, source_offset, window, *, pitch=PITCH):
    """Compare the selected source bytes, including both edge tags, row by row."""
    x, y, w, h = window
    if (x, y, w, h) != (6, 0, WIDTH, HEIGHT) or source_offset < 0:
        raise ValueError("Unexpected source crop")
    start = source_offset + x
    if start + (h - 1) * pitch + 2 * w > len(buffer):
        raise ValueError("Last row outside stored frame")
    return [
        i
        for i in range(h)
        if buffer[start + i * pitch : start + i * pitch + 2 * w]
        != marked(frame, OUTER - HEIGHT + i, pitch=pitch)[2 * VIEW_X : 2 * (VIEW_X + w)]
    ]
