"""Byte-range checks for the GFX100S card-path RAW and ISP scratch experiment."""


def layout(offset, size, reservation, image_start, rows, pitch):
    """Return offsets relative to a common allocation, using half-open intervals."""
    if min(offset, image_start) < 0 or min(size, reservation, rows, pitch) <= 0:
        raise ValueError("Invalid RAW or ISP extent")
    end = offset + size
    raw_end = image_start + pitch * rows
    first, limit = max(offset, image_start), min(end, raw_end)
    touched = None
    if first < limit:
        touched = [(first - image_start) // pitch, (limit - 1 - image_start) // pitch]
    return dict(
        image_end=raw_end,
        scratch_offset=offset,
        scratch_end=end,
        overlapping_bytes=max(0, limit - first),
        overlapping_pitch_rows=touched,
        reservation=reservation,
        fits=not touched and max(raw_end, end) <= reservation,
        remaining=reservation - max(raw_end, end),
    )


def compact(rows):
    """Collapse sorted row indices to inclusive ranges without hiding holes."""
    ranges = []
    for row in rows:
        if ranges and row <= ranges[-1][1]:
            raise ValueError("Expected distinct ascending row indices")
        if ranges and row == ranges[-1][1] + 1:
            ranges[-1][1] = row
        else:
            ranges.append([row, row])
    return ranges
