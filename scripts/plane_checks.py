"""Correlate a 2.13 movie slot with its 0x1549 payload and event prefix."""

import struct


def event_plane(index, slot, receipt, event):
    """Identify the declared 16-bit plane. No exposure or pixel inference."""
    if len(slot) < 48 or len(receipt) != 24 or len(event) < 32:
        raise ValueError("invalid slot, 0x1549 or event length")
    primary = struct.unpack_from("<Q4I", slot)
    secondary = struct.unpack_from("<Q4I", slot, 24)
    if struct.unpack_from("<QII", receipt) != primary[:3]:
        raise ValueError("0x1549 does not match primary address and dimensions")
    selected, address, top, bottom, pitch, span = struct.unpack_from(
        "<I4xQHH4xII", event
    )
    if index != selected:
        raise ValueError("wrong slot index")
    matches = [
        (name, desc)
        for name, desc in (("primary", primary), ("secondary", secondary))
        if address and address == desc[0]
    ]
    if len(matches) != 1:
        raise ValueError("ambiguous or unmatched plane address")
    name, (_, height, width, rows, columns) = matches[0]
    if not (
        0 < height <= rows
        and 0 < width <= columns
        and pitch == 2 * columns
        and span == rows * pitch
        and address + span <= 1 << 34
    ):
        raise ValueError("invalid plane geometry or span")
    return dict(plane=name, allocated_rows=rows, split_minus_rows=top + bottom - rows)
