"""Check a window read and a RAW write trace without inferring sensor timing."""

import struct


def window_sample(records):
    """Read in key order, requiring four completed reads in one observation interval.

    An interval labels the host observation points. It cannot make the reads
    atomic or identify a physical exposure.
    """
    if [key for key, _, _, _ in records] != [6, 7, 8, 9]:
        raise ValueError("one ordered response per window key required")
    if any(rc != 0 for _, _, rc, _ in records):
        raise ValueError("read transaction failed")
    if len({interval for _, _, _, interval in records}) != 1:
        raise ValueError("window sample straddles an observed boundary")
    return struct.unpack("<HH", bytes(value for _, value, _, _ in records))


def last_line(frame):
    """Locate the nominal secondary-plane row, excluding pitch padding."""
    base = int(frame["secondary"], 16)
    rows = frame["rows"]
    pitch = frame["pitch"]
    length = 2 * frame["width"]  # 16-bit storage for these two controls
    if not (0 < rows and 0 < length <= pitch and rows * pitch == frame["event_span"]):
        raise ValueError("inconsistent secondary geometry")
    if base < 0 or base + frame["event_span"] > 1 << 34:
        raise ValueError("invalid address pair")
    start = base + (rows - 1) * pitch
    return start, start + length


def row_evidence(frame, sensor_frame=None, completed_writes=()):
    """Check coverage using independent, frame-tagged write returns through ready.

    Each input tuple is (sensor frame ID, destination, byte count). Callers
    must have independently tied the ID to a sensor frame. A reused slot
    index or an interrupt count is insufficient. Coverage does not prove
    the content is active pixels or even that a register has latched.
    Use only one slot lifetime. Other writers in that row make it ambiguous.
    """
    lo, hi = last_line(frame)
    if int(frame["packet_primary"], 16) != int(frame["primary"], 16):
        return "address_conflict"
    if sensor_frame is None:
        return "no_sensor_frame_id"
    spans = []
    other_tag = False
    for tag, address, length in completed_writes:
        if length <= 0 or address < 0 or address + length > 1 << 34:
            raise ValueError("invalid write span")
        if address < hi and address + length > lo:
            if tag == sensor_frame:
                spans.append((address, address + length))
            else:
                other_tag = True
    if spans and other_tag:
        return "mixed_generations"
    end = lo
    for a, b in sorted(spans):
        if a > end:
            break
        end = max(b, end)
    if end >= hi:
        return "covered"
    return "incomplete" if spans else "no_matching_writes"
