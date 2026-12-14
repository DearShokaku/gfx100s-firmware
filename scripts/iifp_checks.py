"""Small host-side checks for the IIFP statistics and the split ISP tables."""

import struct

RING = 0x034F2CE0
STRIDE = 0x2570
FIELDS = 8 * 12 * 6


def group_address(index):
    if not 0 <= index < 8:
        raise ValueError("invalid statistics index")
    return RING + index * STRIDE


def uniform_inputs(green, zaf, count):
    """Pack two 30-bit planes and one count plane. No image pixels here."""
    if not 0 <= count < 1 << 16:
        raise ValueError("invalid pixel count")
    parts = []
    for offset, value in ((0xFE0, green), (0x1860, zaf)):
        if not 0 <= value < 1 << 30:
            raise ValueError("invalid statistic")
        # Sixteen samples fit exactly into fifteen 32-bit words.
        block = sum(value << (30 * i) for i in range(16))
        parts.append((offset, block.to_bytes(60, "little") * (FIELDS // 16)))
    parts.append((0x20E0, struct.pack("<H", count) * FIELDS))
    return parts


def split_tables(work, raw, pitch, height):
    if not 0 < raw < 1 << 34 or pitch != 8192 or height != 2912:
        raise ValueError("unexpected A1 RAW window")
    if work < raw + pitch * height or work % pitch:
        raise ValueError("scratch overlaps the RAW span or is misaligned")
    return (work + 0xEC00, work + 0x50AA0)


def difference(before, after):
    """Compare equal-length samples at one table address, byte for byte."""
    if len(before) != len(after) or not before:
        raise ValueError("missing or unequal table snapshots")
    changes = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
    return dict(
        bytes_changed=len(changes),
        first=changes[0] if changes else None,
        last=changes[-1] if changes else None,
    )


def classify(events):
    """All conclusions concern host-selected ordering and guest CPU accesses."""

    def at(name):
        if events.count(name) != 1:
            raise ValueError("event missing or duplicated: " + name)
        return events.index(name)

    if not (at("A_isp_1") < at("A_isp_2") < at("A_irq_2") < at("A_return")):
        raise ValueError("invalid ISP completion order")
    if not (at("requeue") < at("deliver") < at("ready_for_23")):
        raise ValueError("invalid A-prime handoff")
    if "submit" in events and not at("deliver") < at("submit") < at("ready_for_23"):
        raise ValueError("invalid A-prime submission")
    if "table_write" in events and not at("ready_for_23") < at("table_write"):
        raise ValueError("invalid second-table write")
    return {
        key: (at(key) < at("A_irq_2") if key in events else None)
        for key in ("requeue", "deliver", "submit", "table_write")
    }
