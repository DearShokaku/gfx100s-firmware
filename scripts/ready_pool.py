"""Conservative byte budgets for the two route-3 regions in the A1 movie probe."""

PITCH = 8192
WORK = 0x92940
PREFIX = 66 * PITCH + 128
STARTS = (0xBAF9C000, 0x101000000)
BANK = 5 * 19783680


def layout(rows, prefix, pitch=PITCH):
    """Cover the full descriptor extent, including the 16-column address bias."""
    if (
        rows not in (2912, 2940, 2956)
        or prefix not in (0, PREFIX)
        or pitch not in (7936, PITCH)
    ):
        raise ValueError("Unknown input layout")
    end = prefix + rows * pitch + 32
    anchor = (end + pitch - 1) // pitch
    used = anchor * pitch + WORK
    capacity = (used + 4095) & ~4095
    count, spare = divmod(BANK, capacity)
    regions = [
        (start + i * capacity, capacity) for i in range(count) for start in STARTS
    ]
    for i, (a, n) in enumerate(regions):
        b = STARTS[i % 2]
        assert b <= a < a + n <= b + BANK
    return dict(
        rows=rows,
        pitch=pitch,
        prefix=prefix,
        nominal_end=end,
        scratch_row=anchor,
        tail=capacity - used,
        slot_bytes=capacity,
        count=len(regions),
        unassigned_per_bank=spare,
        regions=regions,
    )


def split_address(address):
    if not 0 <= address < 1 << 34:
        raise ValueError("Address is outside the modeled register pair")
    return address & 0xFFFFFFFF, address >> 32


def pitch_drift(height, num_cols, pitch):
    """Compare packed column count against the extent of strided rows."""
    if height <= 0 or not 0 < num_cols * 2 <= pitch:
        raise ValueError("Invalid extent")
    return dict(
        extra_per_row=pitch - num_cols * 2,
        last_row_delta=(height - 1) * (pitch - num_cols * 2),
        span_delta=height * (pitch - num_cols * 2),
    )
