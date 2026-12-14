"""Independent expectations for GFX100S 2.13 movie rule and scaler probes."""

WILD = 0x7FFFFFFE


def select_rate(rows, fields):
    """First row with matching selectors and a non-skip cell, zero-based indices."""
    if len(fields) != 6 or fields[-1] not in range(6):
        raise ValueError("Expected five selectors and a zero-based rate in 0..5")
    *selectors, rate = fields
    for i, row in enumerate(rows):
        value = row[5 + rate]
        if value != WILD and all(s in (WILD, v) for s, v in zip(row[:5], selectors)):
            return i, value
    return None, rate


def limits(window, bounds):
    x, y, w, h = window
    if min(x, y) < 0 or min(w, h, *bounds) <= 0:
        raise ValueError("Nonnegative offsets and positive dimensions required")
    required = [w + (x + 1) // 2, h + (y + 1) // 2]
    return required, all(a <= b for a, b in zip(required, bounds))


def step_q12(src, dst):
    if not 1 < dst <= src < 2 * dst - 1:
        raise ValueError("Only the tested single-stage reduction range is modeled")
    return (src - 1) * 4096 // (dst - 1)
