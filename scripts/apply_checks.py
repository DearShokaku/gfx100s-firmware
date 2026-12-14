"""Interpret one synchronous 255-command transfer on GFX100S firmware 2.13."""

from order_checks import TARGETS


def classify_transfer(writes, polls, result, cleanup):
    """Use actual port traffic and replies, not the wrapper return code alone.

    Ports are offsets from 0xFFF6C200. Polls include the initial busy test.
    Returning idle only describes bit 0 of the command interface.
    """
    if not polls or any(v not in (0, 1) for v in polls):
        raise ValueError("missing or invalid bit samples")
    if polls[0]:
        if writes or len(polls) != 1 or result != 0x81:
            raise ValueError("unexpected activity after initial busy")
        return "rejected_busy"
    expected = [
        (8, 0x104FF),
        (28, 0),
        (12, 0),
        (16, 0x028F2940),
        (20, 0),
        (24, 8),
        (4, 1),
    ]
    if writes[: len(expected)] != expected:
        raise ValueError("missing or out-of-order descriptor/start")
    count = 0
    for sample in polls[1:]:
        if count == 10:
            raise ValueError("extra samples after transfer")
        count = 0 if sample else count + 1
    if count < 10:
        if result is not None or cleanup is not None or len(writes) != len(expected):
            raise ValueError("premature return")
        return "pending"
    if result != 0 or cleanup != 0 or writes[len(expected) :] != [(0, 0)]:
        raise ValueError("missing successful teardown")
    return "idle_after_start"


def compare_window(mode, reads):
    """Compare the four key replies, one observation per key in a single probe."""
    fields = [(k, v) for k, v in reads if 6 <= k <= 9]
    if not fields:
        return "unobserved"
    if sorted(k for k, _ in fields) != [6, 7, 8, 9] or any(
        not 0 <= v <= 255 for _, v in fields
    ):
        raise ValueError("incomplete or ambiguous window probe")
    values = dict(fields)
    actual = values[6] + 256 * values[7], values[8] + 256 * values[9]
    return "match" if actual == TARGETS[mode] else "mismatch"
