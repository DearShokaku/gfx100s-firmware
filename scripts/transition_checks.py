"""Validate fresh GFX100S timing and window commands for one startup only."""

import struct

MMIO = 0xFFF6C190


def timing(writes):
    """Decode both banks in order, including their strobes. Never use cached RAM."""
    if len(writes) != 10:
        raise ValueError("two complete timing banks required")
    banks = []
    for i in (0, 1):
        base = MMIO + 16 * i
        group = writes[5 * i : 5 * i + 5]
        if [a for a, _ in group] != [base, base + 8, base + 12, base + 4, MMIO + 32]:
            raise ValueError("unexpected timing address/order")
        s, p, q, n, strobe = (v for _, v in group)
        if (s >> 16, p >> 16, q >> 16, n >> 16, strobe) != (1 - i, 27, 27, 2, 7):
            raise ValueError("incomplete timing commit")
        banks.append(tuple(v & 65535 for v in (s, n, p, q)))
    if banks[0] != banks[1]:
        raise ValueError("timing banks disagree")
    s, n, p, q = banks[0]
    if not (0 < s <= n and p and q):
        raise ValueError("invalid intervals")
    return banks[0], s * p + (n - s) * q


def preset(block):
    """Decode 8-byte command records in wire order. Ignore the trailing word."""
    if not block or len(block) % 8:
        raise ValueError("truncated batch")
    records = []
    for tag, key, value in struct.iter_unpack(">BHB4x", block):
        if tag != 0x81:
            raise ValueError("unexpected write opcode")
        records.append((key, value))
    return records


def window(batches):
    """Include short writes in sequence, disallow stale fields and later rewrites."""
    large = [i for i, b in enumerate(batches) if len(b) == 255]
    if len(large) != 1:
        raise ValueError("one fresh full preset required")
    i = large[0]
    fields = [(k, v) for k, v in batches[i] if 6 <= k <= 9]
    if sorted(k for k, _ in fields) != [6, 7, 8, 9]:
        raise ValueError("missing or duplicate window field")
    if any(6 <= k <= 9 for batch in batches[i + 1 :] for k, _ in batch):
        raise ValueError("window rewritten after preset")
    values = dict(fields)
    return values[6] + 256 * values[7], values[8] + 256 * values[9]
