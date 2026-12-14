"""Conservative identity checks for one prequeued pair before any slot reuse."""


def check_pair(slots, log):
    """Audit task-side matches. A match still has no independent sensor frame ID.

    The log is an ordered sequence of host observations. The set of issued
    slots is intentionally limited to one generation. Every forwarded slot
    needs its own unconsumed address-matched 0x1549 in this generation.
    """
    if len(slots) != 2:
        raise ValueError("exactly two slots required")
    for key in ("primary", "secondary"):
        addresses = [int(s[key], 16) for s in slots]
        if len(set(addresses)) != 2 or any(a <= 0 or a >= 1 << 34 for a in addresses):
            raise ValueError("ambiguous address")
    pending = None
    forwarded = set()
    issues = []
    for pos, record in enumerate(log):
        if record["action"] != "consume":
            continue

        def reject(reason):
            issues.append(dict(position=pos, reason=reason))

        if record["message"] == "0x1549":
            i = record["picked"]
            if pending is not None:
                reject("superseded_receipt")
            pending = None
            if i not in (0, 1):
                reject("unknown_selection")
            elif int(record["receipt_primary"], 16) != int(slots[i]["primary"], 16):
                reject("receipt_slot_conflict")
            elif int(record["event_secondary"], 16) != int(slots[i]["secondary"], 16):
                reject("event_slot_conflict")
            else:
                pending = i
        if "forwarded" not in record:
            continue
        item = record["forwarded"]
        slot = item["slot"]
        if slot in forwarded:
            reject("duplicate_forward")
        if slot not in (0, 1) or slot != pending:
            reject("no_matching_receipt")
        if slot in (0, 1):
            target = slots[slot]
            if int(item["base"], 16) != int(target["secondary"], 16):
                reject("wrong_or_empty_source")
            if (item["pitch"], item["span"]) != (
                target["pitch"],
                target["pitch"] * target["rows"],
            ):
                reject("wrong_or_empty_layout")
        forwarded.add(slot)
        pending = None
    return issues
