"""Audit one RAW slot generation up to (but excluding) its next address request."""


def audit_requeue(trace, slot, before):
    """Match actual deliveries and returns for one slot in a single rotation.

    The caller cuts the log at the address write. This checks task side
    bookkeeping only, not the last device read or sensor frame identity.
    """
    if slot < 0 or len(before) != 3:
        raise ValueError("missing slot snapshot")
    state, owners, refs = before
    sent = returned = 0
    flags = []
    for row in trace:
        if row["op"] != "consume":
            continue
        event = row.get("forwarded")
        if event and event["slot"] == slot:
            if not int(event["base"], 16) or not event["pitch"] or not event["span"]:
                flags.append("empty_event")
            sent += 1
        if row["message"] == "0x158f" and row["released_slot"] == slot:
            returned += 1
            if returned > sent:
                flags.append("unmatched_return")
    if sent == 0:
        flags.append("missing_delivery")
    elif sent > 1:
        flags.append("duplicate_delivery")
    outstanding = sent - returned
    if outstanding > 0:
        flags.append("outstanding_delivery")
    if refs != outstanding:
        flags.append("reference_mismatch")
    if state:
        flags.append("nonzero_state")
    if owners:
        flags.append("owner_present")
    if refs:
        flags.append("reference_present")
        if not state and not owners:
            flags.append("free_with_reference")
    return dict(deliveries=sent, returns=returned, outstanding=outstanding, flags=flags)
