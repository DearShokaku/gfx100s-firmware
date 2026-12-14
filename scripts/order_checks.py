"""Classify a single deferred movie start using observed firmware writes."""

TARGETS = {0x5E: (1143, 2208), 0xA1: (83, 2912)}
SLOT_EVENTS = ("ccd_request", "success_1", "success_2", "1549_ready")


def first_slot(mode, events):
    """Classify the last window relative to the cache and first CCDIF request.

    'before_request' establishes submission order only. A descriptor height,
    a posted message and a ready notification are not window data.
    """
    target = "preset_%d_%d" % TARGETS[mode]
    cache = f"cache_{mode:#x}"
    writes = [i for i, e in enumerate(events) if e.startswith("cache_")]
    if not writes or any(events[i] != cache for i in writes):
        raise ValueError("missing or conflicting mode cache")
    stages = [e for e in events if e in SLOT_EVENTS]
    if stages and tuple(stages) != SLOT_EVENTS:
        raise ValueError("incomplete, duplicate or unordered first slot")
    windows = [i for i, e in enumerate(events) if e.startswith("preset_")]
    stale = "preset_83_972" in events
    if not stages:
        order = "no_request"
    elif not windows:
        order = "no_window"
    else:
        i = windows[-1]
        if events[i] != target or i < writes[0]:
            order = "stale_or_wrong"
        elif i < events.index("ccd_request"):
            order = "before_request"
        elif i < events.index("success_1"):
            order = "after_request"
        elif i < events.index("success_2"):
            order = "after_first_success"
        elif i < events.index("1549_ready"):
            order = "after_second_success"
        else:
            order = "after_ready"
    return dict(order=order, resent_972=stale)
