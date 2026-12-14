"""Check the recorded YC pool timeline without Unicorn or a DAT."""


def verify(events, regions):
    """Use task receipts and the allocator's 1-based slot and physical address."""
    if not regions or len(set(regions)) != len(regions):
        raise ValueError("Invalid YC pool")
    live, pending, finished = {}, {}, []
    waiting = None
    retry = None
    peak = 0
    for event, frame, slot, address in events:
        if event == "wait":
            if len(live) != len(regions) or waiting is not None or retry:
                raise ValueError("Unexpected wait")
            waiting = frame
            continue
        if not 1 <= slot <= len(regions) or regions[slot - 1] != address:
            raise ValueError("Unknown surface")
        if event == "submit":
            if slot in live or frame in pending or frame in finished:
                raise ValueError("Reused live slot or repeated frame")
            if waiting is not None:
                if retry != (frame, slot) or waiting != frame:
                    raise ValueError("Wrong waiter or reacquired slot")
                waiting = retry = None
            live[slot] = frame
            pending[frame] = {
                "thumbnail" if frame == 1 else "skip",
                "display",
                "encode",
            }
            peak = max(peak, len(live))
        elif live.get(slot) != frame:
            raise ValueError("Stale owner")
        elif event == "release":
            if pending.pop(frame):
                raise ValueError("Incomplete consumer set")
            if waiting is not None:
                if retry:
                    raise ValueError("Expected one release during this controlled wait")
                retry = (waiting, slot)
            del live[slot]
            finished.append(frame)
        elif event in pending[frame]:
            pending[frame].remove(event)
        else:
            raise ValueError("Unexpected or duplicate completion")
    if live or waiting is not None or not finished:
        raise ValueError("Unfinished trace")
    return peak, finished
