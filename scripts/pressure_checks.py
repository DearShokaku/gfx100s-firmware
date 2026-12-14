"""Reconcile firmware job numbers across six worker queues and active waits."""


def account(frame, queues, sleeping, finished, held):
    """This schedule retires at most A, and stops it at its first RAW return."""
    if frame < 1 or len(queues) != 6 or list(finished) not in ([], [1]):
        raise ValueError("unexpected front-end schedule")
    if any(t not in (0x22, 0x23, 0x24) for t in sleeping):
        raise ValueError("unknown waiter")
    owners = list(finished)
    for task, queue in enumerate(queues, 0x21):
        current = ([sleeping[task]] if task in sleeping else []) + list(queue)
        if any(b != a + 1 for a, b in zip(current, current[1:])):
            raise ValueError("waiter and queued jobs are out of order")
        owners.extend(current)
    if sorted(owners) != list(range(1, frame + 1)):
        raise ValueError("missing or duplicated job")
    # After the host has drained 0x25 and stopped 0x26, all prepared
    # intermediates belong to task 0x24 or to the single returned job A.
    if (
        queues[4]
        or queues[5]
        or held != len(queues[3]) + int(0x24 in sleeping) + len(finished)
    ):
        raise ValueError("intermediate ownership mismatch")
    if held > 8 or (0x23 in sleeping and held != 8):
        raise ValueError("unexpected intermediate pool limit")
    remaining = sorted(owners[len(finished) :])
    return dict(active=remaining, queued=sum(map(len, queues)), waiting=len(sleeping))


def address_reuse(previous, current):
    if previous["slot"] != current["slot"] or int(previous["raw"], 16) != int(
        current["raw"], 16
    ):
        raise ValueError("not the same RAW slot")
    if previous["ctx"] == current["ctx"] or previous["frame"] >= current["frame"]:
        raise ValueError("no distinct next job")
    return current["frame"] - previous["frame"]
