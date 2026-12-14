"""Preempt imgdc on either side of lock 8 and permute three IRQs on 2.13.

One warm transition per case. Run the RTOS ring and original task loop with
no sleeping receiver. Supply IRQ status and order, not wall time or priority
arbitration. A1 has a modeled movie selection, geometry and six slots.
Immediate downstream delivery stops before conversion. No DMA is simulated.
"""

import argparse
from itertools import permutations
import json
from pathlib import Path

from join_mailbox import Mailbox, MASK
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile

CUTS = (0x024B7268, 0x024D38D8, 0x024D3908, 0x024D8528)
SOURCES = {0x61: 0x1549, 0x6A: 0x1548, 0x66: 0x153F}


def interrupt_task(fw, mode, cut, second):
    j = Mailbox(fw, mode)
    j.irq(0x61, 1)
    assert not j.pending()
    j.irq(0x61, 2)
    assert j.take(cut, second) == 0x1549
    protected = cut >= 0x024D3908
    first = j.trace[-1]
    assert first["interruption"]["owner"] == (16 if protected else 0)
    assert first["primary"] == j.slots[0]["primary"]
    assert j.posts[0][3] == j.posts[1][3]  # recycled block, task's own copy retained
    picked = int(not protected)
    assert first["picked"] == picked
    assert first["slots"][0] == ((4, 16, 0) if protected else (0, 0, 0))
    j.drain()
    j.irq(0x66)
    j.irq(0x6A)
    j.drain()
    output = j.result()
    assert output["selected"] == ([picked, 1] if second == 3 else [picked])
    slot = 1 if second == 3 else picked
    assert output["forwarded"] == [slot]
    assert j.recorder[0]["base"] == j.slots[slot]["secondary"]
    if protected and second == 3:
        # A was claimed but its notification was superseded before the join.
        assert state(j.m, 0) == (4, 16, 0)
    return dict(cut=hex(cut), second=second, **output)


def order_test(fw, mode, order, batch):
    j = Mailbox(fw, mode)
    for irq in order:
        j.irq(irq, 3 if irq == 0x61 else None)
        if not batch:
            j.drain()
    j.drain()
    output = j.result()
    assert j.consumed == [SOURCES[x] for x in order]
    assert output["selected"] == [0]
    if order[0] == 0x66 and batch:
        expected = "empty"
        assert output["forwarded"] == [0] and j.recorder[0]["base"] == "0x0"
        assert ("0x24d8894", 3) in j.mask_writes
    elif order.index(0x66) < order.index(0x61) and not batch:
        expected = "no_handoff"
        assert not j.recorder
    else:
        expected = "matched"
        assert (
            output["forwarded"] == [0]
            and j.recorder[0]["base"] == j.slots[0]["secondary"]
        )
    assert j.m.get(MASK, "B") == (0 if expected == "matched" else 3,)
    return dict(
        irq_order=list(map(hex, order)), batch=batch, outcome=expected, **output
    )


def replay(fw):
    return dict(
        scope=__doc__,
        cuts=[
            interrupt_task(fw, mode, pc, status)
            for mode in (0x5E, 0xA1)
            for pc in CUTS
            for status in (4, 3)
        ],
        orders=[
            order_test(fw, mode, order, batch)
            for mode in (0x5E, 0xA1)
            for order in permutations(SOURCES)
            for batch in (False, True)
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
