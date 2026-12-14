"""Controlled 2.13 comparison of movie and alternate 0x1549 receivers.

Supply one two-slot setup per IRQ sequence. Use the same posted receipt for
three other dispatch-table entries, restoring their local context between
trials. Supply a nonzero callback and stop before calling it. These entries
are not on the ordinary movie schedule. Status inputs, time and queue delivery
are host choices. No DMA or physical cause for the counter is assumed.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP as SP

from replay_fault_queue import TALLY
from replay_latch_slots import request
from replay_latch_window import launch, STATUS, IRQ, VECTOR
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, EVENT
from replay_transition_start import LR, R0, PC, RAM, INBOX

# Dispatch base, selector, entry, private state, stop at indirect callback.
ALTERNATES = (
    (0x028DF98C, 14, 0x024E8CA4, 0x02AB1318, 0x024E775C),
    (0x028DF98C, 27, 0x024E8C2C, 0x02AB1318, 0x024E775C),
    (0x028DFA24, 5, 0x024F09E8, 0x02AB1920, 0x024F0C94),
)
SEQUENCES = ((1, 2), (5, 2), (9, 2), (13, 2), (1, 6), (15,))


def case(fw, mode, flags):
    m = launch(fw, mode)
    u = m.cpu
    assert m.tick() == 3
    first = request(m, 0)
    request(m, 1)
    m.task = 0x4F
    assert m.get(TALLY, "2I") == (0, 0) and m.get(VECTOR) == (IRQ,)
    n = len(m.out)
    for flag in flags:
        m.put(STATUS, "I", flag)
        m.call(IRQ)
    (packet,) = m.out[n:]
    assert packet[:3] == (0x1549, 0x4F, 0x4F)
    raw = struct.unpack_from("<QII", packet[3])
    assert raw[0] == int(first["primary"], 16)
    both = m.get(TALLY, "2I")
    assert both == tuple(
        sum(bool(f & bit) for f in flags if not f & 2) for bit in (8, 4)
    )
    hits = []

    def trace(cpu, pc, size, data):
        hits.append(pc)

    for pc in (
        0x024CD4C0,
        0x024F1D20,
        0x02362DCC,
        0x024E77D0,
        0x024F0C08,
        *[row[2] for row in ALTERNATES],
    ):
        u.hook_add(uc.UC_HOOK_CODE, trace, begin=pc, end=pc)
    u.ctl_flush_tb()
    assert m.deliver(0x1549, packet[3]) == 5
    assert hits == [0x024CD4C0]
    assert m.get(B + 0x5F4, "B") == (1,) and m.get(EVENT + 8, "Q") == (
        int(first["secondary"], 16),
    )
    assert u.mem_read(INBOX + 16, 24) == packet[3]
    probes = []
    for table, index, entry, context, stop in ALTERNATES:
        original = bytes(u.mem_read(context, 0x608))
        # The saved count is zero on the first visit. On the next call
        # let the firmware use its own updated snapshot of the same count.
        m.put(context + 4, "I", RAM + 4)
        m.put(context + 0x39C, "I", 0)
        for iteration in (0, 1):
            previous = m.get(context + 0x39C)[0]
            hits.clear()
            for j, v in enumerate((table, index, 0x1549)):
                u.reg_write(R0 + j, v)
            u.reg_write(LR, RAM)
            u.reg_write(SP, RAM + 0x18000)
            u.ctl_flush_tb()
            u.emu_start(0x024B8B44, stop, count=500000)
            assert u.reg_read(PC) == stop and u.reg_read(R0 + 3) == RAM + 4
            assert hits[0] == entry and m.get(context + 0x39C) == (both[1],)
            ptr = u.reg_read(R0 + 1)
            reduced = entry != 0x024E8C2C and both[1] > previous
            assert (0x024F1D20 in hits) == (0x02362DCC in hits) == reduced
            if reduced:
                assert m.get(ptr, "QII") == (0, *m.get(DEV + 0x1E0, "II"))
            else:
                assert m.get(ptr, "QII") == raw
            assert m.get(ptr + 0x68, "B") == (int(reduced),)
            probes.append(
                dict(
                    entry=hex(entry),
                    visit=iteration,
                    previous=previous,
                    address=hex(m.get(ptr, "Q")[0]),
                    hw=m.get(ptr + 8, "II"),
                    byte_68=m.get(ptr + 0x68, "B")[0],
                    trace=list(map(hex, hits)),
                )
            )
        u.mem_write(context, original)
    return dict(
        mode=hex(mode),
        flags=list(map(hex, flags)),
        counts_204_208=both,
        raw=hex(raw[0]),
        movie_event=first["secondary"],
        probes=probes,
    )


def replay(fw):
    return dict(
        scope=__doc__,
        cases=[case(fw, mode, flags) for mode in (0x5E, 0xA1) for flags in SEQUENCES],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
