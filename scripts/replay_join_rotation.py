"""Check 0x158F, slot ownership and actual CCDIF register writes at wraparound.

Host schedules IRQs and release fragments. The recorder receives descriptors,
not sensor data. Test one full ring with up to two A notifications and zero,
one or two A returns. A1 uses a modeled movie row, flags, geometry and six
slots. Reprogramming addresses does not prove DMA or overwrite time.
"""

import argparse
import json
from pathlib import Path
import unicorn as uc

from join_checks import audit_requeue
from join_mailbox import Mailbox, LOCK
from replay_latch_slots import state
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, SLOT
from replay_transition_start import R0

# Number of A notifications, returns before B advances, returns after it advances.
TRIALS = {
    "normal": (1, 1, 0),
    "normal_late": (1, 0, 1),
    "no_return": (1, 0, 0),
    "twice_early": (2, 2, 0),
    "twice_split": (2, 1, 1),
    "one_before": (2, 1, 0),
    "one_after": (2, 0, 1),
    "neither": (2, 0, 0),
}


def check(j, number):
    j.irq(number)
    j.drain()


def reserve(j, index):
    m = j.m
    assert m.get(B + 0x5C0) == (index,)
    cut = len(m.writes)
    check(j, 0x64)
    assert m.get(B + 0x5C0) == ((index + 1) % m.count,)
    writes = m.writes[cut:]
    pair = []
    for key, offset in ((0x4C, 0), (0x80, 0x18)):
        values = [(k, x) for k, x in writes if k in (key, key + 4)]
        assert [k for k, x in values] == [key, key + 4] * 2
        assert values[:2] == values[2:]
        address = (values[0][1] << 32) | values[1][1]
        assert m.get(SLOT + index * 64 + offset, "Q") == (address,)
        pair.append(hex(address))
    assert m.get(DEV + 0x70, "Q") == (int(pair[0], 16),)
    assert all(k not in (0x40, 0x78, 0x7C) for k, v in writes)
    return dict(
        slot=index, addresses=pair, writes=[(hex(k), hex(v)) for k, v in writes]
    )


def case(fw, mode, name):
    j = Mailbox(fw, mode)
    m = j.m
    u = m.cpu
    notifications, early, late = TRIALS[name]
    count = m.count
    assert count == (10 if mode == 0x5E else 6)
    rows = 2204 if mode == 0x5E else 2912
    branch = []

    def monitor(cpu, pc, n, data):
        assert m.get(LOCK) == (1,)
        index = cpu.reg_read(R0 + 4)
        if index != 0:
            return
        if pc in (0x024D0C90, 0x024D0CC4, 0x024D0CB4):
            ptr = cpu.reg_read(R0)
            label = bytes(cpu.mem_read(ptr, 8)).split(b"\0")[0].decode("ascii")
        else:
            label = None
        branch.append((hex(pc), label, state(m, 0)))

    for pc in (0x024D0C58, 0x024D0C90, 0x024D0CC4, 0x024D0CB4, 0x024D0CE8):
        u.hook_add(uc.UC_HOOK_CODE, monitor, begin=pc, end=pc)
    u.ctl_flush_tb()

    j.irq(0x61, 3)
    j.drain()
    check(j, 0x6A)
    check(j, 0x66)
    assert state(m, 0) == (3, 16, 1)
    # A and B were already requested. Advance the producer to its third request.
    programmed = [reserve(j, 2)]
    if notifications == 2:
        check(j, 0x66)
        assert j.recorder[0] == j.recorder[1] and state(m, 0) == (3, 16, 2)
    for _ in range(early):
        j.release()
    after_early = state(m, 0)
    assert after_early == (3, 0 if early else 16, notifications - early)
    for current in range(1, count):
        j.irq(0x61, 3)
        j.drain()
        if current == 1:
            after_b = state(m, 0)
            assert after_b == (0 if early else 4, *after_early[1:])
            # The next descriptor has not reached the recorder. A is still current there.
            for _ in range(late):
                j.release()
            after_late = state(m, 0)
        check(j, 0x6A)
        check(j, 0x66)
        item = j.recorder[-1]
        assert item["slot"] == current and item["span"] == rows * 8192
        j.release()
        index = (current + 2) % count
        if not index:
            before_wrap = state(m, 0)
            audit = audit_requeue(j.trace, 0, before_wrap)
            assert audit["outstanding"] == notifications - early - late
            assert ("free_with_reference" in audit["flags"]) == (name == "one_before")
            assert bool(audit["flags"]) == (name not in ("normal", "normal_late"))
        programmed.append(reserve(j, index))
        if not index:
            requeued = state(m, 0)
            assert state(m, 1) == (0, 0, 0)  # Another slot was free.
        if current == count - 1:
            assert m.get(DEV + 0x10, "Q") == (int(j.slots[0]["primary"], 16),)
    assert before_wrap == after_late and requeued == (1, *before_wrap[1:])
    assert state(m, 0) == (2, *before_wrap[1:])
    assert programmed[-2]["addresses"] == [
        j.slots[0][k] for k in ("primary", "secondary")
    ]
    expected = (
        [] if before_wrap[0] == 0 else ["IMGDC" if before_wrap[1] == 16 else "REC_ER"]
    )
    assert [label for _, label, _ in branch if label] == expected
    assert branch[0][0] == "0x24d0c58" and branch[-1][0] == "0x24d0ce8"
    assert j.selected == list(range(count))
    assert j.returns == [0] * (early + late) + list(range(1, count))
    result = j.result()
    assert result["forwarded"] == [0] * notifications + list(range(1, count))
    result.update(
        scenario=name,
        audit=audit,
        after_early=after_early,
        after_b=after_b,
        after_late=after_late,
        before_wrap=before_wrap,
        decision=branch,
        requeued=requeued,
        current=state(m, 0),
        programmed=programmed,
    )
    return result


def replay(fw):
    return dict(
        scope=__doc__,
        cases=[case(fw, mode, name) for mode in (0x5E, 0xA1) for name in TRIALS],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
