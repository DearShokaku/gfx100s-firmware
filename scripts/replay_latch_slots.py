"""Follow two GFX100S 2.13 CCDIF slots through the registered callback and 0x1549.

The host orders 0x1540, the two success inputs per slot, and queue delivery.
These are offline schedules, not observed frame timings. A1 uses a modeled
movie row and pool. The three-way completion mask reaches only 0x01.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_apply_bus import setup
from replay_movie_events import read_segments_and_profile
from replay_order_raw import DEV, B, EVENT, SLOT, PITCH
from replay_transition_start import R0

DESC = 0x02DA39F0


def state(m, i):
    return m.get(SLOT + i * 64 + 0x30, "B3xIB")


def request(m, i):
    """Read the fresh address pair from this update, retaining upper words."""
    cut = len(m.writes)
    assert m.tick() == 5
    writes = m.writes[cut:]
    base = SLOT + i * 64
    primary, h, w = m.get(base, "QII")
    secondary, rows, width = m.get(base + 0x18, "QII")
    assert (rows, width) == ((2912, 3882) if m.model else (2204, 4096))
    assert m.get(DESC + 8, "Q") == (primary,)
    assert m.get(DESC + 0x40, "Q") == (secondary,)
    assert m.get(DESC + 0x18, "II") == (h, w)
    assert m.get(DESC + 0x50, "III") == (rows, width, PITCH)
    assert m.get(DEV + 0x70, "Q") == (primary,)
    assert m.get(B + 0x5C0) == (i + 1,)
    assert state(m, i) == (1 if i else 2, 0, 0)
    count = 2 if i else 1
    if i < 2:
        assert (primary, secondary) == [
            (0xC0DF2000, 0xBB020080),
            (0x106E56000, 0x101084080),
        ][i]
    for offset, address in ((0x4C, primary), (0x80, secondary)):
        assert address >> 32 < 4
        assert [v for a, v in writes if a == offset] == [address >> 32] * count
        assert [v for a, v in writes if a == offset + 4] == [
            address & 0xFFFFFFFF
        ] * count
    assert [v for a, v in writes if a == 0x8C] == [PITCH] * count
    # Later address updates inherit the initial register geometry.
    c078 = 0xF80 if m.model else 0x101000
    assert [v for a, v in writes if a == 0x78] == ([] if i else [c078])
    assert m.get(0xFFF6C078, "II") == (c078, rows)
    assert [v for a, v in writes if a == 0x7C] == ([] if i else [rows])
    assert [v for a, v in writes if a == 0x40] == ([] if i else [1])
    return dict(
        slot=i,
        primary=hex(primary),
        secondary=hex(secondary),
        primary_hw=[h, w],
        rows=rows,
        width=width,
        pitch=PITCH,
        address_writes_per_plane=count,
        start_writes=int(i == 0),
        c078=hex(c078),
        c07c=hex(rows),
        geometry_written=(i == 0),
    )


def signal(m, irq):
    handler = m.get(DEV + 0x58)[0]
    assert handler == 0x0235D498
    if irq is None:
        m.call(handler)
    else:
        irq(m, handler)


def first_success(m, frame, irq):
    i = frame["slot"]
    m.task = 0x4F
    assert state(m, i) == (2, 0, 0)
    assert m.get(DEV + 8, "B3xI") == (1, 0x024D4A20)
    n = len(m.out)
    signal(m, irq)
    assert m.get(DEV + 0x232, "B") == (1,) and len(m.out) == n
    assert state(m, i) == (2, 0, 0)
    m.events.append(f"success_1_slot_{i}")


def complete(m, frame, selected, expect_match, irq, *, started=False):
    i = frame["slot"]
    if not started:
        first_success(m, frame, irq)
    m.task = 0x4F
    (current,) = m.get(DEV + 0x10, "Q")
    (following,) = m.get(DEV + 0x70, "Q")
    assert m.get(DEV + 0x232, "B") == (1,)
    n = len(m.out)
    signal(m, irq)
    m.events.append(f"success_2_slot_{i}")
    assert m.get(DEV + 0x232, "B") == (0,)
    assert m.get(DEV + 0x10, "Q") == (following,)
    assert state(m, i) == (3, 0, 0)
    (packet,) = m.out[n:]
    assert packet[:3] == (0x1549, 0x4F, 0x4F)
    payload = packet[3]
    assert len(payload) == 24
    primary, h, w = struct.unpack_from("<QII", payload)
    assert primary == current and [h, w] == frame["primary_hw"]
    match = hex(primary) == frame["primary"]
    assert match == expect_match
    assert m.deliver(0x1549, payload) == 5
    assert selected == list(range(i + 1))
    assert state(m, i) == (3, 0x10, 0)
    event = EVENT + i * 0x7FE0
    assert m.get(B + 0x5C4) == m.get(event) == (i,)
    assert m.get(B + 0x5F4, "B") == (1,)
    assert m.get(event + 8, "Q") == (int(frame["secondary"], 16),)
    assert m.get(event + 0x18, "II") == (PITCH, PITCH * frame["rows"])
    m.events.append(f"1549_slot_{i}")
    frame.update(
        payload=payload.hex(),
        packet_primary=hex(primary),
        primary_match=match,
        promoted_primary=hex(following),
        event=hex(event),
        ready_mask=1,
        event_span=PITCH * frame["rows"],
    )


def two_slots(m, probe=None, *, late_queue=False, irq=None, between=False):
    """Run after setup, watch_batch and start. A probe may read at each boundary."""
    assert not (between and late_queue)
    selected = []

    def observe(cpu, pc, size, data):
        assert cpu.reg_read(R0 + 4) == EVENT + len(selected) * 0x7FE0
        selected.append(cpu.reg_read(R0))

    def sample(phase):
        if probe is not None:
            probe(m, phase)

    m.cpu.hook_add(uc.UC_HOOK_CODE, observe, begin=0x024D8528, end=0x024D8528)
    m.cpu.ctl_flush_tb()
    sample("before_request")
    assert m.tick() == 3 and not m.writes
    first = request(m, 0)
    sample("request_0")
    if late_queue:
        complete(m, first, selected, True, irq)
        sample("ready_0")
    if between:
        first_success(m, first, irq)
    second = request(m, 1)
    sample("request_1")
    if not late_queue:
        complete(m, first, selected, True, irq, started=between)
        sample("ready_0")
    # The fourth 0x1540 queues a third slot. No success is supplied for it.
    request(m, 2)
    complete(m, second, selected, not late_queue, irq)
    sample("ready_1")
    assert state(m, 0) == (4, 0x10, 0)
    assert state(m, 2) == (2, 0, 0)
    return [first, second]


def case(firmware, mode, order):
    m, previous = setup(firmware, mode, False, 0, "PAB")
    assert previous == [(83, 972)] * 2
    m.watch_batch("joined")
    record = m.start(True, m.model, a1_record_state=3)
    assert record["packet_fb"] == 1 and record["state"] == 3
    frames = two_slots(m, late_queue=order == "after", between=order == "between")
    assert frames[0]["promoted_primary"] == frames[int(order != "after")]["primary"]
    assert frames[1]["packet_primary"] == frames[0]["promoted_primary"]
    assert m.get(B + 0x5C0, "II") == (3, 1)
    assert m.get(B + 0x5F4, "B") == (1,)
    assert [k for k, v in m.reads if k in range(6, 10)] == []
    assert sum(item[0] == 0x1540 for item in m.out) == 4
    assert sum(item[0] == 0x1549 for item in m.out) == 2
    return dict(
        mode=hex(mode),
        modeled_movie_row=m.model,
        queue_1_relative_to_first_success_pair=order,
        window=record["fresh_program"]["fields_06_09"],
        slots=frames,
        events=m.events,
        slot_states_at_end=[state(m, i) for i in range(3)],
    )


def replay(firmware):
    return dict(
        scope=__doc__,
        controls="The third 0x1540 queues slot 1 before, between, or after the first pair of successful inputs. The fourth queues slot 2. Only slots 0 and 1 get completion inputs. Payload offsets 18 and 19 are padding.",
        cases=[
            case(firmware, mode, order)
            for mode in (0x5E, 0xA1)
            for order in ("before", "between", "after")
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
