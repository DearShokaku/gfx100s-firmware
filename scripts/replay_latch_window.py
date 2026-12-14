"""Trace sensor reads, two queued RAW slots and the native GFX100S 2.13 IRQ.

Only diagnostic variants call 0x024F718C for window keys. Their replies are
host inputs, unrelated to any physical exposure. No DMA writes or hardware
time are simulated. The A1 configuration uses the modeled movie row and pool.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from latch_checks import last_line, row_evidence, window_sample
from order_checks import TARGETS
from replay_apply_bus import setup
from replay_apply_readback import READ, CHECK
from replay_latch_ccdif import IRQ, STATUS, SUCCESS, VECTOR
from replay_latch_slots import two_slots
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, EVENT, PORT
from replay_transition_start import LR, R0, RAM

COUNT = 0x01870200
ENABLE = 0x0187020C
PULSE_ACK = PORT + 0x144
OLD = (83, 972)
PHASES = ("before_request", "request_0", "request_1", "ready_0", "ready_1")


def launch(firmware, mode):
    m, middle = setup(firmware, mode, True, 0, "PAB")
    assert middle == [OLD, OLD]
    m.watch_batch("warm")
    record = m.start(True, m.model, a1_record_state=3)
    assert record["packet_fb"] == 1 and 0x024DA910 in m.trace
    assert record["fresh_program"]["fields_06_09"] == TARGETS[mode]
    assert m.key_check == [(CHECK[mode], CHECK[mode])] and m.polls == [0] * 11
    assert m.get(ENABLE, "B") == (0,)
    return m


def display_pair(n):
    return 0x1111F000 + n, 0x2222E000 + n


class Trace:
    def __init__(self, m, variant):
        self.variant = variant
        self.pulses = 0
        self.snapshots = []
        self.manual = []
        self.steps = []
        self.callbacks = []
        self.rc = []
        self.mode = m.mode

        def acknowledge(cpu, access, addr, size, value, data):
            assert size == 4 and value == 4 and cpu.reg_read(LR) == 0x011B3FC8
            self.pulses += 1

        def code(cpu, pc, size, data):
            if pc == SUCCESS:
                self.callbacks.append(hex(cpu.reg_read(LR)))
            elif 6 <= m.read_key <= 9:
                self.rc.append(cpu.reg_read(R0))

        m.cpu.hook_add(
            uc.UC_HOOK_MEM_WRITE, acknowledge, begin=PULSE_ACK, end=PULSE_ACK
        )
        for pc in (SUCCESS, 0x024F71C4):
            m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc)
        m.cpu.ctl_flush_tb()
        if variant == "irq_count":
            m.call(0x02362D9C)
            assert m.get(ENABLE, "B") == (1,)

    def irq(self, m, handler):
        assert handler == SUCCESS == m.get(0x01A41024)[0]
        assert m.get(VECTOR) == (IRQ,)
        flag = 1 + len(self.callbacks) % 2
        # Software writes to C064 are acknowledgements. Each new snapshot
        # comes from an independent simulated device event.
        m.put(STATUS, "I", flag)
        m.call(IRQ)
        assert self.callbacks[-1] == ("0x11b2608" if flag == 1 else "0x11b2634")

        if self.variant == "display_tags" and flag == 2:
            # The IRQ has already posted the packet. Change the global pair
            # via the firmware setter *before* the task consumes that packet.
            assert m.out[-1][0] == 0x1549
            m.put(RAM + 0xC000, "II", *display_pair(len(self.callbacks)))
            m.call(0x02363360, RAM + 0xC000)

    def sample(self, m, phase):
        item = dict(
            phase=phase,
            channel0_acks=self.pulses,
            success_calls=len(self.callbacks),
            irq_counter=m.get(COUNT)[0],
            current_primary=hex(m.get(DEV + 0x10, "Q")[0]),
            queued_primary=hex(m.get(DEV + 0x70, "Q")[0]),
            next_slot=m.get(B + 0x5C0)[0],
            selected_slot=m.get(B + 0x5C4)[0],
        )
        self.steps.append(item)
        if self.variant not in ("current", "lag", "unchanged", "split"):
            return
        # Model only the values visible to the diagnostic calls. In "lag"
        # change the bank after receipt 0. This is a test of observability,
        # not a model of how a real sensor applies its shadow registers.
        new = self.variant == "current" or (
            self.variant in ("lag", "split") and phase in ("ready_0", "ready_1")
        )
        fields = TARGETS[m.mode] if new else OLD
        m.replies.update(enumerate(struct.pack("<HH", *fields), 6))
        keys = range(6, 10)
        if self.variant == "split":
            keys = {"request_1": (6, 7, 8), "ready_0": (9,)}.get(phase, ())
        start = len(self.manual)
        for key in keys:
            before = len(self.rc)
            value = m.call(READ, key)
            # Readback checks the wire request, five consecutive idle
            # samples, eight returned words and the byte actually returned.
            assert len(self.rc) == before + 1 and m.reads[-1] == (key, value)
            self.manual.append((key, value, self.rc[-1], phase))
        if len(keys) == 4:
            item["diagnostic_window"] = window_sample(self.manual[start:])
            assert item["diagnostic_window"] == fields


def run(firmware, mode, variant):
    m = launch(firmware, mode)
    t = Trace(m, variant)
    frames = two_slots(
        m,
        t.sample,
        irq=t.irq,
        late_queue=variant == "late_queue",
        between=variant == "between",
    )
    assert t.callbacks == ["0x11b2608", "0x11b2634"] * 2
    assert t.pulses == 4
    assert len([a for a, v in m.writes if (a, v) == (0x40, 1)]) == 1
    expected = list(PHASES)
    if variant == "late_queue":
        expected[2:4] = reversed(expected[2:4])
    assert [s["phase"] for s in t.steps] == expected
    for s in t.steps:
        assert s["irq_counter"] == (s["success_calls"] if variant == "irq_count" else 0)
    assert m.get(COUNT) == (4 if variant == "irq_count" else 0,)
    assert all(rc == 0 for rc in t.rc)
    assert [(k, v) for k, v in m.reads if 6 <= k <= 9] == [
        (k, v) for k, v, _, _ in t.manual
    ]
    if variant == "split":
        # Even with successful transactions there is no coherent window.
        try:
            window_sample(t.manual)
        except ValueError as err:
            assert "boundary" in str(err)
        else:
            raise AssertionError("split read incorrectly accepted")
        naive = struct.unpack("<HH", bytes(v for _, v, _, _ in t.manual))
        assert naive == (83, 3020 if m.model else 2252)
    else:
        naive = None
    for f in frames:
        f["nominal_last_row"] = f["rows"] - 1
        f["nominal_byte_range"] = list(map(hex, last_line(f)))
        f["evidence"] = row_evidence(f)
        assert f["evidence"] == (
            "no_sensor_frame_id" if f["primary_match"] else "address_conflict"
        )
    stride = 0x7FE0
    words = [
        struct.unpack("<8184I", m.cpu.mem_read(EVENT + i * stride, stride))
        for i in (0, 1)
    ]
    diffs = [hex(i * 4) for i, (a, b) in enumerate(zip(*words)) if a != b]
    pairs = [m.get(EVENT + i * stride + 0xF6C, "II") for i in (0, 1)]
    expected_diffs = ["0x0", "0x8", "0xc"]
    if variant == "display_tags":
        assert pairs == [display_pair(2), display_pair(4)]
        expected_diffs += ["0xf6c", "0xf70"]
    assert diffs == expected_diffs
    stock = [x for x in m.reads if x[0] not in range(6, 10)]
    assert stock[0] == (1, CHECK[mode]) and {k for k, v in stock} == {1, 64, 65}
    return dict(
        mode=hex(mode),
        variant=variant,
        steps=t.steps,
        firmware_reads=stock,
        diagnostic_reads=t.manual,
        rejected_split_value=naive,
        frames=frames,
        event_word_differences=diffs,
        event_f6c_f70=[list(map(hex, pair)) for pair in pairs],
        sensor_frame_id=None,
        applied_frame=None,
        ccdif_writes=m.writes,
    )


def count_control(firmware, mode, statuses):
    m = launch(firmware, mode)
    t = Trace(m, "irq_count")
    assert m.tick() == 3 and m.tick() == 5
    assert m.get(VECTOR) == (IRQ,)
    start = len(m.out)
    for status in statuses:
        m.put(STATUS, "I", status)
        m.call(IRQ)
    (msg,) = m.out[start:]
    assert msg[0] == 0x1549 and len(t.callbacks) == 2
    assert m.get(COUNT) == (len(statuses),)
    m.call(0x02362DAC)
    assert m.get(ENABLE, "B") == (0,)
    return dict(
        mode=hex(mode),
        status=statuses,
        entries=m.get(COUNT)[0],
        callbacks=t.callbacks,
        primary=hex(struct.unpack_from("<Q", msg[3])[0]),
    )


def replay(firmware):
    cases = []
    counters = []
    for mode in (0x5E, 0xA1):
        rows = [
            run(firmware, mode, v)
            for v in (
                "native",
                "current",
                "lag",
                "unchanged",
                "split",
                "irq_count",
                "display_tags",
                "between",
                "late_queue",
            )
        ]
        baseline = rows[0]
        for row in rows[1:7]:
            # Keep any diagnostic observations separate from control flow.
            for key in ("firmware_reads", "ccdif_writes", "frames"):
                assert row[key] == baseline[key], (mode, row["variant"], key)
        cases.extend(rows)
        counts = [count_control(firmware, mode, seq) for seq in ((1, 2), (3,))]
        assert counts[0]["primary"] == counts[1]["primary"]
        counters.extend(counts)
    return dict(
        scope=__doc__,
        intervals="request_1 queues slot 1. It is not an exposure boundary. Ready points are after 0x1549 dispatch. Pulse numbers label callbacks, not sensor frames.",
        cases=cases,
        counter_controls=counters,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
