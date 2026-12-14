"""Trace the four CCDIF diagnostics and their shared byte flags on GFX100S 2.13.

Device inputs and IRQ opportunities are independent host choices. A1 uses
a simulated movie selection, rectangle pair, and six slots. No sensor data,
hardware clearing semantics or short-frame trigger is inferred. Direct ARM
address searches cover aligned words in the three supplied segments only.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_latch_ccdif import DIAGNOSTICS
from replay_latch_slots import two_slots
from replay_latch_window import Trace, launch
from replay_movie_events import read_segments_and_profile
from replay_order_raw import PORT, EVENT
from replay_transition_start import PC, LR, R0

ACK = 0x011B2348
FLAGS = 0x018701FC
# Ordered by the read sequence, not by flag address.
FLAG_OFFSETS = (1, 0, 2, 3)
GET = (0x011B23A0, 0x011B23C0, 0x011B23E0, 0x011B2400)
SET = tuple(x + 0x10 for x in GET)
ZERO = (0,) * 4
ALL = (1,) * 4


def references(segments):
    """Find literal words and MOVW followed within eight words by same-register MOVT."""
    found = {}
    for addr, pc in zip(
        [PORT + k for k in DIAGNOSTICS] + [FLAGS + k for k in FLAG_OFFSETS], GET + SET
    ):
        low = addr & 0xFFFF
        high = addr >> 16
        w = 0x03000000 | (low & 0xFFF) | (low & 0xF000) << 4
        t = 0x03400000 | (high & 0xFFF) | (high & 0xF000) << 4
        literal = []
        pairs = []
        for base, blob in segments.items():
            at = 0
            while True:
                i = blob.find(struct.pack("<I", addr), at)
                if i < 0:
                    break
                if i % 4 == 0:
                    literal.append(hex(base + i))
                at = i + 1
            for i in range(0, len(blob) - 3, 4):
                if blob[i] != w & 255:
                    continue
                op = struct.unpack_from("<I", blob, i)[0]
                if op & 0x0FFF0FFF != w:
                    continue
                for j in range(i + 4, min(i + 36, len(blob) - 3), 4):
                    if struct.unpack_from("<I", blob, j)[0] & 0x0FFFFFFF == (
                        t | (op & 0xF000)
                    ):
                        pairs.append(hex(base + i))
                        break
        assert pairs == [hex(pc)] and not literal
        found[hex(addr)] = dict(movw=pairs, literal=literal)
    return found


def drive(m, values):
    for offset, value in zip(DIAGNOSTICS, values):
        m.put(PORT + offset, "I", value)


class Observer:
    def __init__(self, m):
        self.commands = []
        self.reads = []
        self.sets = []
        self.acks = []
        self.starts = []
        self.order = []
        self.phase = "initial"

        def code(cpu, pc, size, data):
            channel = cpu.reg_read(R0)
            if channel in (2, 3):
                self.commands.append(
                    (channel, cpu.reg_read(R0 + 1), hex(cpu.reg_read(LR) - 4))
                )

        def memory(cpu, access, a, n, v, data):
            pc = cpu.reg_read(PC)
            if FLAGS <= a < FLAGS + 4:
                assert access == uc.UC_MEM_WRITE and n == 1 and v == 1
                idx = FLAG_OFFSETS.index(a - FLAGS)
                assert pc == SET[idx] + 12
                self.sets.append(a - FLAGS)
                self.order.append((self.phase, "flag", a - FLAGS))
            elif a - PORT in DIAGNOSTICS:
                assert access == uc.UC_MEM_READ and n == 4 and pc == 0x0005AFE0
                idx = DIAGNOSTICS.index(a - PORT)
                assert cpu.reg_read(LR) == GET[idx] + 12
                self.reads.append((a - PORT, m.get(a)[0]))
                self.order.append((self.phase, "read", hex(a - PORT)))
            elif access == uc.UC_MEM_WRITE:
                assert pc == 0x0005AF98 and n == 4
                if a == PORT + 0x40:
                    self.starts.append(v)
                else:
                    self.acks.append((a - PORT, v))
                self.order.append((self.phase, hex(a - PORT), v))

        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=ACK, end=ACK)
        for addr in [FLAGS] + [PORT + off for off in (*DIAGNOSTICS, 0x40, 0x64, 0xE4)]:
            m.cpu.hook_add(
                uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
                memory,
                begin=addr,
                end=addr + 3,
            )
        m.cpu.ctl_flush_tb()


def helpers(fw):
    m = launch(fw, 0x5E)
    obs = Observer(m)
    tested = []
    values = [0, 1, 2, 3, 0x101, 972, 2204, 2208, 2911, 2912, 0xFFFFFFFF]
    for channel in (2, 3):
        dst = 0x64 if channel == 2 else 0xE4
        for mask in range(16):
            drive(m, ALL)
            m.put(FLAGS, "I", 0)
            start = len(obs.reads)
            m.call(ACK, channel, mask)
            assert obs.acks[-1] == (dst, mask)
            assert obs.reads[start:] == (
                list(zip(DIAGNOSTICS, ALL)) if mask & 8 else []
            )
            assert m.get(FLAGS, "4B") == (ALL if mask & 8 else ZERO)
        for v in values:
            drive(m, (v,) * 4)
            m.put(FLAGS, "I", 0)
            m.call(ACK, channel, 8)
            assert m.get(FLAGS, "4B") == (ALL if v == 1 else ZERO)
        tested.append(
            dict(
                channel=channel,
                status=hex(PORT + dst),
                sampling_masks=list(range(8, 16)),
            )
        )
    # Both channels feed the same four software bytes. No resets between these calls.
    m.put(FLAGS, "I", 0)
    merged = []
    for channel, words in [(2, (1, 0, 0, 1)), (3, (0, 1, 1, 0)), (2, ZERO)]:
        drive(m, words)
        m.call(ACK, channel, 8)
        merged.append(m.get(FLAGS, "4B"))
    assert merged == [(0, 1, 0, 1), ALL, ALL]
    return dict(
        mask_sweeps=tested,
        word_sweep=values,
        exact_match=1,
        alternating_channels_flags=merged,
    )


def run(fw, mode, variant):
    m = launch(fw, mode)
    t = Trace(m, "native")
    obs = Observer(m)
    assert m.get(FLAGS, "4B") == ZERO
    snapshots = []

    def sample(m, phase):
        obs.phase = phase
        drive(
            m, ALL if phase == "before_request" and variant == "before_start" else ZERO
        )
        snapshots.append((phase, m.get(FLAGS, "4B")))

    def irq(m, handler):
        i = len(t.callbacks)
        obs.phase = f"irq_{i}"
        values = ZERO
        if variant == "second_only" and i % 2 == 1:
            values = ALL
        elif variant == "across_slots":
            values = {0: (1, 2, 0, 1), 2: (0, 1, 1, 0)}.get(i, ZERO)
        elif variant == "row_values":
            values = (972, 2204, 2911, 2912)
        elif variant == "exact":
            values = ALL
        drive(m, values)
        before = len(obs.reads)
        t.irq(m, handler)
        assert obs.reads[before:] == ([] if i % 2 else list(zip(DIAGNOSTICS, values)))

    slots = two_slots(m, sample, irq=irq)
    assert (
        obs.commands
        == [(2, 15, "0x11b36d4")] + [(2, 13, "0x11b2640"), (2, 2, "0x11b25d0")] * 2
    )
    assert obs.acks == [(0x64, v) for v in (15, 13, 2, 13, 2)]
    assert obs.starts == [1] and len(obs.reads) == 12
    assert obs.order.index(("before_request", "0x64", 15)) < obs.order.index(
        ("before_request", "0x40", 1)
    )
    first = ALL if variant == "before_start" else ZERO
    assert obs.reads[:4] == list(zip(DIAGNOSTICS, first))
    assert obs.sets == [
        FLAG_OFFSETS[DIAGNOSTICS.index(off)] for off, value in obs.reads if value == 1
    ]
    expected = [ZERO, first, first, first, first]
    if variant == "exact":
        expected[-2:] = [ALL, ALL]
    if variant == "across_slots":
        expected[-2:] = [(0, 1, 0, 1), ALL]
    assert [b for _, b in snapshots] == expected
    return dict(
        mode=hex(mode),
        variant=variant,
        flags=snapshots,
        commands=obs.commands,
        read_values=obs.reads,
        sequence=obs.order,
        packets=[s["payload"] for s in slots],
        event_sha256=[
            sha256(m.cpu.mem_read(EVENT + i * 0x7FE0, 0x7FE0)).hexdigest()
            for i in (0, 1)
        ],
    )


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        trials = [
            run(fw, mode, x)
            for x in (
                "zero",
                "before_start",
                "exact",
                "second_only",
                "across_slots",
                "row_values",
            )
        ]
        for result in trials[1:]:
            for k in ("packets", "event_sha256"):
                assert trials[0][k] == result[k]
        cases.extend(trials)
    return dict(
        scope=__doc__,
        flag_addresses=[hex(FLAGS + k) for k in FLAG_OFFSETS],
        register_order=[hex(PORT + k) for k in DIAGNOSTICS],
        address_references=references(fw[0]),
        helper=helpers(fw),
        cases=cases,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
