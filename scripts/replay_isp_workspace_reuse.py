"""Check the GFX100S 2.13 ISP parameter pointers on frame B during a modeled A-slot refill.

Keep one controlled job context. Record two batches of MMIO writes. Supply
A-prime in the first modeled wait of B, before the first simulated IRQ.
No device reads, real scheduling or exposure timing are inferred.
"""

import argparse
import gc
from hashlib import sha256
import json
from pathlib import Path

import unicorn

from marker_frames import ACTIVE_BYTES, pattern
from replay_isp_card import (
    Card,
    CTX,
    JOB,
    WAIT,
    EXTRA,
    HEIGHT,
    PITCH,
    SLOTS,
    STOCK_SLOTS,
    REQUEST,
    inputs,
)
from replay_movie_events import read_segments_and_profile


# MMIO word -> (first-pass job field, second-pass job field)
FIELDS = {
    0xFFF83058: (0x80, 0x150),
    0xFFF8326C: (0x428, 0x580),
    0xFFF83698: (0x598, 0x5B0),
    0xFFF836AC: (0x5CC, 0x5E8),
}


class Reuse(Card):
    def __init__(self, segments, profile, sample, move):
        super().__init__(
            segments, profile, sample, move, (1456, 1456) if sample[2] == 0 else None
        )
        self.saved = []
        self.first_offset = None
        self.refill = None
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self.capture, begin=0xFFF83000, end=0xFFF83FFF
        )

    def capture(self, cpu, op, addr, size, value, data):
        if addr not in FIELDS:
            return
        phase = len(self.starts)
        field = FIELDS[addr][phase]
        assert size == 4 and self.read("pc") == 0x0005AF98
        assert self.get(JOB + field, "I") == (value,)
        self.saved.append((phase, field, addr, value))

    def device(self, cpu, pc, size, data):
        if pc == WAIT and self.number == 2:
            assert len(self.starts) == 1 and len(self.saved) == 4 and self.fired == 0
            # Compare both halves of the job, including fields which will be
            # programmed only after the first IRQ. Host writes alter pixels
            # in A, never job fields or MMIO. Sample bytes are not inferred
            # object lengths.
            pointers = [
                self.get(JOB + field, "I")[0]
                for phase in (0, 1)
                for pair in FIELDS.values()
                for field in [pair[phase]]
            ]

            def sample_fields():
                return [bytes(cpu.mem_read(address, 32)) for address in pointers]

            def digest():
                return sha256(cpu.mem_read(self.first_offset, REQUEST)).hexdigest()

            before, raw = sample_fields(), digest()
            if self.custom:
                start = SLOTS[0]
                data3 = b"".join(
                    pattern(3, y) + b"\xa9" * (PITCH - ACTIVE_BYTES)
                    for y in range(HEIGHT)
                )
            else:
                start = STOCK_SLOTS[0] + 66 * 8192 + 128
                data3 = b"\x5a" * (2204 * 8192)
            cpu.mem_write(start, data3)
            after = sample_fields()
            self.refill = dict(
                start=hex(start),
                end_exclusive=hex(start + len(data3)),
                pointers=pointers,
                changed=[a != b for a, b in zip(before, after)],
                changed_first_workspace=digest() != raw,
            )
        return super().device(cpu, pc, size, data)


def case(segments, profile, pair, move, cold):
    m = Reuse(segments, profile, pair[0], move)
    reports = []
    for index, sample in enumerate(pair):
        if index and cold:
            assert m.get(CTX + 0x5760, "I") == (JOB,)
            m.put(CTX + 0x5760, "I", 0)
        m.saved.clear()
        _, frame = m.audit(sample, index)
        assert len(m.saved) == 8 and [
            (phase, addr) for phase, _, addr, _ in m.saved
        ] == [(phase, addr) for phase in range(2) for addr in FIELDS]
        workspace = int(frame["scratch"], 16)
        if not index:
            m.first_offset = workspace
        refs = []
        for phase, field, addr, value in m.saved:
            use_a = not index or (not cold and addr in (0xFFF83058, 0xFFF8326C))
            origin = m.first_offset if use_a else workspace
            assert origin <= value <= origin + REQUEST - 32
            refs.append(
                dict(
                    phase=phase,
                    field=hex(field),
                    register=hex(addr),
                    value=hex(value),
                    parameter_slot="A" if use_a else "B",
                )
            )
        reports.append(
            dict(
                frame=index + 1,
                preparation=frame["preparation"],
                region=hex(workspace),
                raw=frame["raw"],
                parameter_writes=refs,
            )
        )
    refill = m.refill
    assert refill.pop("pointers") == [value for _, _, _, value in m.saved]
    assert refill["changed_first_workspace"] == (m.custom and not move)
    expected = (
        [True, True, False, False] * 2
        if m.custom and not move and not cold
        else [False] * 8
    )
    assert refill["changed"] == expected
    return dict(
        clear_cached_job_before_B=cold, frames=reports, synthetic_A_prime=refill
    )


def replay(segments, profile):
    result = {}
    for label, stock, move in (
        ("stock_5E", True, False),
        ("A1_inherited", False, False),
        ("A1_tail", False, True),
    ):
        pair = inputs(segments, profile, stock, extra_slot_bytes=EXTRA if move else 0)
        result[label] = []
        for cold in (False, True):
            result[label].append(case(segments, profile, pair, move, cold))
            gc.collect()
    return dict(scope=__doc__, cases=result)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
