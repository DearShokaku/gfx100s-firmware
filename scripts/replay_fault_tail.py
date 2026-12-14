"""Change only the last secondary row of A on GFX100S 2.13.

Synthetic row tags in a directly mapped 32-bit address range. The CPU runs
through descriptor intake, not pixel conversion. IRQ inputs and task order
are fixed independently of the bytes. No sensor, DMA, bus aliases, hardware
detection, clock or image content is modeled. A1 uses modeled geometry.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_fault_queue import run
from replay_movie_events import read_segments_and_profile
from replay_transition_start import PC, RAM

OLD, NEW = 0x000A0000, 0x000A0001


def case(fw, mode, schedule, stale):
    hits = []
    observation = {}
    context = []

    def probe(m, slot):
        rows, pitch = slot["rows"], slot["pitch"]
        base = int(slot["secondary"], 16)
        limit = base + rows * pitch
        assert base == 0xBB020080 and limit <= 1 << 32 and pitch == 8192
        page = base & ~4095
        m.cpu.mem_map(page, ((limit + 4095) & ~4095) - page)
        last = limit - pitch
        for y in range(rows):
            tag = OLD if stale and y == rows - 1 else NEW
            m.cpu.mem_write(base + y * pitch, struct.pack("<II", tag, y) * (pitch // 8))

        def watch(cpu, op, address, n, value, data):
            hits.append((hex(cpu.reg_read(PC)), op, address, n))

        m.cpu.hook_add(
            uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE, watch, begin=base, end=limit - 1
        )
        m.cpu.ctl_flush_tb()
        context.append((m, base, pitch, rows, last, limit))

    result = run(fw, mode, schedule, probe=probe)
    assert not hits and not result["issues"]
    observed = hits.copy()
    # Verify the hook after the measured path, leaving the initial CPU state intact.
    ((m, base, pitch, rows, last, limit),) = context
    checks = []
    for addr in (base, last - pitch, last, limit - 8):
        n = len(hits)
        m.call(0x0132962C, RAM + 0xD000, addr, 8)
        got = m.get(RAM + 0xD000, "II")
        y = (addr - base) // pitch
        assert got == (OLD if stale and y == rows - 1 else NEW, y)
        assert any(op == uc.UC_MEM_READ and a == addr for _, op, a, _ in hits[n:])
        checks.append((hex(addr), *got))
    m.put(RAM + 0xD000, "II", 0, 0)
    observation.update(
        last_start=hex(last),
        last_end_exclusive=hex(limit),
        controls=checks,
        control_accesses=len(hits),
    )

    (descriptor,) = result["recorder"]
    assert descriptor["slot"] == 0 and descriptor["receiver"] == "descriptor"
    assert int(descriptor["base"], 16) + descriptor["span"] == int(
        observation["last_end_exclusive"], 16
    )
    return dict(**observation, old_last_row=stale, cpu_accesses=observed), result


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        for schedule in ("on_time", "mixed_status"):
            fresh, a = case(fw, mode, schedule, False)
            old, b = case(fw, mode, schedule, True)
            assert a == b
            assert fresh["controls"][:2] == old["controls"][:2]
            assert fresh["controls"][-1] != old["controls"][-1]
            cases.append(dict(variants=[fresh, old], common_trace=a))
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
