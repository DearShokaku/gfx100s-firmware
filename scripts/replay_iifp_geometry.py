"""Compare 2.13 IIFP setup from the first recorder job up to its wait.

Reuses the controlled pressure-jobs session and host-supplied device status.
Each sensitivity test changes only the indicated fields in emulated RAM after
task 0x21. The 0x5E builder call is isolated from its natural skip. Register
writes describe software intent only, without modeling IIFP or any pixel DMA.
"""

import argparse
import gc
import json
from pathlib import Path

import unicorn as uc

from replay_ispjoin_loop import capture
from replay_movie_events import read_segments_and_profile
from replay_pressure_jobs import IIFP, Stream
from replay_transition_start import CFG as PROFILE, LR, PC, R0

PARAMS = 0x02A20718
# Keys are in low/high register order, not sequential profile order.
KEYS = (0x0B, 0x09, 0x0F, 0x0D, 0x13, 0x11)
VALUES = (15, 18, 11647, 8730, 969, 1089)


def run(fw, mode, changes=()):
    j = Stream(fw, mode)
    m, u = j.m, j.m.cpu
    j.pulse.fire()
    capture(j)
    ctx = j.video_step()
    j.worker(0x21)
    desc = ctx + 0x38
    assert m.get(0x018C3CF0) == (PROFILE,)
    assert m.get(desc + 0x1C, "4I") == (8192, 7774, 2912 if m.model else 2208, 0x20001)
    trials = []
    for area, offset, fmt, value in changes:
        address = {"profile": PROFILE, "descriptor": desc}[area] + offset
        old = m.get(address, fmt)[0]
        assert old != value
        m.put(address, fmt, value)
        trials.append([area, hex(offset), old, value])

    reads, writes, checks = [], [], []

    def trace(cpu, access, addr, size, value, data):
        if access == uc.UC_MEM_READ:
            reads.append((hex(cpu.reg_read(PC)), addr - desc, size))
        else:
            assert size == 4 and cpu.reg_read(PC) == 0x5AF98
            writes.append((hex(cpu.reg_read(LR) - 4), hex(addr - IIFP), value))

    def check(cpu, pc, size, data):
        checks.append([hex(pc), hex(cpu.reg_read(R0))])

    u.hook_add(uc.UC_HOOK_MEM_READ, trace, begin=desc, end=desc + 47)
    u.hook_add(uc.UC_HOOK_MEM_WRITE, trace, begin=IIFP, end=IIFP + 0x8F)
    for address in (0x021E36B0, 0x021E2F10):
        u.hook_add(uc.UC_HOOK_CODE, check, begin=address, end=address)
    u.ctl_flush_tb()
    j.worker(0x22)
    result = dict(
        mode=hex(mode),
        changes=trials,
        task_reads=reads.copy(),
        task_writes=writes.copy(),
        task_commands=len(j.commands),
        descriptor=m.get(desc + 0x18, "5I"),
    )
    if m.model:
        assert len(writes) == 39 and writes[-1][:2] == ("0x21e3b20", "0x0")
        assert len(j.commands) == 1 and 0x22 in j.saved
        assert {offset for pc, offset, size in reads} == {8, 12, 0x1C, 0x28}
        assert all(size == 4 for pc, offset, size in reads)
    else:
        assert not writes and not reads and not j.commands and not checks
        assert j.peek(0x23) == ctx
        # Only this control calls the otherwise skipped functions directly.
        j.in_video = True
        m.task = 0x22
        m.call(0x022AE184, ctx, desc, PARAMS)
        assert m.call(0x021E2DF4) == 0
        rc = m.call(0x021E2E44, PARAMS)
        assert rc == 0xFFFFFFE2 and not j.commands
        result.update(direct_config_result=-30, direct_config_writes=writes)
    assert checks == [
        ["0x21e36b0", hex(PARAMS + 0x50)],
        ["0x21e2f10", "0x0" if m.model else "0xffffffe2"],
    ]
    index = m.call(0x022A7B50, ctx)
    assert index == (0 if m.model else 2)
    table = 0x14800 + index * 16
    keys = [table + off for off in KEYS]
    fields = tuple(m.get(PROFILE + k, "H")[0] for k in keys)
    assert fields == m.get(PARAMS + 0x50, "6H")
    assert fields == m.get(IIFP + 0x4C, "6H")
    category = m.get(ctx + 0xE8C)[0]
    config = m.call(0x02295D1C, category)
    scale = m.get(config + 8, "2I")
    assert scale == (8, 16)
    pitch = m.get(desc + 0x1C)[0] * scale[0] // scale[1]
    assert m.get(PARAMS + 0x14) == (pitch,)
    assert m.get(IIFP + 0x48) == (pitch << 16,)
    aux = m.get(IIFP + 4, "Q")[0]
    assert aux == PROFILE + (0xF5000 if m.model else 0x110000)
    assert aux >= PROFILE + len(fw[1])
    result.update(
        category=category,
        pitch_ratio=scale,
        pitch_field=pitch,
        index=index,
        profile_keys=list(map(hex, keys)),
        fields=fields,
        geometry_checks=checks,
        aux_profile_offset=hex(aux - PROFILE),
        loaded_profile_bytes=len(fw[1]),
    )
    return result


def controls():
    # Tuple of RAM edits plus the expected set of changed registers.
    for height in (2908, 2208):
        yield (
            (
                ("descriptor", 0x24, "I", height),
                ("descriptor", 0x18, "I", height * 8192),
            ),
            {},
        )
    yield (("descriptor", 0x20, "I", 7680),), {}
    yield (("descriptor", 0x1C, "I", 8448),), {"0x48": 4224 << 16}
    for i, new in enumerate((8, 12, 3881, 2911, 512, 1024)):
        operands = list(VALUES)
        operands[i] = new
        word = operands[i & ~1] | operands[i | 1] << 16
        yield (
            (("profile", 0x14800 + KEYS[i], "H", new),),
            {hex(0x4C + 4 * (i // 2)): word},
        )
    yield (("profile", 0x2583, "H", 222),), {"0xc": 222 << 16}
    for key, value, delta in (
        (0xB4, 0xB5, 0x300),
        (0xC9, 8, 0x10),
        (0x14804, 2, 1 << 21),
        (0x14805, 0, 3 << 24),
        (0x14806, 0, 1 << 20),
        (0x14807, 1, 1 << 17),
        (0x14808, 1, 1 << 16),
    ):
        yield (("profile", key, "B", value),), {"0x0": 0x83700321 ^ delta}
    for code, bits in ((0x40101, 2), (0x80301, 3)):
        yield (("descriptor", 0x28, "I", code),), {"0x0": 0x83700321 | bits << 12}


def replay(fw):
    stock = run(fw, 0x5E)
    assert stock["fields"] == (0,) * 6
    baseline = run(fw, 0xA1)
    assert baseline["fields"] == VALUES
    original = baseline["task_writes"]
    assert original[-1][2] == 0x83700321
    rows = []
    for edits, expected in controls():
        gc.collect()
        case = run(fw, 0xA1, edits)
        assert case["task_reads"] == baseline["task_reads"]
        differences = []
        last = {}
        for (pc, offset, before), (site, reg, after) in zip(
            original, case["task_writes"]
        ):
            assert (pc, offset) == (site, reg)
            if before != after:
                differences.append([pc, offset, hex(before), hex(after)])
                last[offset] = after
        assert last == expected
        rows.append(dict(changes=case["changes"], write_differences=differences))
    return dict(scope=__doc__, stock=stock, controlled=baseline, sensitivity=rows)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", required=True, type=Path)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
