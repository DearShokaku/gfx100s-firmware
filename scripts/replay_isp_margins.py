"""Check the GFX100S 2.13 ISP height adjustment, both starts and returned destination.

Replay the recorder metadata fragment, the stage mask, job option setup, geometry,
and device submission. Stage, operation, movie flags, output allocation, scratch
buffers and zero-initialized optional state are controlled inputs. The profile
contains only its packaged prefix. IRQs, ready bits and RTOS success are injected.
No sensor, ISP arithmetic, DMA traffic, or actual image rows are emulated.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

import replay_recorder_row_input as upstream
from replay_movie_events import read_segments_and_profile
from replay_recc_device import CONTEXT, DST, GEO, JOB, MMIO, RAM, SP, SRC, STOP

CFG = JOB + 0x2B68
TABLE = JOB + 0x2C14
TARGET = 0x74000000
AUX = 0x71000000
RAW = 0x20001
MOVIE = 0x84080802
HEIGHTS = (0x0C, 0x96, 0x1C, 0x98, 0x14, 0x9A, 0x24, 0x9C)
REGISTERS = (
    0x08,
    0x0C,
    0x10,
    0x14,
    0x18,
    0x1C,
    0x20,
    0x24,
    0x34,
    0x50,
    0x54,
    0x58,
    0x5C,
    0x6C,
    0x70,
    0x80,
    0x88,
    0x8C,
    0x90,
)


def sample(segments, profile, mode):
    """Keep the first recorder descriptor. A1 requires a synthetic full-height slot."""
    frames = []

    def take(segs, src, geom, cls):
        frames.append((src, geom, cls))
        span, pitch, row_bytes, rows = struct.unpack_from("<4I", src, 0x18)
        return {
            "recc_input": {
                "address": hex(struct.unpack_from("<Q", src, 8)[0]),
                "span": span,
                "pitch": pitch,
                "row_bytes": row_bytes,
                "rows": rows,
            }
        }

    label = "stock_5E" if mode == 0x5E else "A1_full_input_custom_geometry"
    upstream.replay(segments, profile, label, probe=take)
    assert len(frames) == 2
    return frames[0]


def trial(
    segments,
    profile,
    sample,
    stage,
    sub,
    fmt,
    *,
    disable=False,
    selector=None,
    halves=False,
):
    src, geometry, cls = sample
    mode = 0x5E if cls == 4 else 0xA1
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    cpu.reg_write(arm.UC_ARM_REG_C1_C0_2, 0xF << 20)
    cpu.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    for b, n in [
        (0x40000, 0x20000),
        (0x01000000, 0x02A00000),
        (RAM, 0x40000),
        (0x04E08000, 0x7A0000),
        (0xFFF00000, 0x100000),
        (AUX, 0x100000),
    ]:
        cpu.mem_map(b, n)
    for b, data in segments.items():
        cpu.mem_write(b, data)
    cpu.mem_write(0x04E08000, bytes(profile))

    def get(a, f="I"):
        return struct.unpack("<" + f, cpu.mem_read(a, struct.calcsize("<" + f)))

    def put(a, f, *v):
        cpu.mem_write(a, struct.pack("<" + f, *v))

    def reg(i):
        return cpu.reg_read(getattr(arm, "UC_ARM_REG_" + i.upper()))

    def run(start, *args, end=STOP, **kw):
        kw.setdefault("sp", SP)
        kw["lr"] = STOP
        for i, v in enumerate(args):
            if i < 4:
                kw["r" + str(i)] = v
            else:
                put(SP + 4 * (i - 4), "I", v)
        for i, v in kw.items():
            cpu.reg_write(getattr(arm, "UC_ARM_REG_" + i.upper()), v)
        try:
            cpu.emu_start(start, end, count=2500000)
        except unicorn.UcError as exc:
            raise RuntimeError(
                f"{start:#x} stopped at {reg('pc'):#x}, LR {reg('lr'):#x}"
            ) from exc
        assert reg("pc") == end, (hex(start), hex(reg("pc")), hex(reg("lr")))
        return reg("r0")

    def hook(addr, fn):
        def cb(uc, pc, z, _):
            v = fn()
            if v is not None:
                cpu.reg_write(arm.UC_ARM_REG_R0, v)
                cpu.reg_write(arm.UC_ARM_REG_PC, reg("lr"))

        cpu.hook_add(unicorn.UC_HOOK_CODE, cb, begin=addr, end=addr)

    diagnostics = []

    def diag():
        diagnostics.append(
            bytes(cpu.mem_read(reg("r0"), 100))
            .split(b"\0")[0]
            .decode("ascii", errors="replace")
        )
        return 0

    # The scratch-DMA setup is outside this probe. Its destination starts zeroed.
    hook(0x02311548, diag)
    hook(0x023221C8, lambda: 0)
    hook(0x022ACD88, lambda: 0)
    put(0x018C3CF0, "I", 0x04E08000)
    cpu.mem_write(SRC, src)
    cpu.mem_write(DST, src)
    put(DST + 8, "Q", TARGET)
    fp = RAM + 0x24000
    hdr = RAM + 0x22000
    args = RAM + 0x22400
    flags = RAM + 0x21000
    put(fp + 8, "I", RAM + 0x1400)
    put(RAM + 0x1421, "B", mode)
    run(0x02314F30, end=0x02314F64, r4=CONTEXT, r11=fp)
    metadata = get(CONTEXT + 0xE8C, "3I")
    assert metadata == (cls, mode, 12 if cls == 4 else 5)
    if selector is not None:
        put(CONTEXT + 0xE94, "I", selector)
    if cls == 0:
        cpu.mem_write(GEO, geometry)
        hook(0x02295D1C, lambda: GEO)
    else:
        assert bytes(cpu.mem_read(0x02736AA8, 0x120)) == geometry
    if fmt == MOVIE:
        put(DST + 0x18, "4I", 18432 * 4176, 18432, 13824, 4176)
    run(0x02293C0C, DST, fmt)
    destination = bytes(cpu.mem_read(DST, 0x30))
    if halves:
        assert cls == 0
        hook(0x022ACC24, lambda: 1456)
    put(JOB + 11000, "I", JOB + 0xE18)
    put(CONTEXT + 0x8CC, "B", 0x2C)
    put(CONTEXT + 0x8D9, "B", 8)
    run(0x022AB9A4, CONTEXT, stage, flags)
    put(args + 4, "I", hdr)
    put(hdr + 4, "III", AUX, AUX, 0)
    put(CONTEXT + 0x4088, "I", AUX + 0xA0000)
    mask = get(flags)[0]
    assert mask == {3: 0x35CF, 4: 0x7F5CF}[stage]
    if disable:
        put(flags, "I", mask & ~0x1000)

    writes = []

    def store(uc, kind, a, z, v, _):
        if a in (JOB + 0x38, CFG + 0x51, CFG + 0x5B, TABLE + 0x34, 0x029549B0, DST + 8):
            writes.append((reg("pc"), a, v))

    for a, n in ((JOB + 0x38, 4), (CFG, 0xE2), (DST + 8, 4), (0x029549B0, 4)):
        cpu.hook_add(unicorn.UC_HOOK_MEM_WRITE, store, begin=a, end=a + n - 1)
    run(0x022B41D0, CONTEXT, flags, args, JOB, 0)
    run(0x022B1664, CONTEXT, flags, JOB, sub, 0)
    run(0x022B2CBC, CONTEXT, sub, SRC, 0, DST, JOB + 0xE18, JOB, JOB + 0xD10, CFG)
    run(0x022ACCC4, JOB)
    kind = get(CFG, "B")[0]
    assert kind == (4 if sub == 2 else 1) and get(CFG + 0xA2, "B") == (1,)
    enabled = int(not disable and (selector is None or selector < 40))
    assert get(JOB + 0x38) == (JOB + 0x584 if enabled else 0,)
    assert (0x022B35D4, CFG + 0x51, enabled) in writes
    assert (0x022B366C, CFG + 0x5B, int(sub == 1)) in writes
    assert get(CFG + 0x16, "B") == (0,)
    before = [get(CFG + i, "H")[0] for i in HEIGHTS]
    origins = get(CFG + 0x9E, "2H")
    assert run(0x021E951C, CFG, TABLE, JOB, JOB + 0xD10) == 0
    after = [get(CFG + i, "H")[0] for i in HEIGHTS]
    assert get(CFG + 0x9E, "2H") == origins
    phase = get(TABLE + 0x34, "H")[0]
    expected_phase = (31 + enabled + 7 * int(sub == 1)) % 4 if kind == 1 else 0
    assert phase == expected_phase
    assert (0x021E9930 if kind == 1 else 0x021E9DD4, TABLE + 0x34, phase) in writes
    extra = 12 if phase else 0
    assert all(b + extra == a for b, a in zip(before, after))
    heights = (1112, 1092) if cls == 4 else (1456, 1456) if halves else (0, 0)
    assert tuple(before) == heights * 4 and origins == (heights[0], heights[0])

    starts = []

    def start(uc, kind, a, z, v, _):
        if v == 1:
            starts.append({i: get(MMIO + i)[0] for i in REGISTERS})

    def ready(uc, kind, a, z, v, _):
        if a == MMIO:
            put(a, "I", 1)
        if a == MMIO + 0x94:
            put(a, "I", 0x111)

    cpu.hook_add(unicorn.UC_HOOK_MEM_WRITE, start, begin=MMIO + 4, end=MMIO + 7)
    cpu.hook_add(unicorn.UC_HOOK_MEM_READ, ready, begin=MMIO, end=MMIO + 0x97)
    # Power, optional tuning, RTOS synchronization, IRQ registration and logging.
    for pc in (
        0x011F7820,
        0x011F79F8,
        0x022AD244,
        0x023120C8,
        0x023120D8,
        0x012B92F0,
        0x011E8BA8,
        0x011E8CA8,
    ):
        hook(pc, lambda: 0)
    hook(0x012B6094, lambda: 0x24)
    completed = []

    def complete():
        completed.append(len(starts))
        return 0

    hook(0x022B6CD0, complete)
    run(0x022B7BB4, CONTEXT, CFG, SRC, 0, DST, JOB, end=0x012B64BC)
    assert reg("r0") == 0x30 and reg("lr") == 0x022B7D68
    wait = cpu.context_save()
    run(0x021E922C, sp=SP - 0x2000)
    assert not completed
    run(0x021E922C, sp=SP - 0x2000)
    assert completed == [2] and len(starts) == 2
    cpu.context_restore(wait)
    put(reg("r1"), "I", 0x10)
    cpu.reg_write(arm.UC_ARM_REG_R0, 0)
    cpu.emu_start(reg("lr"), STOP, count=50000)
    assert reg("pc") == STOP and reg("r0") == 1
    assert bytes(cpu.mem_read(SRC, 0x30)) == src
    assert bytes(cpu.mem_read(DST + 16, 0x20)) == destination[16:]
    if kind == 4:
        assert (0x021EA198, 0x029549B0, 0) in writes
    pitch = get(DST + 0x1C)[0] * (2 if fmt == MOVIE else 1)
    delta = get(DST + 8, "Q")[0] - TARGET
    assert delta == phase * pitch and (0x022B7E18, DST + 8, TARGET + delta) in writes
    for idx, r in enumerate(starts):
        assert r[0x08] & 7 == (0 if kind == 4 else 1)
        assert r[0x0C] | ((r[0x10] & 3) << 32) == get(SRC + 8, "Q")[0]
        assert r[0x14] == get(SRC + 0x1C)[0] and r[0x20] == 3888
        assert r[0x70] == TARGET and r[0x80] == pitch
        assert all(r[k] >> 16 == heights[idx] + extra for k in (0x18, 0x24, 0x50, 0x5C))
        assert r[0x1C] >> 16 == idx * origins[0]
        assert r[0x54] >> 16 == (idx * origins[1] if kind == 4 else 0)
        assert (r[0x8C] >> 24) & 1 == int(kind == 4)
    return {
        "mode": hex(mode),
        "stage": stage,
        "subop": sub,
        "format": hex(fmt),
        "metadata_class_mode_selector": metadata,
        "selector_override": selector,
        "geometry_override": cls == 0,
        "halves_override": halves,
        "stage_mask": hex(get(flags)[0]),
        "kind": kind,
        "cfg_51": enabled,
        "cfg_5b": int(sub == 1),
        "phase_table_34": phase,
        "height_before": before,
        "height_after": after,
        "extra": extra,
        "second_origins": origins,
        "writes": [[hex(pc), hex(a), hex(v)] for pc, a, v in writes],
        "start_registers": [{hex(k): hex(v) for k, v in r.items()} for r in starts],
        "target_pointer_delta": delta,
        "target_descriptor_rows": get(DST + 0x24)[0],
        "diagnostics": diagnostics,
    }


def main():
    if not __debug__:
        raise RuntimeError("Run without -O for firmware assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    segments, profile = read_segments_and_profile(parser.parse_args().dat)
    stock = sample(segments, profile, 0x5E)
    custom = sample(segments, profile, 0xA1)
    cases = {}
    for i in (0, 1):
        for disable in (False, True):
            cases[f"raw_subop_{i}_mask_1000_{int(not disable)}"] = trial(
                segments, profile, stock, 3, i, RAW, disable=disable
            )
    for s in (39, 40):
        cases[f"raw_selector_{s}"] = trial(
            segments, profile, stock, 3, 0, RAW, selector=s
        )
    for name, src, halves in [
        ("5e", stock, False),
        ("a1", custom, False),
        ("a1_halves", custom, True),
    ]:
        for disable in (False, True):
            cases[f"movie_{name}_mask_1000_{int(not disable)}"] = trial(
                segments, profile, src, 4, 2, MOVIE, disable=disable, halves=halves
            )
    cases["raw_a1_halves"] = trial(segments, profile, custom, 3, 0, RAW, halves=True)
    cases["raw_a1_halves_without_1000"] = trial(
        segments, profile, custom, 3, 0, RAW, halves=True, disable=True
    )
    print(
        json.dumps(
            {
                "inputs": "Movie flags +8cc=0x2c and +8d9=8. Manual stage/subop pairs. RAW target copies source layout. Movie target is 18432 pitch, 13824 row bytes, 4176 rows.",
                "limits": "Profile beyond 0x72000 and optional processing state are zero. Scratch DMA, tuning, locks, power and interrupt delivery are modeled. A1 slots and geometry are synthetic. Register writes do not demonstrate physical bus reads or output rows.",
                "register_base": hex(MMIO),
                "height_offsets": [hex(i) for i in HEIGHTS],
                "cases": cases,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
