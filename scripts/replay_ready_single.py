"""Replay the GFX100S 2.13 single-plane alternative up to 0x0235F2D8.

Force the second pool, a matching mode, zoom (12,8), driver readiness and
one ready slot at a time. Suppress the second address bank at the allocator
input. A1 rectangles and optional repartitioning exist in emulated RAM only.
The two consumers are independent fragments. No pixel DMA, completion IRQ,
real allocation, concurrent users, recording session or timing is modeled.
"""

import argparse
import json
import struct
from pathlib import Path

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_sensor_windows import CFG, RAM, MODE, CCD, PREC
from replay_slot_geometry import DESCRIPTOR, GEOMETRY, MODE_ROWS


from replay_recorder_slots import slot_cpu
from outer_rows import PITCH, OUTER, RAW_X

DIRECTORY = 0x02734DA0
TYPE = 0x19
WORK = 0x92940


def plan(segments, prefix=0):
    """Fit eight hypothetical records in two populated type-0x19 ranges."""
    if prefix not in (0, 540800):
        raise ValueError("Choose a bare frame or the stock route-3 prefix")
    cpu = slot_cpu(segments)

    def get(a, fmt):
        return struct.unpack("<" + fmt, cpu.mem_read(a, struct.calcsize("<" + fmt)))

    for route in range(9):
        n, p = get(DIRECTORY + 8 * (route * 33 + TYPE), "H2xI")
        assert (n, p) == ((10, 0x02725320) if route >= 3 else (0, 0))
    records = [get(p + 48 * i + 16, "QI") for i in range(n)]
    assert {size for _, size in records} == {19783680}
    starts = tuple(records[i][0] for i in range(2))
    assert starts == (0xBAF9C000, 0x101000000)
    size = records[0][1]
    assert [base for base, _ in records] == [
        starts[i % 2] + size * (i // 2) for i in range(n)
    ]
    # Protect the nominal descriptor span (including the 16-column X bias).
    anchor = (prefix + OUTER * PITCH + RAW_X * 2 + PITCH - 1) // PITCH
    capacity = (anchor * PITCH + WORK + 4095) & ~4095
    count, remainder = divmod(5 * size, capacity)
    assert count == 4
    slots = []
    for i in range(2 * count):
        base = starts[i % 2] + capacity * (i // 2)
        assert base % 4096 == 0 and base + capacity <= starts[i % 2] + size * 5
        slots.append((base, capacity, base + prefix))
    return dict(
        prefix=prefix,
        scratch_row=anchor,
        bytes_per_bank=size * 5,
        unassigned_per_bank=remainder,
        slots=slots,
    )


def case(segments, profile, mode, rect=None, route=3, proposal=None, change=None):
    u = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for base, size in (
        (0x40000, 0x20000),
        (0x1000000, 0x2800000),
        (CFG, len(profile)),
        (CFG + 0x720000, 0x3000),
        (RAM, 0x50000),
        (CCD, 0x3000),
        (0xFFFF1000, 4096),
    ):
        u.mem_map(base, size)
    for base, data in segments.items():
        u.mem_write(base, data)
    u.mem_write(CFG, bytes(profile))

    def put(a, f, *v):
        u.mem_write(a, struct.pack("<" + f, *v))

    def get(a, f):
        return struct.unpack("<" + f, u.mem_read(a, struct.calcsize("<" + f)))

    def read(i):
        return u.reg_read(arm.UC_ARM_REG_R0 + i)

    def run(start, end=RAM, **regs):
        for k, v in {"SP": RAM + 0x4F000, "LR": RAM, **regs}.items():
            u.reg_write(getattr(arm, "UC_ARM_REG_" + k), v)
        try:
            u.emu_start(start, end, count=500000)
        except unicorn.UcError as exc:
            raise RuntimeError(
                f"{mode:#x} at {u.reg_read(arm.UC_ARM_REG_PC):#x}"
            ) from exc
        assert u.reg_read(arm.UC_ARM_REG_PC) == end, hex(u.reg_read(arm.UC_ARM_REG_PC))
        return read(0)

    def bypass(uc, pc, size, user):
        uc.reg_write(arm.UC_ARM_REG_R0, 0)
        uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (0x01328EE4, 0x01328F1C, 0x012B8F14, 0x012B8F60, 0x011F7820):
        u.hook_add(unicorn.UC_HOOK_CODE, bypass, begin=pc, end=pc)
    put(0x018C3CF0, "I", CFG)
    put(0x02FECD64, "B", route)
    put(MODE, "B", mode)
    put(0x035059C0, "B", 1)
    put(0x0350FD60, "B", mode)
    put(0x02D91F80, "B", 3)
    put(0x0354CB08, "B", 1)
    put(MODE + 0x60, "II", 12, 8)
    bank = RAM + 0x1000
    run(0x0232CF20, R0=bank - 0x10)
    count = get(bank + 0x400, "I")[0]
    assert count == (10 if route == 3 else 8) and get(bank + 512, "Q")[0]
    # Select 0x024D0584, preserving the first address bank unless a
    # repartition is under test. The normal route-3 bank has both addresses.
    put(bank + 512, "Q", 0)
    directory = DIRECTORY + 8 * (route * 33 + TYPE)
    if proposal:
        assert route == 3 and mode == 0xA1
        records = RAM + 0x20000
        slots = proposal["slots"]
        count = len(slots)
        u.mem_write(bank, bytes(0x400))
        put(bank + 0x400, "I", count)
        put(directory, "H2xI", count, records)
        for i, (base, size, address) in enumerate(slots):
            put(bank + 16 * i, "QI", address, size - (address - base))
            # Only offsets +0x10/+0x18 are consumed by the interval lookup.
            put(records + 48 * i + 16, "QI", base, size)
    run(0x024D0564, R0=bank, R1=mode)
    n, slot = get(0x02DA5730, "II")
    assert n == count
    row = get(MODE_ROWS + mode * 12 + 1, "B")[0]
    tab = 0x0275B60C + row * 58
    target = GEOMETRY + 32 * row
    if rect:
        assert mode == 0xA1 and get(target, "8I") == (0,) * 8
        put(target, "4I", *rect)
    if change:
        off, v = change
        put(tab + off, "B" if off == 0x37 else "H", v)
    x, y, h, w = get(target, "4I")
    first_y = get(tab + 6, "H")[0]
    extra = get(tab + 0x37, "B")[0]
    writes = []
    selected = []

    def observe(uc, pc, size, data):
        if pc == 0x024D3AA8:
            selected.append("primary")
        elif pc == 0x024D3A0C:
            selected.append((read(8) + (read(9) << 32), read(4)))
        elif pc == 0x0235EAD4:
            assert read(0) == 0 and read(2) == DESCRIPTOR

    for pc in (0x024D3AA8, 0x024D3A0C, 0x0235EAD4):
        u.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)

    def monitor(uc, access, addr, size, value, user):
        if access == unicorn.UC_MEM_WRITE:
            writes.append((addr, value))
        else:
            put(addr, "I", 0)

    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, monitor, begin=CCD, end=PREC + 0x200)
    u.hook_add(unicorn.UC_HOOK_MEM_READ, monitor, begin=CCD + 0x204, end=CCD + 0x207)
    run(0x024D3ED4, R0=mode)
    address = get(bank, "Q")[0]
    pitch = 8192 if mode in (0x5E, 0x5F) else ((w + 127) // 128) * 256
    assert get(DESCRIPTOR, "2Q5I") == (address, address, x, y, h, w, pitch)
    assert get(DESCRIPTOR + 0x38, "2Q") == (0, 0)
    regs = dict(writes)
    assert (
        regs[CCD + 0x40] == 1
        and regs[CCD + 0x50] == address
        and regs[CCD + 0x58] == pitch
    )
    if h:
        assert regs[CCD + 0x48] == (y << 16) | h
    else:
        assert CCD + 0x48 not in regs

    def lookup(addr):
        return run(0x022950B8, R0=addr & 0xFFFFFFFF, R1=addr >> 32, R2=TYPE)

    results = []
    for i in range(count if proposal else 1):
        ptr = slot + i * 64
        src, capacity = get(bank + i * 16, "QI")
        assert get(ptr, "Q4IQ4I") == (src, h, w, h, pitch // 2, 0, 0, 0, 0, 0)
        event = RAM + 0x4000
        run(0x024D86F8, 0x024D8788, R4=event, R5=i, R11=RAM + 0x42000)
        raw, hi, lo, _, _, step, span = get(event + 8, "Q4H2I")
        assert (raw, step, span) == (src, pitch, pitch * h)
        assert hi + lo == get(tab + 0x1A, "H")[0]
        # Supply readiness and enable only this alternate consumer.
        put(0x02D91F80 + 0x238, "B", 1)
        put(ptr + 0x30, "B", 3)
        selected.clear()
        arg = run(0x024D39B0, 0x0235F2D8)
        start, rows, cols, stride, flag, kind = get(arg, "Q3IB3xI")
        assert read(1) == 0x024D3EB4 and get(ptr + 0x34, "I")[0] & 2
        delta = first_y - y
        expected = src + ((pitch * delta) & 0xFFFFFFFF)
        before_extra = (h - delta) & 0xFFFFFFFF
        assert selected == ["primary", (expected, before_extra)]
        assert (start, rows, cols, stride, flag, kind) == (
            expected,
            (before_extra + extra) & 0xFFFFFFFF,
            pitch // 2,
            pitch // 2,
            0,
            1,
        )
        fits = (
            pitch > 0
            and h > 0
            and start >= src
            and start + rows * pitch <= src + capacity
        )
        record = lookup(src)
        end_record = lookup(src + span - 1) if span else None
        if proposal:
            base, size, addr = slots[i]
            workspace = base + proposal["scratch_row"] * PITCH
            assert src == addr and fits and record == records + 48 * i
            assert src + span + RAW_X * 2 <= workspace
            assert lookup(workspace + WORK - 1) == record == end_record
            assert lookup(base + size - 1) == record and lookup(base + size) != record
        elif route in (0, 1):
            assert not record and not end_record and fits
        else:
            assert record == 0x02725320
            if span > capacity:
                assert not fits and record != end_record
        results.append(
            dict(
                slot=i,
                address=hex(src),
                available=capacity,
                event_halves=[hi, lo],
                event_span=span,
                lookup_first=hex(record),
                lookup_last=hex(end_record) if end_record is not None else None,
                consumer_address=hex(start),
                consumer_rows=rows,
                consumer_step=2 * stride,
                consumer_kind=kind,
                consumer_fits=bool(fits),
                consumer_end_minus_event_end=(start + pitch * rows - src - span)
                if pitch
                else None,
            )
        )
        # No callback or slot release is being claimed. Reset the ready control.
        put(ptr + 0x30, "B", 0)
    return dict(
        mode=hex(mode),
        route=route,
        original_geometry=rect is None and change is None,
        primary_xywh=(x, y, w, h),
        first_ccd_y=first_y,
        extra=extra,
        row_delta=first_y - y,
        primary_pitch=pitch,
        table_probe=change,
        slot_count=count,
        slots=results,
    )


def replay(segments, profile):
    def a1(y, h, **kw):
        return case(segments, profile, 0xA1, (0, y, h, 3968), **kw)

    original = {hex(m): case(segments, profile, m) for m in (0x5E, 0x5F, 0x71, 0xA1)}
    assert [c["slots"][0]["consumer_rows"] for c in original.values()] == [
        48,
        48,
        20,
        0xFFFFFFF0,
    ]
    probes = dict(
        outer=a1(0, 2956),
        first=a1(16, 2940),
        ccd_shift=a1(0, 2956, change=(6, 24)),
        middle_shift=a1(0, 2956, change=(0x16, 36)),
        extra4=a1(0, 2956, change=(0x37, 4)),
        route0=a1(0, 2956, route=0),
        route1=a1(0, 2956, route=1),
    )
    first = probes["outer"]["slots"][0]
    assert first["event_halves"] == [1456, 1456]
    assert dict(first, event_halves=[1464, 1448]) == probes["middle_shift"]["slots"][0]
    assert probes["ccd_shift"]["slots"][0]["event_halves"] == first["event_halves"]
    assert [
        probes[k]["slots"][0]["consumer_rows"]
        for k in ("outer", "first", "ccd_shift", "extra4")
    ] == [2940, 2940, 2932, 2944]
    layouts = []
    for prefix in (0, 540800):
        proposal = plan(segments, prefix)
        layouts.append(dict(layout=proposal, consumer=a1(0, 2956, proposal=proposal)))
    return dict(
        scope=__doc__,
        single_bank_stock_rows=original,
        single_bank_controls=probes,
        private_repartitions=layouts,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
