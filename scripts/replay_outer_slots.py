"""GFX100S 2.13 route 3, two-plane write requests and recorder slot metadata.

Force the second pool, matching mode, zoom (12,8), task and driver readiness.
Use the stock address bank, even for deliberately oversized A1 descriptors.
RTOS/clock services return success and the CCDIF poll is clear. Observe the
full call at 0x024D3ED4, then independently execute the event fragment and
a conditional slot consumer. No capture IRQ, DMA, pixels or time are modeled.
The 58-byte mode geometry and 32-byte two-plane rows are independent probes.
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


def setup(segments, profile, mode):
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
        u.ctl_flush_tb()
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
    put(0x02FECD64, "B", 3)
    put(MODE, "B", mode)
    put(0x035059C0, "B", 1)
    put(0x0350FD60, "B", mode)
    put(0x02D91F80, "B", 3)
    put(0x0354CB08, "B", 1)
    put(MODE + 0x60, "II", 12, 8)
    return u, put, get, read, run


def case(segments, profile, mode, rectangles=None, geometry=None, *, consume=None):
    u, put, get, read, run = setup(segments, profile, mode)
    bank = RAM + 0x1000
    run(0x0232CF20, R0=bank - 0x10)
    run(0x024D0564, R0=bank, R1=mode)
    count, slot = get(0x02DA5730, "II")
    assert (count, slot) == (10, 0x03440E90)
    primary, pcap = get(bank + 512, "QI")
    secondary, scap = get(bank, "QI")
    assert (primary, secondary) == (0xC0DF2000, 0xBB020080)
    assert (pcap, scap) == (10551296, 19242880)
    idx = get(MODE_ROWS + mode * 12 + 1, "B")[0]
    rect = GEOMETRY + idx * 32
    tab = 0x0275B60C + idx * 58
    if rectangles is not None:
        put(rect, "8I", *rectangles)
    if geometry:
        offset, value = geometry
        put(tab + offset, "B" if offset == 0x37 else "H", value)
    x, y, h, w, bx, by, bh, bw = get(rect, "8I")
    writes = []
    lookups = []
    status = []

    def monitor(uc, access, addr, size, value, user):
        if access == unicorn.UC_MEM_WRITE:
            assert size == 4 and uc.reg_read(arm.UC_ARM_REG_PC) == 0x5AF98
            writes.append((addr, value))
        else:
            put(addr, "I", 0)

    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, monitor, begin=CCD, end=PREC + 0x200)
    u.hook_add(unicorn.UC_HOOK_MEM_READ, monitor, begin=CCD + 0x204, end=CCD + 0x207)

    def observe(uc, pc, size, user):
        if pc == 0x024D3F60:
            lookups.append(get(read(11) - 0x24, "4I"))
        elif pc == 0x0235EAD4:
            assert (read(0), read(2)) == (1, DESCRIPTOR)
        elif pc == 0x024D3914:
            assert read(0) == 0
            lookups.append(hex(uc.reg_read(arm.UC_ARM_REG_LR)))
        elif pc == 0x024D3B44:
            lookups.append(hex(pc))
        elif pc in (0x021F35A8, 0x021F35B8):
            status.append(read(0))
        elif pc == 0x011B4B20:
            assert read(1) == 0 and get(read(2), "4H") == (bx, aligned, by, bh)

    aligned = ((bw + 127) // 128) * 128
    for pc in (
        0x024D3F60,
        0x0235EAD4,
        0x024D3914,
        0x024D3B44,
        0x021F35A8,
        0x021F35B8,
        0x011B4B20,
    ):
        u.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)
    run(0x024D3ED4, R0=mode)
    outer_w, outer_h = get(tab, "2H")
    assert lookups == ["0x24d40f4", (0, 0, outer_h, outer_w), "0x24d3b44"]
    a_pitch = 256 * ((w + 127) // 128)
    b_pitch = 2 * aligned
    assert get(DESCRIPTOR, "2Q5I") == (primary, primary, x, y, h, w, a_pitch)
    assert get(DESCRIPTOR + 0x38, "2Q5I") == (
        secondary,
        secondary,
        bx,
        by,
        bh,
        bw,
        b_pitch,
    )
    for i in range(count):
        address = get(bank + 16 * i, "Q")[0]
        assert get(slot + 64 * i + 0x18, "Q4I") == (address, bh, bw, bh, aligned)
    assert get(slot, "Q4I") == (primary, h, w, h, a_pitch // 2)
    assert get(0x02D91F80 + 0x188, "QI") == (secondary, b_pitch * bh)
    values = dict(writes)
    assert len(writes) == len(values)
    assert values[CCD + 0x50] == primary and values[CCD + 0x58] == a_pitch
    assert values[CCD + 0x84] == secondary and values[CCD + 0x8C] == b_pitch
    assert values[CCD + 0x40] == 1 and values[CCD + 0x80] == values[CCD + 0x88] == 0
    # The secondary setter checks Y, but emits only H at +7C.
    assert status == [
        0 if w and h else 0xFFFFFFE2,
        0 if bw and bh and by < 0x4000 else 0xFFFFFFE2,
    ]
    if status[0]:
        assert CCD + 0x44 not in values and CCD + 0x48 not in values
    else:
        assert (values[CCD + 0x44], values[CCD + 0x48]) == (
            (x << 16) | w,
            (y << 16) | h,
        )
    if status[1]:
        assert CCD + 0x78 not in values and CCD + 0x7C not in values
    else:
        assert (values[CCD + 0x78], values[CCD + 0x7C]) == ((bx << 16) | aligned, bh)

    event = RAM + 0x4000
    run(0x024D86F8, 0x024D8788, R4=event, R5=0, R11=RAM + 0x42000)
    address, top, bottom, left, right, pitch, span = get(event + 8, "Q4H2I")
    assert (address, pitch, span) == (secondary, b_pitch, bh * b_pitch)
    mid_y, mid_w, mid_h = get(tab + 0x16, "3H")
    active_y, _, active_h = get(tab + 0x1E, "3H")
    assert (top, top + bottom, left, right) == (
        active_h // 2 + active_y - mid_y,
        mid_h,
        mid_w // 2,
        mid_w // 2,
    )

    # Exercise a distinct, explicitly enabled consumer of a ready slot.
    put(0x02D91F80 + 0x238, "B", 1)
    put(slot + 0x30, "B", 3)
    arg = run(0x024D39B0, 0x0235F2D8)
    ptr, nrows, cols, step = get(arg, "Q3I")
    extra = get(tab + 0x37, "B")[0]
    assert (ptr, nrows, cols, step) == (secondary, bh + extra, aligned, aligned)
    assert lookups[-2:] == ["0x24d8704", "0x24d39e4"]
    assert values[CCD + 0x20] == values[PREC + 0x18]
    assert values[CCD + 0x30] == values[PREC + 0x24]
    if consume is not None:
        # Continue in the same ARM context before 0x0235F2D8 consumes the job.
        return consume(
            u, arg, (ptr, nrows, cols, step), (secondary, scap), (pitch, span)
        )
    return dict(
        mode=hex(mode),
        row=idx,
        outer_wh=(outer_w, outer_h),
        table_38=get(tab + 0x38, "B")[0],
        middle_yh=(mid_y, mid_h),
        remaining_if_consecutive=outer_h - y - h - bh,
        geometry_probe=geometry,
        primary_xywh=(x, y, w, h),
        secondary_xywh=(bx, by, bw, bh),
        setter_results=[hex(v) for v in status],
        secondary_slot_active_and_allocated_wh=(bw, bh, aligned, bh),
        ccdif_prec_y_height=[
            (v >> 16, v & 0xFFFF) for v in (values[CCD + 0x20], values[CCD + 0x30])
        ],
        event=dict(
            address=hex(address),
            split=(top, bottom, left, right),
            pitch=pitch,
            span=span,
            available=scap,
            remaining=scap - span,
        ),
        separate_consumer=dict(address=hex(ptr), rows=nrows, extra=extra),
        writes={hex(a): hex(v) for a, v in writes},
    )


def replay(segments, profile):
    stock = {hex(m): case(segments, profile, m) for m in [0x5E, 0x5F, 0x71, 0xA1]}
    assert stock["0x5e"]["event"]["split"] == (1104, 1104, 1943, 1943)
    assert stock["0x5e"]["separate_consumer"]["rows"] == 2222
    assert stock["0xa1"]["event"]["split"] == (1456, 1456, 1943, 1943)
    assert stock["0xa1"]["event"]["span"] == 0
    assert [
        x["primary_xywh"][1] + x["primary_xywh"][3] - x["secondary_xywh"][1]
        for x in stock.values()
    ] == [0, -100, 0, 0]
    # 0x71 selects the other non-empty rectangle row. It prevents a
    # generalization from just the two UHD modes to arbitrary inputs.
    for key, delta, remaining in (("0x5e", 0, 4), ("0x5f", 0, 4), ("0x71", 16, 0)):
        item = stock[key]
        _, y, _, h = item["primary_xywh"]
        assert y == item["table_38"]
        assert item["middle_yh"][0] - y - h == delta
        assert item["remaining_if_consecutive"] == remaining

    # The emulated rectangle row stores X, Y, H, W for each plane.
    def probe(y=44, h=2912, width=3882, primary=(0, 16, 28, 3968), geometry=None):
        return case(segments, profile, 0xA1, primary + (0, y, h, width), geometry)

    pair = probe()
    probes = dict(
        pair=pair,
        secondary_only=probe(primary=(0, 0, 0, 0)),
        primary_0_44=probe(primary=(0, 0, 44, 3968)),
        primary_0_28=probe(primary=(0, 0, 28, 3968)),
        secondary_y0=probe(0),
        secondary_y28=probe(28),
        secondary_y16383=probe(16383),
        secondary_y16384=probe(16384),
        secondary_h2940=probe(h=2940),
        secondary_h2956=probe(h=2956),
        secondary_width3968=probe(width=3968),
    )
    for k in (
        "secondary_y0",
        "secondary_y28",
        "secondary_y16383",
        "secondary_width3968",
    ):
        assert (
            probes[k]["writes"] == pair["writes"]
            and probes[k]["event"] == pair["event"]
        )
    assert probes["secondary_y16384"]["setter_results"] == ["0x0", "0xffffffe2"]
    assert probes["secondary_only"]["setter_results"] == ["0xffffffe2", "0x0"]
    assert pair["event"]["remaining"] == -3866752 and pair["setter_results"] == [
        "0x0",
        "0x0",
    ]
    controls = {}
    for offset, value in (
        (2, 2954),
        (6, 18),
        (10, 2938),
        (0x16, 42),
        (0x1A, 2910),
        (0x1E, 42),
        (0x22, 2910),
        (0x37, 4),
    ):
        data = probe(geometry=(offset, value))
        controls[hex(offset)] = data
        assert data["event"]["span"] == pair["event"]["span"]
        if offset in (2, 0x16, 0x1A, 0x1E, 0x22):
            assert data["writes"] == pair["writes"]
        if offset in (2, 6, 10, 0x37):
            assert data["event"] == pair["event"]
    return dict(
        scope=__doc__,
        stock=stock,
        synthetic_pairs=probes,
        single_changes_to_58_byte_geometry=controls,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", required=True, type=Path)
    if not __debug__:
        parser.error("Enable assertions.")
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
