"""Trace GFX100S 2.13 diagnostic RAW and CCDIF / PREC rectangles, in xywh order.

Unicorn runs operation 0x8B with the 0x15C8 mailbox staged for IMGDC state 4.
The previous mode is set to 0x7E. Resume after asynchronous work at 0x024DB848
and 0x024DBA94, assuming a ready channel. Skip the physical mode switch, return
success for locks and clock requests, and supply a clear 0xFFF6C204 poll.
The separate preset probe uses the same driver pair. No DMA or optical data
is present. The HD comparisons exercise only the diagnostic route.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile

CFG, RAM, MODE = 0x04E08000, 0x70000000, 0x033CF4E8
CCD, PREC = 0xFFF6C000, 0xFFF6E000
RAW = 0x80000000


def replay(segments, profile, mode, key80=0, c6=0):
    u = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for base, size in (
        (0x40000, 0x20000),
        (0x1000000, 0x2800000),
        (CFG, len(profile)),
        (CFG + 0x720000, 0x3000),
        (RAM, 0x10000),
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

    def reg(i):
        return u.reg_read(arm.UC_ARM_REG_R0 + i)

    def xywh(a):
        x, y, h, w = get(a, "4I")
        return x, y, w, h

    def run(start, end, *args):
        if args:
            for i, v in enumerate(args):
                u.reg_write(arm.UC_ARM_REG_R0 + i, v)
            u.reg_write(arm.UC_ARM_REG_SP, RAM + 0xF000)
            u.reg_write(arm.UC_ARM_REG_LR, RAM)
        try:
            u.emu_start(start, end, count=500000)
        except unicorn.UcError as exc:
            raise RuntimeError(
                f"{mode:#x} at {u.reg_read(arm.UC_ARM_REG_PC):#x}"
            ) from exc
        assert u.reg_read(arm.UC_ARM_REG_PC) == end, (
            hex(start),
            hex(u.reg_read(arm.UC_ARM_REG_PC)),
        )
        return reg(0)

    put(0x018C3CF0, "I", CFG)
    put(MODE, "B", 0x7E)
    assert profile[0x80] == profile[0xC6] == 0
    put(CFG + 0x80, "B", key80)
    put(CFG + 0xC6, "B", c6)
    selectors = get(0x0275AC90, "16B")
    index = selectors.index(mode) if mode in selectors else None
    if index is not None:
        put(CFG + 0xAC, "B", index)

    def bypass(uc, pc, size, user):
        uc.reg_write(arm.UC_ARM_REG_R0, 0)
        uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (0x01328EE4, 0x01328F1C, 0x012B8F14, 0x012B8F60, 0x011F7820):
        u.hook_add(unicorn.UC_HOOK_CODE, bypass, begin=pc, end=pc)

    # For comparisons absent from the selector table, replace only the
    # result of 0x0239019C before the descriptor builder consumes it.
    run(0x0220823C, 0x022082C0, 0x8B)
    assert reg(0) == selectors[get(CFG + 0xAC, "B")[0]]
    if index is None:
        u.reg_write(arm.UC_ARM_REG_R0, mode)
    run(0x022082C0, 0x022081A8)
    # The later zoom selection can move both horizontal origins together.
    split_rect = xywh(reg(11) - 0x3C)
    span, pitch, w, h = get(reg(11) - 0x2C, "4I")
    assert pitch == 2 * ((w + 127) & ~127) and span == pitch * h
    run(0x022081A8, 0x024B8BF0)
    msg, packet, n = reg(0), reg(1), reg(2)
    assert (msg, n) == (0x15C8, 56) and get(packet + 2, "B") == (mode,)
    top, bottom, left, right = get(packet + 0x14, "4H")
    assert (top, left) == (
        split_rect[1] + split_rect[3] // 2,
        split_rect[0] + split_rect[2] // 2,
    )
    assert (left + right, top + bottom) == (w, h) and get(packet + 0x1C, "2I") == (
        pitch,
        span,
    )
    put(0x034E9A00, "H", msg)
    u.mem_write(0x034E9A10, bytes(u.mem_read(packet, n)))
    run(0x024B8B44, 0x024DB7E0, 0x028DF7FC, 4, msg)
    assert get(0x0337A1EE, "B") == (mode,) and get(0x0337A221, "B") == (c6,)
    run(0x024DB848, 0x024DB9AC)
    assert get(reg(11) - 0x54 + 9, "B") == (mode,)
    selection = get(MODE + 0x60, "2I")
    request_yh = reg(6), reg(4)
    y_size = get(0x0337A5D0, "2I")

    writes = []

    def observe(uc, access, addr, size, value, user):
        if CCD + 0x1C <= addr <= CCD + 0x58 or PREC + 0x14 <= addr <= PREC + 0x24:
            assert size == 4 and uc.reg_read(arm.UC_ARM_REG_PC) == 0x5AF98
            writes.append((addr, value))

    def complete(uc, access, addr, size, value, user):
        put(addr, "I", 0)

    u.hook_add(unicorn.UC_HOOK_MEM_READ, complete, begin=CCD + 0x204, end=CCD + 0x207)
    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, observe, begin=CCD, end=PREC + 0x24)
    put(0x02D91F80, "B", 3)
    put(0x0354CB08, "B", 1)
    # No forced dirty flags, window coordinates or device handle.
    run(0x024DBA94, 0x0235EAD4)
    desc = reg(2)
    primary = xywh(desc + 16)
    assert get(desc, "2Q") == (RAW, RAW) and get(desc + 32, "I") == (pitch,)
    assert get(MODE, "B") == (mode,) and get(MODE + 0x60, "2I") == selection
    run(0x0235EAD4, 0x0235EB88)
    assert reg(2) == get(0x02DA3E50, "B")[0] | 0x79
    run(0x0235EB88, 0x0235EBE4)
    assert get(0x0328AC90, "I") == (0x6D,)

    def window(a):
        x, w, y, h = get(a, "4H")
        return x, y, w, h

    assert window(0x0328ACB0) == primary == xywh(0x02D92158)
    first, second = window(0x0328ACD0), window(0x0328ACD8)
    assert run(0x0235EBE4, 0x024DBD00) == 0
    assert get(0x02D91F8C, "I") == (0x024DB438,)

    def packed(a, r):
        x, y, w, h = r
        return [(a, (x << 16) | w), (a + 4, (y << 16) | h)]

    assert writes == packed(CCD + 0x44, primary) + packed(CCD + 0x1C, first) + packed(
        CCD + 0x2C, second
    ) + packed(PREC + 0x14, first) + packed(PREC + 0x20, second) + [
        (CCD + 0x4C, 0),
        (CCD + 0x50, RAW),
        (CCD + 0x54, 0),
        (CCD + 0x58, pitch),
        (CCD + 0x40, 1),
    ]
    assert get(0x02954C80, "I") == get(0x01A41004, "I") != (0,)

    # Re-query the coordinate functions in the resulting mode state.
    (row,) = get(0x028DE98D + 12 * mode, "B")
    table = 0x0275B60C + 58 * row
    ptr = RAM + 0x100

    def rect(pc, *args):
        run(pc, RAM, mode, *args, ptr)
        return xywh(ptr)

    outer = rect(0x02398E44)
    a, b = rect(0x02399E2C), rect(0x0239A02C)
    middle = rect(0x0239A0D0)
    work = rect(0x0239A17C, 0)
    relative = rect(0x0239A17C, 1)
    dx, dy = (run(pc, RAM, mode) for pc in (0x02398F98, 0x02399000))
    assert outer == (0, 0, *get(table, "2H")) and middle == get(table + 0x14, "4H")
    assert (
        relative
        == split_rect
        == (
            max(work[0] - a[0], 0) // dx,
            max(work[1] - a[1], 0) // dy,
            work[2] // dx,
            work[3] // dy,
        )
    )
    assert primary == ((a[0], a[1], (a[2] + 127) & ~127, a[3]) if c6 else outer)
    assert first == (
        a[0],
        a[1],
        a[2] // dx,
        a[3] // dy + get(table + 0x37, "B")[0] // dy,
    )
    assert second == (b[0], b[1], b[2] // dx, b[3])
    for k, r in enumerate((work, middle, outer)):
        assert run(0x0238633C, RAM, MODE, k, ptr) == 0 and window(ptr) == r
    exzm = run(0x02399DD4, RAM, mode)
    extra = {}
    if exzm:
        assert selection == get(0x028DF968, "2I") == (12, 8)
        i = run(0x0239AFF8, RAM, mode)
        assert i == (row - 21 if 21 <= row <= 28 else 0)
        record = 0x028DF358 + 28 * i
        assert a[0] == b[0] == run(0x0239B104, RAM, mode, selection[0], 1)
        assert work[0] == a[0] + run(0x0239B3A4, RAM, row)
        assert y_size == (
            run(0x0239B01C, RAM, mode, selection[1], 0),
            get(record + 8, "H")[0],
        )
        assert request_yh == (y_size[0] + get(record + 4, "H")[0], y_size[1])
        extra = dict(
            selector_xy=selection,
            mode_request_yh=request_yh,
            exzm_row=i,
            reference_mode=hex(get(record, "B")[0]),
            reference_wh=get(record + 6, "2H"),
            driver_0337a5d0=y_size,
        )
    else:
        assert (
            a == get(table + 4, "4H")
            and b == get(table + 12, "4H")
            and work == get(table + 28, "4H")
        )
    if mode == 0xA1:
        assert get(table + 28, "4H") == (19, 44, 3882, 2912)
        assert work == (1184, 44, 3882, 2912) and relative == (10, 28, 3882, 2912)
        assert work[0] + work[2] > outer[2] and relative[0] + relative[2] > a[2]
        # Change only the in-memory selector after the recorded submission.
        probes = {}
        for slot in (0, 6, 12, 18, 24, 25):
            put(MODE + 0x60, "I", slot)
            x = rect(0x02399E2C)[0]
            wx = rect(0x0239A17C, 0)[0]
            assert wx - x == 10 and rect(0x0239A17C, 1) == relative
            probes[slot] = (x, wx)
        put(MODE + 0x60, "I", selection[0])
        assert probes == {
            0: (94, 104),
            6: (364, 374),
            12: (1174, 1184),
            18: (1984, 1994),
            24: (2254, 2264),
            25: (16, 26),
        }
        extra["detached_selector_to_window_and_work_x"] = probes
    # Probe preset generation separately, without traversing the hardware
    # switch. Retain the worker's actual pair first. Then vary only this
    # pair and clear the queue count between independent submissions.
    gate = run(0x02509FEC, RAM, mode)
    preset = 0x028DFC4C + 4 * run(0x025097C0, RAM, mode)
    raw = dict(struct.iter_unpack("<II", u.mem_read(preset, 255 * 8)))

    def fields(values):
        return values[6] + 256 * values[7], values[8] + 256 * values[9]

    gate_path = []

    def record(uc, pc, size, user):
        gate_path.append(pc)

    for pc in (0x024FCEA4, 0x024FCF08, 0x024FCBD4):
        u.hook_add(unicorn.UC_HOOK_CODE, record, begin=pc, end=pc)

    def queue(pair):
        assert get(0x0337A5D0, "2I") == pair
        put(0x034EF378, "H", 0)
        gate_path.clear()
        run(0x024FCCD8, RAM, mode)
        assert gate_path == [0x024FCEA4] + ([0x024FCF08, 0x024FCBD4] if gate else [])
        staged = list(struct.iter_unpack("<II", u.mem_read(0x02FEDED0, 255 * 8)))
        run(0x024FED4C, 0x024FC10C, mode)
        assert get(0x034EF378, "H") == (255,)
        for j, (k, v) in enumerate(staged):
            assert bytes(u.mem_read(0x034EF37A + 8 * j, 4)) == struct.pack(
                ">BHB", 0x81, k, v
            )
        keys = fields(dict(staged))
        if gate:
            assert keys[1] == pair[1]
        else:
            assert keys == fields(raw)
        return keys, dict(staged)

    observed, actual = queue(y_size)
    put(ptr, "2I", 24, 300)
    run(0x02508EF0, RAM, ptr)
    control, changed = queue((24, 300))
    assert list(actual) == list(raw) == list(changed)
    delta = [k for k in actual if actual[k] != changed[k]]
    assert set(delta) <= set(range(6, 10)) and bool(delta) == bool(gate)
    assert (observed != control) == bool(gate)
    if mode == 0xA1:
        assert not gate and y_size == (434, 588) and observed == (83, 2912)
    if mode in (0xA1, 0x8C):
        put(ptr, "2I", 0, 0)
        run(0x02508EF0, RAM, ptr)
        zero, zero_preset = queue((0, 0))
        if mode == 0xA1:
            assert zero_preset == actual
        extra["queued_for_0_0"] = zero
    extra["preset_probe"] = dict(
        address=hex(preset),
        rewrite_gate=gate,
        changed_keys=delta,
        raw_06_07_and_08_09=fields(raw),
        queued_06_07_and_08_09=observed,
        queued_for_24_300=control,
    )
    return dict(
        mode=hex(mode),
        ac=index,
        mode_substituted_at_022082c0=index is None,
        key80=hex(key80),
        c6=c6,
        row=row,
        geometry_address=hex(table),
        outer=outer,
        table_04_0c_14_1c=[get(table + k, "4H") for k in (4, 12, 20, 28)],
        reference_divisors=get(table + 0x2C, "2B"),
        window_divisors=(dx, dy),
        query_2399e2c=a,
        query_239a02c=b,
        query_239a0d0=middle,
        query_239a17c_0=work,
        query_239a17c_1=relative,
        **extra,
        packet_top_bottom_left_right=(top, bottom, left, right),
        packet_span=span,
        raw_pitch=pitch,
        raw_primary=primary,
        ccd_and_prec=(first, second),
        ordered_window_address_pitch_start_writes=[
            (hex(ad), hex(v)) for ad, v in writes
        ],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled.")
    segments, profile = read_segments_and_profile(args.dat)
    cases = [
        replay(segments, profile, m)
        for m in (0x5E, 0x5B, 0x6F, 0x82, 0x8C, 0x8E, 0x90, 0xA2, 0xA1)
    ]
    controls = [replay(segments, profile, 0xA1, key, 1) for key in (0, 0x8B)]
    assert cases[0]["raw_primary"] == cases[1]["raw_primary"] == (0, 0, 11776, 2556)
    assert cases[-1]["raw_primary"] == (0, 0, 3968, 2956)
    assert (
        controls[0]["raw_primary"]
        == controls[1]["raw_primary"]
        == (1174, 16, 3968, 2940)
    )
    assert [row["packet_span"] for row in [cases[-1], *controls]] == [
        23458816,
        23458816,
        23331840,
    ]
    print(json.dumps(dict(scope=__doc__, cases=cases, a1_controls=controls), indent=2))


if __name__ == "__main__":
    main()
