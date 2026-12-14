"""GFX100S 2.13 diagnostic capture heights and the ARM RAW accumulator.

Operation 0x8B, previous mode 0x7E, IMGDC state 4, selector 2 for A1. As in
replay_sensor_windows, model the mailbox, mode change, clock, locks and reset.
The 0x5E reference substitutes a mode in the diagnostic path only. Changes to
geometry and mailbox fields are isolated probes in emulated memory. A separate
one-frame accumulation test assumes a contiguous write of primary.height rows
from RAW and forces a successful return. No physical DMA, pixels or timing.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_sensor_windows import CFG, RAM, MODE, CCD, PREC, RAW


def replay(
    segments,
    profile,
    mode=0xA1,
    key80=0,
    c6=0,
    table_delta=None,
    packet_delta=None,
    consume=False,
):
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

    def put(addr, fmt, value):
        u.mem_write(addr, struct.pack("<" + fmt, value))

    def get(addr, fmt):
        return struct.unpack("<" + fmt, u.mem_read(addr, struct.calcsize("<" + fmt)))

    def reg(i):
        return u.reg_read(arm.UC_ARM_REG_R0 + i)

    def run(start, stop, *args, loop=False):
        if args:
            for i, v in enumerate(args):
                u.reg_write(arm.UC_ARM_REG_R0 + i, v)
            u.reg_write(arm.UC_ARM_REG_SP, RAM + 0xF000)
            u.reg_write(arm.UC_ARM_REG_LR, RAM)
        u.emu_start(
            start, stop, timeout=30_000_000 if loop else 0, count=0 if loop else 500_000
        )
        assert u.reg_read(arm.UC_ARM_REG_PC) == stop, hex(u.reg_read(arm.UC_ARM_REG_PC))

    def bypass(uc, pc, size, user):
        uc.reg_write(arm.UC_ARM_REG_R0, 0)
        uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (0x01328EE4, 0x01328F1C, 0x012B8F14, 0x012B8F60, 0x011F7820):
        u.hook_add(unicorn.UC_HOOK_CODE, bypass, begin=pc, end=pc)

    put(0x018C3CF0, "I", CFG)
    put(MODE, "B", 0x7E)
    put(CFG + 0xAC, "B", 2)
    put(CFG + 0x80, "B", key80)
    put(CFG + 0xC6, "B", c6)
    assert get(0x0275AC92, "B") == (0xA1,)
    row = get(0x028DE98D + 12 * mode, "B")[0]
    table = 0x0275B60C + 58 * row
    assert (mode, row) in ((0x5E, 4), (0xA1, 30))
    if mode == 0xA1:
        assert get(table, "18H") == (
            3968,
            2956,
            16,
            16,
            3888,
            2940,
            0,
            16,
            3920,
            2940,
            16,
            44,
            3887,
            2912,
            19,
            44,
            3882,
            2912,
        )
    if table_delta:
        off, delta = table_delta
        put(table + off, "H", get(table + off, "H")[0] + delta)

    def t(off):
        return get(table + off, "H")[0]

    outer = t(2)
    y1, h1, y2, h2 = t(6), t(10), t(14), t(18)
    work_y, work_h = t(30), t(34)
    run(0x0220823C, 0x022082C0, 0x8B)
    assert reg(0) == 0xA1
    if mode != 0xA1:
        u.reg_write(arm.UC_ARM_REG_R0, mode)
    run(0x022082C0, 0x022081A8)
    relative, rh = get(reg(11) - 0x38, "2I")
    assert (relative, rh) == (max(0, work_y - y1), work_h)
    run(0x022081A8, 0x024B8BF0)
    msg, packet, n = reg(0), reg(1), reg(2)
    assert (msg, n) == (0x15C8, 56)
    top, bot = get(packet + 0x14, "2H")
    pitch, span = get(packet + 0x1C, "2I")
    requested = h1 if c6 and key80 in (0x8A, 0x8B) else outer
    assert (
        top == relative + rh // 2
        and top + bot == requested
        and span == pitch * requested
    )
    put(0x034E9A00, "H", msg)
    box = 0x034E9A10
    u.mem_write(box, bytes(u.mem_read(packet, n)))
    if packet_delta:
        off, delta = packet_delta
        fmt = "I" if off == 0x20 else "H"
        put(box + off, fmt, get(box + off, fmt)[0] + delta)
    upper, lower = get(box + 0x14, "2H")
    received_span = get(box + 0x20, "I")[0]
    run(0x024B8B44, 0x024DB7E0, 0x028DF7FC, 4, msg)
    assert get(0x0337A1EE, "B") == (mode,)
    assert get(0x0337A200, "2H") == (upper, lower)
    assert get(0x0337A20C, "I") == (received_span,)
    run(0x024DB848, 0x024DB9AC)
    put(0x02D91F80, "B", 3)
    put(0x0354CB08, "B", 1)
    writes = {}

    def observe(uc, access, addr, size, value, user):
        assert size == 4 and uc.reg_read(arm.UC_ARM_REG_PC) == 0x5AF98
        assert addr not in writes
        writes[addr] = value

    def reset(uc, access, addr, size, value, user):
        put(addr, "I", 0)

    for base, length in ((CCD + 0x1C, 0x40), (PREC + 0x14, 0x14)):
        u.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, observe, begin=base, end=base + length - 1
        )
    u.hook_add(unicorn.UC_HOOK_MEM_READ, reset, begin=CCD + 0x204, end=CCD + 0x207)
    run(0x024DBA94, 0x0235EAD4)
    desc = reg(2)
    assert get(desc, "2Q") == (RAW, RAW)
    _, y, h, w, step = get(desc + 16, "5I")
    assert (y, h) == ((y1, h1) if c6 else (0, upper + lower))
    run(0x0235EAD4, 0x024DBD00)
    assert reg(0) == 0 and writes[CCD + 0x40] == 1
    assert writes[CCD + 0x50] == RAW and writes[CCD + 0x58] == step == 2 * w

    def yh(addr):
        word = writes[addr]
        return word >> 16, word & 65535

    assert yh(CCD + 0x48) == (y, h)
    a, b = yh(CCD + 0x20), yh(CCD + 0x30)
    assert (a, b) == (yh(PREC + 0x18), yh(PREC + 0x24))
    assert a == (y1, h1 + get(table + 0x37, "B")[0]) and b == (y2, h2)
    out = dict(
        mode=hex(mode),
        key80=hex(key80),
        c6=c6,
        table_delta=table_delta,
        mailbox_delta=packet_delta,
        work_yh=(work_y, work_h),
        relative_yh=(relative, rh),
        request_split=(top, bot),
        request_span=span,
        mailbox_split=(upper, lower),
        mailbox_span=received_span,
        primary_yh=(y, h),
        primary_pitch=step,
        ccd_and_prec_yh=[a, b],
        primary_end_if_packed=hex(RAW + h * step),
    )
    if consume:
        assert mode == 0xA1 and step == pitch == 7936 and h <= requested
        # Independent caller replay. Preserve the ARM-calculated r4 count and r6
        # accumulator address, replacing only the call to the acquisition service.
        put(CFG + 0x81, "B", 1)
        u.hook_add(
            unicorn.UC_HOOK_CODE,
            lambda uc, *_: uc.emu_stop(),
            begin=0x0220823C,
            end=0x0220823C,
        )
        u.mem_map(RAW, (span * 3 + 4 + 4095) & ~4095)
        assert get(0x0270BF78, "2I") == (0x0220844C, 0x0270CCE4)
        run(0x0220844C, 0x0220823C, 0x0270CCE4, loop=True)
        assert (reg(0), reg(4), reg(6)) == (0x8B, span // 2, RAW + span)
        tags = b"".join(struct.pack("<H", i + 1) * (pitch // 2) for i in range(h))
        old = b"\x5a" * (span - len(tags))
        u.mem_write(RAW, tags + old)
        u.mem_write(RAW + 3 * span, b"STOP")
        u.reg_write(arm.UC_ARM_REG_R0, 0)
        run(0x022084F8, 0x02208534, loop=True)
        end = reg(0)
        assert end == RAW + span and reg(1) == RAW + 3 * span and reg(2) == span // 2
        last = get(RAW + 3 * span - 4, "I")[0]
        assert last == (0x5A5A if old else h)
        run(0x02208534, 0x0220855C, loop=True)
        assert reg(1) == end and reg(6) == RAW + 3 * span
        assert (
            u.mem_read(RAW, span) == tags + old
            and u.mem_read(RAW + 3 * span, 4) == b"STOP"
        )
        out["one_frame_accumulator"] = dict(
            rows_read=span // pitch,
            last_halfword=hex(end - 2),
            last_sum=last,
            unrefreshed_tail_rows=len(old) // pitch,
        )
    return out


def cases(segments, profile):
    experiments = {
        "5e_diagnostic_override": dict(mode=0x5E),
        "a1": dict(consume=True),
        "a1_c6": dict(c6=1, consume=True),
        "a1_8b": dict(key80=0x8B),
        "a1_8b_c6": dict(key80=0x8B, c6=1, consume=True),
        "a1_89_c6": dict(key80=0x89, c6=1),
        "a1_8a_c6": dict(key80=0x8A, c6=1),
        "a1_8c_c6": dict(key80=0x8C, c6=1),
        "mailbox_upper": dict(packet_delta=(0x14, -8)),
        "mailbox_lower": dict(packet_delta=(0x16, -8)),
        "mailbox_span": dict(packet_delta=(0x20, -8 * 7936)),
        "mailbox_lower_c6": dict(packet_delta=(0x16, -8), c6=1),
    }
    for name, offset in (
        ("outer_h", 2),
        ("first_y", 6),
        ("first_h", 10),
        ("second_y", 14),
        ("second_h", 18),
        ("middle_y", 22),
        ("middle_h", 26),
        ("work_y", 30),
        ("work_h", 34),
    ):
        experiments[name] = dict(table_delta=(offset, -8))
    return {
        k: replay(segments, profile, **settings) for k, settings in experiments.items()
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        parser.error("Enable assertions")
    results = cases(*read_segments_and_profile(parser.parse_args().dat))
    print(json.dumps(dict(scope=__doc__, cases=results), indent=2))
