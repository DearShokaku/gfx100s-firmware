"""GFX100S 2.13 split-height control in emulated RAM only.

A class-3 candidate reads static row 30 on every height call. Its new
ARM instructions model the event calculation for this one row. Compare
to the independent stock event fragment, inspect both ISP height pairs
and check stock class 4 before and after. Give the device a synthetic
type-4 configuration, two injected interrupts and simulated RTOS, clock,
power, tuning and completion services. No live class-3 route, optical
correction calibration, actual exposure or device timing is established.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_isp_split_source import (
    CFG,
    CTX,
    DST,
    JOB,
    LEFT,
    RAM,
    SP,
    SRC,
    TOP,
)
from replay_movie_events import read_segments_and_profile
from replay_outer_slots import setup
from replay_sensor_windows import MODE
from replay_slot_geometry import MODE_ROWS

ROW = 0x0275BCD8
MODEL = 0x70048200
LEFT3, TOP3 = 0x022ACBC8, 0x022ACC3C


def install_split3(cpu, address=MODEL):
    """Add a model to a mapped Unicorn scratch range. No file is modified."""

    def word(where):
        return struct.unpack("<I", cpu.mem_read(where, 4))[0]

    assert word(LEFT3) == 0x022ACBDC and word(TOP3) == 0x022ACC50
    assert word(LEFT3 + 4) == 0x022ACBF0 and word(TOP3 + 4) == 0x022ACC78
    assert not any(cpu.mem_read(address, 56))
    # The original event uses the middle and work rectangles from the
    # 58-byte row. The optional dynamic X shift does not affect this Y test.
    code = (
        0xE59FC02C,  # ldr ip, [pc, #44]   -> address of row 30
        0xE1DC22B2,  # ldrh r2, [ip, #0x22]  work height
        0xE1DC31B6,  # ldrh r3, [ip, #0x16]  middle Y
        word(0x024D874C),  # rsb r3, r3, r2, lsr #1
        0xE1DC21BE,  # ldrh r2, [ip, #0x1e]  work Y
        word(0x024D8754),  # add r3, r3, r2
        word(0x024D8758),  # uxth r3, r3
        0xE1DC01BA,  # ldrh r0, [ip, #0x1a]  middle height
        0xE3510000,  # cmp r1, #0
        0x01A00003,  # moveq r0, r3
        0x10400003,  # subne r0, r0, r3
        0xE6FF0070,  # uxth r0, r0
        0xE12FFF1E,  # bx lr
        ROW,
    )
    cpu.mem_write(address, struct.pack("<14I", *code))
    cpu.mem_write(LEFT3, struct.pack("<I", word(LEFT3 + 4)))
    cpu.mem_write(TOP3, struct.pack("<I", address))
    cpu.ctl_flush_tb()


def replay(segments, profile):
    u, put, get, read, run = setup(segments, profile, 0xA1)
    event, fp = RAM + 0x36000, RAM + 0x38000
    current = 0x0350FD60
    errors = []
    sites = []

    def inspect(uc, pc, n, d):
        if pc == TOP:
            sites.append((uc.reg_read(arm.UC_ARM_REG_LR) - 4, read(0), read(1)))
        else:
            errors.append(
                bytes(uc.mem_read(read(0), 64)).split(b"\0")[0].decode("ascii")
            )
            uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (TOP, 0x02311548):
        u.hook_add(unicorn.UC_HOOK_CODE, inspect, begin=pc, end=pc)

    def split(k):
        return tuple(run(TOP, R0=k, R1=i) for i in (0, 1))

    def left(k):
        return tuple(run(LEFT, R0=k, R1=i) for i in (0, 1))

    def original(mode):
        # Execute the stock window accessors, arithmetic and event stores.
        # The outgoing address, byte rate and extent are not under test.
        put(current, "B", mode)
        put(MODE, "B", mode)
        run(0x024D8724, 0x024D8788, R4=event, R6=0, R7=0, R8=0, R10=0, R11=fp)
        return get(event + 0x10, "2H")

    # ISP register writes and independent driver-completion controls.
    MMIO = 0xFFF82000
    u.mem_map(MMIO, 0x10000)
    u.mem_map(0x3800000, 0x200000)
    u.mem_map(0x80000, 0x10000)
    u.mem_map(0xFFF3C000, 0x12000)
    starts = []
    callbacks = []

    def monitor(uc, op, a, n, v, d):
        if op == unicorn.UC_MEM_WRITE:
            if a == MMIO + 4 and v == 1:
                assert get(MMIO + 0x14, "I") == (8192,)
                assert get(MMIO + 0x20, "I") == (3888,)
                starts.append(
                    tuple(get(MMIO + x, "I")[0] >> 16 for x in [0x1C, 0x24, 0x54, 0x5C])
                )
        elif a == MMIO:
            put(a, "I", 1)
        elif a == MMIO + 0x94:
            put(a, "I", 0x111)

    u.hook_add(
        unicorn.UC_HOOK_MEM_WRITE | unicorn.UC_HOOK_MEM_READ,
        monitor,
        begin=MMIO,
        end=MMIO + 0x97,
    )

    def stub(uc, pc, n, d):
        if pc == 0x022B6CD0:
            callbacks.append(len(starts))
        uc.reg_write(arm.UC_ARM_REG_R0, 0x24 if pc == 0x012B6094 else 0)
        uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (
        0x011F79F8,
        0x022AD244,
        0x023120C8,
        0x023120D8,
        0x012B92F0,
        0x011E8BA8,
        0x011E8CA8,
        0x012B6094,
        0x022B6CD0,
    ):
        u.hook_add(unicorn.UC_HOOK_CODE, stub, begin=pc, end=pc)

    def launch():
        starts.clear()
        callbacks.clear()
        run(0x022ACCC4, R0=JOB)
        assert run(0x021E951C, R0=CFG, R1=JOB + 0x2C14, R2=JOB, R3=JOB + 0xD10) == 0
        put(SP, "2I", DST, JOB)
        wait = run(0x022B7BB4, 0x012B64BC, R0=CTX, R1=CFG, R2=SRC, R3=0, SP=SP)
        assert wait == 0x30 and len(starts) == 1 and not callbacks
        context = u.context_save()
        run(0x021E922C, SP=SP - 0x2000)
        assert not callbacks and len(starts) == 2
        run(0x021E922C, SP=SP - 0x2000)
        assert callbacks == [2] and len(starts) == 2
        u.context_restore(context)
        put(read(1), "I", 0x10)
        u.reg_write(arm.UC_ARM_REG_R0, 0)
        u.ctl_flush_tb()
        u.emu_start(u.reg_read(arm.UC_ARM_REG_LR), RAM, count=50000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == RAM and read(0) == 1
        return starts.copy()

    def configure(k, h):
        u.mem_write(CTX, bytes(0xA000))
        u.mem_write(JOB, bytes(0x3000))
        put(CTX + 0xE8C, "I", k)
        # Supply one active entry, so the firmware enables a split.
        put(JOB + 0xC, "I", JOB + 0x4E)
        for addr, base in ((SRC, 0x60000000), (DST, 0x66000000)):
            put(
                addr,
                "12I",
                0,
                base,
                base,
                0,
                base,
                0,
                8192 * h,
                8192,
                7774,
                h,
                0x20001,
                0,
            )
        put(CTX + 0x8CC, "B", 0x2C)
        put(CTX + 0x8D9, "B", 8)
        put(JOB + 0x2AF8, "I", JOB + 0xE18)
        put(DST + 0x18, "4I", 18432 * 4176, 18432, 13824, 4176)
        run(0x02293C0C, R0=DST, R1=0x84080802)
        put(SP, "5I", DST, JOB + 0xE18, JOB, JOB + 0xD10, CFG)
        errors.clear()
        sites.clear()
        run(0x022B2CBC, R0=CTX, R1=2, R2=SRC, R3=0, SP=SP)
        assert not errors, errors
        assert sites == [
            (p, k, i % 2)
            for i, p in enumerate((0x022B31E8, 0x022B31F8, 0x022B3458, 0x022B3468))
        ], sites
        assert get(CFG, "B") == (4,)
        assert get(CFG + 0xA2, "B") == (1,)
        assert get(CFG + 0x10, "H") == get(CFG + 0x20, "H") == (0,)
        boundaries = get(CFG + 0x9E, "2H")
        first = tuple(get(CFG + x, "H")[0] for x in (0x14, 0x9A))
        second = tuple(get(CFG + x, "H")[0] for x in (0x24, 0x9C))
        raw = split(k)
        assert boundaries == (raw[0],) * 2
        assert first == second == tuple((n + 3) & ~3 for n in raw)
        observed = launch()
        assert not errors
        assert observed == [(0, first[0]) * 2, (raw[0], first[1]) * 2]
        y0, h0 = observed[0][:2]
        y1, h1 = observed[1][:2]
        return dict(
            raw=raw,
            aligned=first,
            boundaries=boundaries,
            starts_y_h_y_h=observed,
            overlap=y0 + h0 - y1,
            past_split_extent=y1 + h1 - sum(raw),
            end_minus_input_height=y1 + h1 - h,
        )

    assert get(ROW + 0x14, "8H") == (16, 44, 3887, 2912, 19, 44, 3882, 2912)
    assert get(MODE_ROWS + 12 * 0xA1 + 1, "B") == (30,)
    assert run(0x02296420, R0=CTX, R1=0xA1) == 0
    assert split(0) == (0, 0)
    assert errors == ["recfGetCmosMode()", "recfGetTopHeight()", "recfGetTopHeight()"]
    event5 = original(0x5E)
    assert event5 == (1104, 1104)
    stock = configure(4, 2208)
    assert stock["raw"] == (1112, 1092)
    baseline = {k: (left(k), split(k)) for k in range(1, 8)}
    assert baseline[3] == ((5856, 5808), (4384, 4365))
    install_split3(u)
    for k in range(1, 8):
        if k != 3:
            assert baseline[k] == (left(k), split(k))
    assert original(0x5E) == event5 and configure(4, 2208) == stock
    assert left(3) == (1952, 1935)
    # The mode classifier and class-3 private geometry record stay stock.
    # Here the test selects the class explicitly and isolates the split fields.
    assert run(0x02296420, R0=CTX, R1=0xA1) == 0
    assert split(0) == (0, 0)
    cases = {}
    for name, my, mh, wy, wh in (
        ("unchanged_windows", 44, 2912, 44, 2912),
        ("work_minus_two", 44, 2912, 44, 2910),
        ("work_y_plus_one", 44, 2912, 45, 2910),
        ("work_y_plus_two", 44, 2912, 46, 2910),
        ("middle_plus_four", 40, 2916, 44, 2912),
        ("odd_work", 44, 2912, 44, 2911),
    ):
        for off, v in ((0x16, my), (0x1A, mh), (0x1E, wy), (0x22, wh)):
            put(ROW + off, "H", v)
        original_pair = original(0xA1)
        # Hold the input descriptor at 2912 rows, even when the middle
        # rectangle grows in the length-control case.
        isp = configure(3, 2912)
        assert isp["raw"] == original_pair, (name, isp, original_pair)
        cases[name] = dict(
            middle_y_height=(my, mh),
            work_y_height=(wy, wh),
            event=original_pair,
            isp=isp,
        )
    assert original(0x5E) == event5 and configure(4, 2208) == stock
    for name, expected in (
        ("unchanged_windows", (0, 0)),
        ("work_minus_two", (1, 3)),
        ("work_y_plus_one", (0, 0)),
        ("work_y_plus_two", (3, 1)),
        ("middle_plus_four", (0, 4)),
        ("odd_work", (1, 3)),
    ):
        isp = cases[name]["isp"]
        assert (isp["overlap"], isp["end_minus_input_height"]) == expected
    assert cases["unchanged_windows"]["event"] == (1456, 1456)
    assert stock["end_minus_input_height"] == -4
    return dict(
        scope=__doc__,
        stock_5e=dict(event=event5, isp=stock),
        original_a1=dict(mode_class=0, isp_pair=(0, 0)),
        stock_3=baseline[3],
        model_3_widths=left(3),
        model_3=cases,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
