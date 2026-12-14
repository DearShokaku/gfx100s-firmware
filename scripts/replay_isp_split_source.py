"""Replay GFX100S 2.13 CMOS classification and ISP split geometry.

All ROM reads and calls use the DAT. Only the diagnostic printer is skipped.
For stage 3 execute just the prologue and the +0x0C/+0x10 job blocks. Stage 5
is a separate negative control. Pass matched synthetic input/output descriptors
to 0x022B2CBC with R1=2, zero task globals and no pixels or peripheral model.
A forced descriptor does not establish reachability from a movie scene.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from inspect_video_readout import MODE_COUNT
from replay_movie_events import read_segments_and_profile
from replay_recorder_slots import slot_cpu
from replay_slot_geometry import GEOMETRY, MODE_ROWS

RAM, PROFILE = 0x70000000, 0x04E08000
CTX, JOB, SP = RAM + 0x2000, RAM + 0xD000, RAM + 0x1F000
FLAGS, PTRS, BANK = RAM + 0x100, RAM + 0x200, RAM + 0x300
SRC, DST, CFG = RAM + 0x400, RAM + 0x500, JOB + 0x2B68
LEFT, TOP = 0x022ACBB0, 0x022ACC24
CLASS_ERROR = "CMOS_MODE_ERROR!!"
HEIGHT_ERROR = "recfGetTopHeight()"
TABLE_CLASSES = (1, 3, 4, 5, 6, 7)


def replay(segments, profile):
    cpu = slot_cpu(segments)
    for a, size in (
        (0x018C3000, 4096),
        (0x019FA000, 4096),
        (PROFILE, len(profile)),
        (RAM, 0x20000),
        (0x71000000, 0xC000),
    ):
        cpu.mem_map(a, size)
    cpu.mem_write(PROFILE, bytes(profile))
    errors, calls = [], []

    def put(a, fmt, *v):
        cpu.mem_write(a, struct.pack("<" + fmt, *v))

    def get(a, fmt):
        return struct.unpack("<" + fmt, cpu.mem_read(a, struct.calcsize("<" + fmt)))

    def observe(u, addr, size, data):
        lr = u.reg_read(arm.UC_ARM_REG_LR)
        r0 = u.reg_read(arm.UC_ARM_REG_R0)
        if addr == TOP:
            calls.append((lr - 4, r0, u.reg_read(arm.UC_ARM_REG_R1)))
        else:
            errors.append(bytes(u.mem_read(r0, 80)).split(b"\0")[0].decode("ascii"))
            u.reg_write(arm.UC_ARM_REG_PC, lr)

    def block(addr, end):
        cpu.emu_start(addr, end, count=200000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        return cpu.reg_read(arm.UC_ARM_REG_R0)

    def run(addr, *args, end=RAM):
        for i, v in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, v)
        cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        cpu.reg_write(arm.UC_ARM_REG_LR, RAM)
        return block(addr, end)

    put(0x018C3CF0, "I", PROFILE)
    for addr in (0x02311548, TOP):
        cpu.hook_add(unicorn.UC_HOOK_CODE, observe, begin=addr, end=addr)

    # Read the mode via the event accessor. Compare the two rectangles copied
    # by the slot accessor with the selected row independently of mode_class.
    fp, event = RAM + 0x1000, RAM + 0xA00
    put(fp + 8, "I", event + 0xBC)
    modes = {k: [] for k in range(8)}
    rows = {}
    for mode in range(MODE_COUNT):
        errors.clear()
        put(event + 0xDD, "B", mode)
        cpu.reg_write(arm.UC_ARM_REG_R4, CTX)
        cpu.reg_write(arm.UC_ARM_REG_R11, fp)
        run(0x02314F30, end=0x02314F48)
        k = get(CTX + 0xE8C, "I")[0]
        assert errors == ([] if k else ["recfGetCmosMode()"])
        modes[k].append(mode)
        row = run(0x023996B0, mode)
        assert row == get(MODE_ROWS + 12 * mode + 1, "B")[0]
        run(0x0239AC0C, mode, DST)
        rect = get(DST, "8I")
        assert rect == get(GEOMETRY + 32 * row, "8I")
        rows.setdefault(row, {"xyhw_pair": rect, "modes": []})["modes"].append(
            hex(mode)
        )
    assert [modes[k] for k in range(1, 8)] == [
        [1, 0x15, 0x29],
        [0x3D],
        [],
        list(range(0x5B, 0x6B)),
        [0x51],
        list(range(0x6B, 0x6F)),
        [0x56],
    ]
    assert {r: d["xyhw_pair"][6] for r, d in rows.items() if d["xyhw_pair"][6]} == {
        4: 2204,
        5: 2204,
        9: 1108,
    }
    assert "0x5e" in rows[4]["modes"] and "0xa1" in rows[30]["modes"]
    assert rows[30]["xyhw_pair"] == (0,) * 8

    # The jump tables and the class descriptor array do not have identical domains.
    def pair(addr, k):
        errors.clear()
        a, b, c, d = (run(addr, k, i) for i in (0, 1, 2, 0xFFFFFFFF))
        assert b == c == d
        msg = "recfGetLeftWidth()" if addr == LEFT else HEIGHT_ERROR
        assert errors == ([] if 1 <= k <= 7 else [msg] * 4)
        return (a, b)

    classes = {}
    for k in range(9):
        x, y = pair(LEFT, k), pair(TOP, k)
        item = classes[k] = {"left_right": x, "top_bottom": y, "sum_h": sum(y)}
        errors.clear()
        rec = run(0x02295D1C, k)
        if k not in TABLE_CLASSES:
            assert rec == 0x02736F28 and errors == [CLASS_ERROR]
            item["record"] = None
            continue
        assert rec == 0x02736868 + TABLE_CLASSES.index(k) * 0x120 and get(rec, "I") == (
            k,
        )
        stage1 = get(rec + 0x28, "6I")
        stride = get(rec + 0x88, "I")[0] * 2
        put(CTX + 0xE8C, "I", k)
        run(0x02296F90, CTX, SRC, PTRS)
        desc = get(SRC + 0x18, "4I")
        assert not errors and desc == (
            stage1[1] * stride,
            stride,
            2 * stage1[0],
            stage1[1],
        )
        item.update(
            record=hex(rec),
            stage0_wh=get(rec + 0x10, "2I"),
            stage1_whlrtb=stage1,
            descriptor_bytes_pitch_rowbytes_lines=desc,
        )
    assert [classes[k]["top_bottom"] for k in range(9)] == [
        (0, 0),
        (4384, 4365),
        (3193, 3171),
        (4384, 4365),
        (1112, 1092),
        (1112, 1092),
        (899, 889),
        (899, 889),
        (0, 0),
    ]
    assert classes[4]["stage1_whlrtb"] == (3887, 2208, 10, 9, 16, 16)
    assert classes[4]["sum_h"] == rows[4]["xyhw_pair"][6] == rows[5]["xyhw_pair"][6]

    active = []
    for off in range(0, 0x44, 4):
        cpu.mem_write(JOB, bytes(0x44))
        put(JOB + off, "I", JOB + 0x4E)
        if run(0x022ACAAC, JOB):
            active.append(off)
    assert active == list(range(4, 0x40, 4))
    threshold = run(0x0129D578, 0x15B80)
    assert threshold == 480
    put(PTRS + 4, "I", BANK)
    put(BANK + 4, "3I", 0x71000000, 0x72000000, 0)

    def setup(k, value, stage):
        errors.clear()
        calls.clear()
        cpu.mem_write(CTX, bytes(0xA000))
        cpu.mem_write(JOB, bytes(0x3000))
        put(CTX + 0xE8C, "I", k)
        put(CTX + 0x1B60, "H", value)
        run(0x022AB9A4, CTX, stage, FLAGS)
        flags = get(FLAGS, "I")[0]
        put(SP, "I", 0)
        # This entry is also executed to completion. Invalidate translated blocks
        # before changing the stop address on the same instruction stream.
        cpu.ctl_remove_cache(0x022B41D0, 0x022B4600)
        if stage == 3:
            assert flags == 0x35CF
            run(0x022B41D0, CTX, FLAGS, PTRS, JOB, end=0x022B4214)
            block(0x022B4240, 0x022B4274)
            block(0x022B4374, 0x022B4390)
            assert get(JOB + 0xC, "I") == (JOB + 0x4E,)
        else:
            assert stage == 5 and flags == 0x7C000
            run(0x022B41D0, CTX, FLAGS, PTRS, JOB)
            assert get(JOB, "16I") == (JOB + 0xCE8,) + (0,) * 15
        ldf = bool(stage == 3 and k and value <= threshold)
        assert get(JOB + 0x10, "I") == (JOB + 0x5EC if ldf else 0,)
        xy = get(JOB + 0x5EE, "4H")
        if ldf:
            left, right = classes[k]["left_right"]
            top, bottom = classes[k]["top_bottom"]
            assert xy == (
                left // 2 - 1,
                top // 2 - 1,
                left + right // 2 - 1,
                top + bottom // 2 - 1,
            )
            assert calls == [(0x022B3DB8, k, 0), (0x022B3DF8, k, 0), (0x022B3E08, k, 1)]
        else:
            assert xy == (0,) * 4 and not calls
        err = stage == 3 and not k and value <= threshold
        assert errors == (
            ["recfGetLdfCorrectValue(), recfGetStsCCDDrive"] if err else []
        )
        assert run(0x022ACAAC, JOB) == int(stage == 3)
        return dict(
            flags=hex(flags), ldf_xy=xy if ldf else None, job_diagnostics=errors.copy()
        )

    def configure(k, shape, value, stage):
        result = setup(k, value, stage)
        w, h, pitch = shape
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
                pitch * h,
                pitch,
                w * 2,
                h,
                0x20001,
                0,
            )
        calls.clear()
        errors.clear()
        put(SP, "5I", DST, JOB + 0xE18, JOB, JOB + 0xD10, CFG)
        run(0x022B2CBC, CTX, 2, SRC, 0)
        split = stage == 3
        pcs = (0x022B31E8, 0x022B31F8, 0x022B3458, 0x022B3468) if split else ()
        assert calls == [(pc, k, i % 2) for i, pc in enumerate(pcs)]
        expected_errors = [] if k in TABLE_CLASSES else [CLASS_ERROR]
        if k == 0:
            expected_errors.extend([HEIGHT_ERROR] * len(calls))
        assert errors == expected_errors
        assert get(CFG + 0xA2, "B") == (int(split),)
        widths = tuple(get(CFG + off, "H")[0] for off in (0xA, 0x12))
        assert widths == (3888 if k in TABLE_CLASSES else 22242, 3888)
        heights = [
            (get(CFG + a, "H")[0], get(CFG + b, "H")[0])
            for a, b in ((0x14, 0x9A), (0x24, 0x9C))
        ]
        # +9E and +A0 retain the first boundary before the two separate
        # alignments at 0x022B3010 and 0x022B30C0. Both origins here are zero.
        raw = classes[k]["top_bottom"] if split else (h, 0)
        assert get(CFG + 0x9E, "2H") == (raw[0], raw[0])
        assert heights == [tuple((v + 3) & ~3 for v in raw)] * 2
        return dict(
            mode_class=k,
            descriptor_wh_pitch=shape,
            ctx_1b60=value,
            stage=stage,
            **result,
            cfg_a2=int(split),
            cfg_0a_12=widths,
            cfg_14_9a_24_9c=heights,
            top_calls=[hex(pc) for pc, _, _ in calls],
            diagnostics=errors.copy(),
        )

    ldf = {}
    for k in range(8):
        probe = configure(k, (3882, 2912, 7936), 480, 3)
        ldf[k] = probe["ldf_xy"]
        pair4 = probe["cfg_14_9a_24_9c"][0]
        classes[k]["controlled_stage3_aligned_pair"] = pair4
        assert sum(pair4) != 2912
    assert ldf[4] == (975, 555, 2918, 1657)
    cases = [
        configure(k, shape, v, stage)
        for k, shape in [
            (4, (3887, 2208, 8192)),
            (4, (3882, 2912, 7936)),
            (0, (3882, 2912, 7936)),
        ]
        for stage, v in [(3, 480), (3, 481), (5, 480)]
    ]
    return dict(
        mode_count=MODE_COUNT,
        unsupported_count=len(modes[0]),
        classes_to_modes={k: list(map(hex, v)) for k, v in modes.items() if k},
        selected_rows={r: rows[r] for r in (4, 5, 6, 7, 9, 30)},
        classes=classes,
        job_split_offsets=list(map(hex, active)),
        limit_15b80=threshold,
        stage3_ldf_at_limit=ldf,
        controlled_descriptor_r1_2=cases,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    result = replay(*read_segments_and_profile(parser.parse_args().dat))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
