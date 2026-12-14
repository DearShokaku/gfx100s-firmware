"""Check every stock dual-plane row and exercise the separate A1 diagnostic reader.

Runs on unedited 2.13 data. The two synthetic inputs replace acquisition in
the diagnostic accumulator. Its contiguous RAW image is not a movie slot.
"""

import argparse
import json
from pathlib import Path
import struct

from unicorn.arm_const import UC_ARM_REG_SP as SP

from replay_movie_events import read_segments_and_profile
from replay_outer_capture import replay as diagnostic
from replay_sensor_windows import MODE, RAW
from replay_slot_geometry import GEOMETRY, MODE_ROWS
from replay_transition_start import Switch, CFG, RAM, R0, PC, LR


def catalog(firmware):
    m = Switch(*firmware)
    groups = {}
    ptr = RAM + 0xD000
    for mode in range(209):
        row = m.get(MODE_ROWS + 12 * mode + 1, "B")[0]
        m.call(0x0239AC0C, mode, ptr)
        pair = m.get(ptr, "8I")
        assert pair == m.get(GEOMETRY + 32 * row, "8I")
        assert pair[2] != 28
        groups.setdefault(row, []).append(hex(mode))
    assert sorted(groups) == list(range(32)) and groups[30] == ["0xa1"]
    used = []
    for row, modes in sorted(groups.items()):
        primary = m.get(GEOMETRY + 32 * row, "4I")
        secondary = m.get(GEOMETRY + 32 * row + 16, "4I")
        if any(primary + secondary) or row == 30:
            mid = m.get(0x0275B60C + 58 * row + 0x14, "4H")
            used.append(
                dict(
                    row=row,
                    modes=modes,
                    primary_xyhw=primary,
                    secondary_xyhw=secondary,
                    middle_xywh=mid,
                    secondary_minus_middle_y=secondary[1] - mid[1]
                    if secondary[2]
                    else None,
                )
            )
    assert sorted(x["row"] for x in used if x["primary_xyhw"][2]) == [4, 5, 9, 22, 24]
    assert sorted(x["row"] for x in used if x["secondary_xyhw"][2]) == [4, 5, 9]
    return dict(modes=209, unique_rows=len(groups), rows_with_rectangles_and_a1=used)


def average(firmware, config, stale):
    # This experiment uses the real diagnostic dimensions and loop count.
    # The two calls to acquisition alone are replaced with success and data.
    m = Switch(*firmware)
    u = m.cpu
    y, rows = config["primary_yh"]
    pitch = config["primary_pitch"]
    skip, active = config["relative_yh"]
    assert (y, rows, pitch, skip, active) == (16, 2940, 7936, 28, 2912)
    assert config["request_split"] == (1484, 1456)
    span = rows * pitch
    for off, v in [(0xAC, 2), (0x80, 0x8B), (0xC6, 1), (0x81, 2)]:
        m.put(CFG + off, "B", v)
    m.put(MODE, "B", 0x7E)
    assert m.get(0x0270BF78, "II") == (0x0220844C, 0x0270CCE4)
    u.mem_map(RAW, (span * 3 + 4 + 4095) & ~4095)
    u.mem_write(RAW + 3 * span, b"STOP")
    u.reg_write(R0, 0x0270CCE4)
    u.reg_write(SP, RAM + 0xF000)
    u.reg_write(LR, RAM)

    def run(start, end):
        u.emu_start(start, end, timeout=30_000_000)
        assert u.reg_read(PC) == end

    def fill(tag, n):
        return b"".join(struct.pack("<H", tag + i) * (pitch // 2) for i in range(n))

    run(0x0220844C, 0x0220823C)
    assert (
        u.reg_read(R0 + 4),
        u.reg_read(R0 + 6),
        u.reg_read(R0 + 7),
        u.reg_read(R0 + 10),
    ) == (span // 2, RAW + span, 2, 0xA1)
    for i, tag in enumerate((0x1000, 0x3000)):
        assert u.reg_read(R0) == 0x8B and u.reg_read(R0 + 5) == i
        # A short second write leaves the first input's last row in place.
        count = rows - int(i == 1 and stale)
        u.mem_write(RAW, fill(tag, count))
        u.reg_write(R0, 0)
        run(0x022084F8, 0x02208534 if i else 0x0220823C)
        assert u.reg_read(R0 + 1) == RAW + 3 * span
    assert u.reg_read(R0) == RAW + span and u.reg_read(R0 + 2) == span // 2
    sums = []
    for i in (0, skip - 1, skip, rows - 2, rows - 1):
        expected = 2 * ((0x1000 if stale and i == rows - 1 else 0x2000) + i)
        start = RAW + span + 2 * pitch * i
        assert m.get(start) == m.get(start + 2 * pitch - 4) == (expected,)
        sums.append(
            dict(
                buffer_row=i,
                outer_y=y + i,
                work_row=i - skip if i >= skip else None,
                sum=expected,
                average=expected // 2,
            )
        )
    run(0x02208534, 0x0220855C)
    assert u.reg_read(R0 + 6) == RAW + span * 3
    expected = fill(0x2000, rows - int(stale))
    if stale:
        expected += struct.pack("<H", 0x1000 + rows - 1) * (pitch // 2)
    assert (
        u.mem_read(RAW, span) == expected and u.mem_read(RAW + 3 * span, 4) == b"STOP"
    )
    return dict(
        stale_last_row=stale,
        source_halfwords_per_input=span // 2,
        prefix_bytes=skip * pitch,
        assumed_work_start=hex(RAW + skip * pitch),
        last_start=hex(RAW + span - pitch),
        last_exclusive=hex(RAW + span),
        samples=sums,
    )


def replay(fw):
    rows = catalog(fw)
    cfg = diagnostic(*fw, mode=0xA1, key80=0x8B, c6=1)
    return dict(
        scope=__doc__,
        catalog=rows,
        diagnostic=cfg,
        two_input_averages=[average(fw, cfg, stale) for stale in (False, True)],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
