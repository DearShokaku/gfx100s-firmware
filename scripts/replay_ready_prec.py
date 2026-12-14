"""GFX100S 2.13 conditional ready-slot to PREC configuration and start.

Continue the existing second-pool probe in its original CPU. The slot is
forced ready and the consumer called even for modes normally excluded.
The driver lock/clock responses come from replay_outer_slots. Simulate
successful interrupt registration; do not invoke the interrupt or model
DMA. The 34-bit address and failure probes change only the input job or
registration result. Reported row endpoints assume a linear raster.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm
from replay_movie_events import read_segments_and_profile
from replay_outer_slots import case
from replay_sensor_windows import PREC, RAM

SUBMIT = 0x0235F2D8
SET = 0x011E3F70
START = 0x011E3DD8
IRQ = 0x011E8BA8
RETURN = (0x021F2524, 0x021F2540, 0x0235F484, 0x024D3A80)


def run(
    segments,
    profile,
    mode,
    rectangles=None,
    geometry=None,
    *,
    high=False,
    fail_irq=False,
):
    def consume(u, arg, job, region, event):
        ptr, rows, cols, step = job
        u.mem_map(0x038E5000, 4096)

        def get(a, f):
            return struct.unpack("<" + f, u.mem_read(a, struct.calcsize("<" + f)))

        def r(i):
            return u.reg_read(arm.UC_ARM_REG_R0 + i)

        assert r(1) == 0x024D3EB4 and get(arg, "Q3I") == job
        if high:
            ptr = 0x101084080
            u.mem_write(arg, struct.pack("<Q", ptr))
        repeats = get(arg + 24, "I")[0]
        assert repeats == (2 if mode == 0x76 else 1)
        writes = []
        returns = []
        registrations = []

        def log(uc, op, a, n, v, data):
            assert n == 4 and uc.reg_read(arm.UC_ARM_REG_PC) == 0x0005AF98
            writes.append((a - PREC, v))

        def observe(uc, pc, size, data):
            if pc == 0x021F2114:
                assert (r(1), r(2), r(3)) == (0x8000, 0x02D930D0, 0)
            elif pc == SET:
                assert r(1) == 0x02D931E8
                assert get(r(1), "4H2Q3B") == (0, cols, 0, rows, ptr, step * 2, 4, 0, 0)
            elif pc == START:
                assert r(1) == 0x02364CC4
            elif pc in RETURN:
                returns.append(
                    (hex(pc), struct.unpack("<i", struct.pack("<I", r(0)))[0])
                )
            elif pc == IRQ:
                assert r(1) == 0x011E337C and get(0x01C65B3C, "I") == (0x02364CC4,)
                registrations.append(hex(r(1)))
                uc.reg_write(arm.UC_ARM_REG_R0, int(fail_irq))
                uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

        for pc in (0x021F2114, SET, START, IRQ, *RETURN):
            u.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)
        u.hook_add(unicorn.UC_HOOK_MEM_WRITE, log, begin=PREC + 0x40, end=PREC + 0x73)
        u.emu_start(SUBMIT, RAM, count=500000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == RAM
        assert get(0x035179B8 + 0x570, "B") == (1,)
        assert get(0x02D92F80 + 0x134, "I") == (0x024D3EB4,)
        assert [k for k, _ in returns] == [hex(pc) for pc in RETURN]
        if rows and cols:
            assert registrations == ["0x11e337c"]
            assert writes[:10] == [
                (0x60, 0),
                (0x5C, 4),
                (0x70, 0),
                (0x44, cols),
                (0x48, rows),
                (0x50, ptr & 0xFFFFFFFF),
                (0x4C, ptr >> 32),
                (0x58, step * 2),
                (0x54, 0),
                (0x6C, 1),
            ]
            if not fail_irq:
                assert writes[10:] == [(0x68, 1), (0x40, 1)]
                assert all(v == 0 for _, v in returns)
            else:
                assert (
                    (0x40, 1) not in writes
                    and returns[1][1] != 0
                    and returns[-1][1] == 0
                )
        else:
            assert not registrations and not writes
            assert [v for _, v in returns] == [-30, -20, 0, 0]
        pitch, span = event
        assert pitch == step * 2
        return dict(
            mode=hex(mode),
            event=dict(pitch=pitch, span=span),
            address=hex(ptr),
            width=cols,
            height=rows,
            pitch=step * 2,
            count=repeats,
            extra_bytes=rows * step * 2 - span,
            nominal_end_exclusive=hex(ptr + rows * step * 2),
            stock_bytes_remaining=None if high else region[1] - rows * step * 2,
            writes=[(hex(PREC + off), hex(v)) for off, v in writes],
            irq_handler=registrations,
            return_after_calls=returns,
            start_written=(0x40, 1) in writes,
            caller_570=1,
        )

    return case(segments, profile, mode, rectangles, geometry, consume=consume)


def replay(segments, profile):
    result = {hex(k): run(segments, profile, k) for k in (0x5E, 0x5F, 0x71, 0x76, 0xA1)}
    assert result["0x5e"]["writes"] == result["0x5f"]["writes"]
    assert result["0x71"]["writes"] == result["0x76"]["writes"]
    for k in (0x5E, 0x71, 0x76):
        a = run(segments, profile, k, geometry=(0x37, 0))
        assert a["extra_bytes"] == 0 and a["event"] == result[hex(k)]["event"]
        result[hex(k) + "_no_extra"] = a
    for rows in (2912, 2940, 2956):
        r = (0, 16, 28, 3968, 0, 2956 - rows, rows, 3882)
        b = run(segments, profile, 0xA1, r)
        assert b["height"] == rows and b["pitch"] == 7936
        result["a1_candidate_" + str(rows)] = b
    result["high_address"] = run(segments, profile, 0x76, high=True)
    result["registration_error"] = run(segments, profile, 0x76, fail_irq=True)
    return dict(scope=__doc__, cases=result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", required=True, type=Path)
    if not __debug__:
        parser.error("Enable assertions")
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
