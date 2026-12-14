"""GFX100S 2.13 recorder LDF selection and device configuration.

Replay the event-sum and job fragments in isolation. Metadata, scratch bases,
class/height substitutions and the test profile row are synthetic inputs.
Observe device validation and register writes, with no optical model. The
separate stock A/B worker replay inherits replay_isp_card's simulated RTOS,
memory setup and device completions; it varies the input sum between frames.
"""

import argparse
import json
from pathlib import Path

import unicorn
from unicorn import arm_const as arm

from replay_isp_card import Card, CTX, JOB, TOP, inputs
from replay_movie_events import read_segments_and_profile
from replay_outer_slots import setup
from replay_sensor_windows import CFG, RAM

BASE = 0xFFF83000
EVENT = RAM + 0x18000
TABLE = 0x15B85
COEFFICIENTS = (0x15BD3, 0x15C93, 0x19E70, 0x19F30)
SCRATCH = RAM + 0x20000
GROUPS = (None, 0, 1, 0, 2, 2, 3, 3)
SUM_FIELDS = (0xCA, 0xCE, 0xD8, 0xCC)
DIAG = "recfGetLdfCorrectValue(), recfGetStsCCDDrive"


def fragment(segments, profile):
    u, put, get, read, run = setup(segments, profile, 0x5E)
    u.mem_map(BASE, 4096)
    errors = []
    calls = []
    writes = []
    height = None

    def observe(uc, pc, size, data):
        lr = uc.reg_read(arm.UC_ARM_REG_LR)
        if pc == TOP:
            calls.append((lr - 4, read(1)))
            if height is None:
                return
            uc.reg_write(arm.UC_ARM_REG_R0, height)
        else:
            errors.append(
                bytes(uc.mem_read(read(0), 80)).split(b"\0")[0].decode("ascii")
            )
        uc.reg_write(arm.UC_ARM_REG_PC, lr)

    def trace(uc, op, address, size, value, data):
        assert size == 4
        writes.append((address - BASE, value))

    for pc in (TOP, 0x02311548):
        u.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)
    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, trace, begin=BASE, end=BASE + 0x50)
    limit = run(0x0129D578, R0=0x15B80)
    assert limit == 480 and profile[0xA8] & 0x80 == 0
    profiles = []
    for i in range(4):
        offset = TABLE + 19 * i
        a, b, *data, c = get(CFG + offset, "2B8HB")
        inv_x, inv_y, w, h = data[:4]
        assert (inv_x, inv_y) == (0x1C0000 // w, 0x1C0000 // h)
        profiles.append(dict(offset=hex(offset), flags=(a, b, c), words=data))
    assert [p["words"][3] for p in profiles] == [4384, 3193, 1112, 916]
    for off in COEFFICIENTS:
        assert get(CFG + off, "96H") == (1024,) * 96

    # Stage-3 movie metadata. Supply field values and take the ARM prologue's
    # argument convention at 0x02313D20, skipping unrelated context setup.
    fp = RAM + 0x17000
    put(fp + 8, "I", EVENT + 0xBC)
    assert get(0x02313D30, "I")[0] == 0xE50B1088  # str r1,[fp,#-0x88]

    def metadata(parts, enable):
        for off, value in zip(SUM_FIELDS, parts):
            put(EVENT + off, "h", value)
        put(EVENT + 0xD6, "h", 13)
        put(fp - 0x88, "I", enable)
        put(CTX + 0x1B60, "H", 0xABCD)
        run(0x02314674, 0x023146F4, R4=CTX, R11=fp)
        run(0x02314D54, 0x02314D70, R4=CTX, R11=fp)
        value, peer = get(CTX + 0x1B60, "2H")
        assert value == (sum(parts) & 65535 if enable else 0xABCD)
        assert peer == (sum(parts) + 13) & 65535
        assert get(CTX + 0x4014, "H") == (value if enable else 0,)
        return value

    assert not get(CTX + 0x4014, "H")[0]
    metadata((120, 120, 120, 120), 0)
    f, ptr, bank = RAM + 0x100, RAM + 0x200, RAM + 0x300
    put(ptr + 4, "I", bank)
    put(bank + 4, "2I", SCRATCH, 0x72000000)
    sentinel = bytes([0xA5]) * 0xB400

    def case(mode, parts=(127, 212, -19, 160), *, klass=None, split=None, change=False):
        nonlocal height
        height = split
        errors.clear()
        calls.clear()
        put(EVENT + 0xDD, "B", mode)
        run(0x02314F30, 0x02314F48, R4=CTX, R11=fp)
        original = get(CTX + 0xE8C, "I")[0]
        assert errors == ([] if original else ["recfGetCmosMode()"])
        if klass is not None:
            put(CTX + 0xE8C, "I", klass)
        k = get(CTX + 0xE8C, "I")[0]
        value = metadata(parts, 1)
        errors.clear()
        u.mem_write(SCRATCH, sentinel)
        u.mem_write(JOB, bytes(0x3000))
        run(0x022AB9A4, R0=CTX, R1=3, R2=f)
        assert get(f, "I") == (0x35CF,)
        row = TABLE + 2 * 19
        if change:
            # The reciprocal fit across four rows motivates this emulated
            # value; it does not identify an optical calibration model.
            assert k == 4 and split == 1456
            for off, v in (
                (4, 0x1C0000 // split),
                (8, split),
                (14, split),
                (16, split),
            ):
                put(CFG + row + off, "H", v)
        run(0x022B41D0, 0x022B4214, R0=CTX, R1=f, R2=ptr, R3=JOB)
        u.emu_start(0x022B4374, 0x022B4390, count=500000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == 0x022B4390
        rec = get(JOB + 0x10, "I")[0]
        active = k != 0 and value <= limit
        assert rec == (JOB + 0x5EC if active else 0)
        assert errors == ([DIAG] if not k and value <= limit else [])
        out = dict(
            mode=hex(mode),
            original_class=original,
            used_class=k,
            parts=parts,
            sum_u16=value,
            split_override=split,
            test_profile=change,
            diagnostics=errors.copy(),
            enabled=bool(rec),
        )
        raw = u.mem_read(SCRATCH, len(sentinel))
        if not rec:
            assert (
                raw == sentinel and not calls and not any(u.mem_read(JOB + 0x5EC, 44))
            )
            return out
        assert calls == [(0x022B3DB8, 0), (0x022B3DF8, 0), (0x022B3E08, 1)]
        group = GROUPS[k]
        off = TABLE + 19 * group
        assert get(rec, "2B") == (1, get(CFG + off + 18, "B")[0])
        assert u.mem_read(rec + 10, 18) == u.mem_read(CFG + off, 18)
        xy = get(rec + 2, "4H")
        words = get(rec + 12, "8H")
        addresses = get(rec + 28, "4I")
        expected = bytearray(sentinel)
        # Verify the whole scratch allocation, including untouched space
        # between six-byte packed writes. Four 12-bit values of 0x400.
        for j in range(4):
            t = j * 0x2D00
            assert addresses[j] == 0x72000000 + t
            for cell in range(24):
                start = t + cell * 54
                expected[start : start + 6] = bytes.fromhex("000440000440")
        assert raw == expected
        writes.clear()
        assert run(0x021EB89C, R0=rec) == 0
        assert [a for a, v in writes] == [0, *range(0x28, 0x54, 4)]
        assert writes[0][1] & 12 == 12
        pairs = (*xy, *get(rec + 10, "2B"), *words)
        assert [v for a, v in writes[1:]] == [
            *((x << 16) | y for x, y in zip(pairs[::2], pairs[1::2])),
            *addresses,
        ]
        out.update(
            group=group,
            xy=xy,
            words=words,
            registers={hex(BASE + a): hex(v) for a, v in writes},
        )
        if change:
            u.mem_write(CFG + row, bytes(profile[row : row + 19]))
        return out

    cases = {
        hex(mode): case(mode) for mode in (1, 0x3D, 0x51, 0x56, 0x5E, 0x5F, 0x6B, 0xA1)
    }
    cases.update(
        class3=case(0xA1, klass=3),
        over=case(0x5E, (127, 212, -19, 161)),
        negative=case(0x5E, (-1, 0, 0, 0)),
        wrapped=case(0x5E, (32767, 32767, 2, 480)),
        a1_over=case(0xA1, (481, 0, 0, 0)),
        a1_height=case(0xA1, split=1456),
        a1_class4=case(0xA1, klass=4),
        a1_class4_height=case(0xA1, klass=4, split=1456),
        a1_class4_profile=case(0xA1, klass=4, split=1456, change=True),
    )
    # Exercise the device setter alone. The success and error paths can
    # both touch registers, so keep the return code and the last store.
    bounds = []
    rec = JOB + 0x5EC
    for delta, fmt, limit_exclusive in (
        (4, "H", 0x4000),
        (14, "H", 0x800),
        (18, "H", 0x4000),
    ):
        previous = get(rec + delta, fmt)[0]
        for value in (limit_exclusive - 1, limit_exclusive):
            writes.clear()
            put(rec + delta, fmt, value)
            status = run(0x021EB89C, R0=rec)
            signed = status - (1 << 32) if status >= 1 << 31 else status
            assert signed == (-30 if value == limit_exclusive else 0)
            bounds.append(
                dict(
                    offset=hex(delta),
                    value=value,
                    result=signed,
                    last_write=hex(BASE + writes[-1][0]),
                )
            )
        put(rec + delta, fmt, previous)
    return dict(
        device_bounds=bounds,
        profile_rows=profiles,
        coefficient_tables=list(map(hex, COEFFICIENTS)),
        words_per_table=96,
        constant=1024,
        sparse_span=0x510,
        threshold=limit,
        sum_offsets=list(map(hex, SUM_FIELDS)),
        cases=cases,
    )


def handoff(segments, profile, first, second):
    pair = inputs(segments, profile, True)
    m = Card(segments, profile, pair[0], False, None)
    frames = []
    writes = {}
    sums = []
    reads = []

    def capture(u, op, a, n, v, d):
        if a == CTX + 0x1B60:
            sums.append(m.get(a, "H")[0])
        elif a == JOB + 0x10:
            reads.append(m.read("pc"))
        elif a == BASE or BASE + 0x28 <= a <= BASE + 0x50:
            writes[a - BASE] = v

    for kind, a, b in (
        (unicorn.UC_HOOK_MEM_WRITE, BASE, BASE + 0x50),
        (unicorn.UC_HOOK_MEM_READ, CTX + 0x1B60, CTX + 0x1B61),
        (unicorn.UC_HOOK_MEM_READ, JOB + 0x10, JOB + 0x13),
    ):
        m.cpu.hook_add(kind, capture, begin=a, end=b)
    for i, sample in enumerate(pair):
        v = (first, second)[i]
        m.put(CTX + 0x1B60, "H", v)
        writes.clear()
        sums.clear()
        reads.clear()
        _, result = m.audit(sample, i)
        assert sums and set(sums) == {v}
        rec = m.get(JOB + 0x10, "I")[0]
        assert 0x021EE46C in reads
        assert (0x022ABBF0 in reads) == bool(i)
        assert result["preparation"] == ("0x22abb88" if i else "0x22b41d0")
        assert rec == (JOB + 0x5EC if first <= 480 else 0)
        assert (writes[0] >> 2) & 3 == (3 if rec else 0)
        ptrs = []
        if rec:
            ptrs = [writes[a] for a in range(0x44, 0x54, 4)]
            origin = int((frames[0] if i else result)["scratch"], 16)
            assert ptrs == [origin + 0x2D00 * j for j in range(4)]
            assert m.get(rec + 28, "4I") == tuple(ptrs)
            assert [writes[a] for a in (0x28, 0x2C)] == [0x03CF022B, 0x0B660679]
        else:
            assert not any(k >= 0x28 for k in writes)
        frames.append(
            dict(
                sum_u16=v,
                preparation=result["preparation"],
                scratch=result["scratch"],
                ldf_enabled=bool(rec),
                ldf_tables=list(map(hex, ptrs)),
                returned=result["returned_slot"],
            )
        )
    return frames


def replay(segments, profile):
    result = fragment(segments, profile)
    c = result["cases"]
    assert c["0x5e"]["xy"] == (975, 555, 2918, 1657)
    assert c["0x5e"]["registers"] == c["a1_class4"]["registers"]
    assert c["a1_class4_height"]["xy"] == (975, 727, 2918, 2183)
    assert c["a1_class4_height"]["words"] == (
        940,
        1650,
        1952,
        1112,
        1952,
        1960,
        1112,
        1112,
    )
    assert c["a1_class4_profile"]["words"] == (
        940,
        1260,
        1952,
        1456,
        1952,
        1960,
        1456,
        1456,
    )
    assert c["a1_class4_height"]["xy"] == c["a1_class4_profile"]["xy"]
    assert c["a1_height"]["diagnostics"] == c["0xa1"]["diagnostics"] == [DIAG]
    assert not c["a1_over"]["diagnostics"] and not c["a1_over"]["enabled"]
    return dict(
        scope=__doc__,
        fragment=result,
        stock_workers=[
            handoff(segments, profile, 480, 481),
            handoff(segments, profile, 481, 480),
        ],
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", required=True, type=Path)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
