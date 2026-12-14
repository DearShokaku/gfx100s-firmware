"""Replay GFX100S 2.13 ARM sensor timing requests through the two MMIO write paths.

The mode, scenario, multiplier column and runtime flags are controlled inputs.
No functions are stubbed. MMIO is ordinary RAM. Counts describe timing intervals,
not pixel rows. No hardware acknowledgment, exposure or frame delivery is modeled.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from inspect_video_readout import STREAM_BASE, mode_fields
from replay_movie_events import read_segments_and_profile
from replay_recorder_slots import slot_cpu

PROFILE = 0x04E08000
FLAG = 0x019FAE30
REQ = 0x0337A698
STATE = 0x02FEE6C8
MMIO = 0xFFF6C190
STOP = 0x70000000
OUT = STOP + 0x100
TABLE = 0x0283D778
INDEX = 0x0283EE98
ENTRY = 0x025016A8
# Even and odd scenarios use distinct profile records for the same rate.
SCENES = {1786: 24000, 1792: 30000, 1796: 60000}
MODES = (0x5E, 0x5B, 0x6F, 0xA1, 0xA2)
PROBES = (
    0x0250700C,
    0x02505C44,
    0x0246DA48,
    0x0246DA84,
    0x024F71F8,
    0x0250CFC4,
    ENTRY,
    0x025017D4,
    0x025017F8,
    0x02501834,
    0x024FBBA8,
    0x02393548,
    0x02393600,
    0x02509BCC,
)


class Replay:
    def __init__(self, segments, profile):
        self.cpu = slot_cpu(segments)
        for page in (
            0x018C3000,
            0x019FA000,
            0x0337A000,
            0x02FEE000,
            0x02D91000,
            0x02C45000,
            0x032A0000,
            0xFFF6C000,
        ):
            self.cpu.mem_map(page, 4096)
        self.cpu.mem_map(PROFILE, len(profile))
        self.cpu.mem_map(STOP, 0x20000)
        self.cpu.mem_write(PROFILE, bytes(profile))
        self.put(0x018C3CF0, "I", PROFILE)
        assert profile[0x3252] == profile[0x80] == 0
        for pc in PROBES:
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.code, begin=pc, end=pc)
        for a, b in (
            (TABLE, 0x0283E7A8),
            (INDEX, INDEX + 209 * 4),
            (PROFILE, PROFILE + len(profile)),
        ):
            self.cpu.hook_add(unicorn.UC_HOOK_MEM_READ, self.read, begin=a, end=b - 1)
        for a, b in ((STATE, STATE + 17), (MMIO, MMIO + 36)):
            self.cpu.hook_add(unicorn.UC_HOOK_MEM_WRITE, self.write, begin=a, end=b - 1)
        self.reset()

    def reset(self):
        self.reads = set()
        self.path = []
        self.writes = []
        self.bus = []
        self.words = None
        self.compare = None
        self.output = None
        self.division = None

    def put(self, addr, fmt, *values):
        self.cpu.mem_write(addr, struct.pack("<" + fmt, *values))

    def get(self, addr, fmt):
        n = struct.calcsize("<" + fmt)
        return struct.unpack("<" + fmt, self.cpu.mem_read(addr, n))

    def call(self, entry, *args):
        self.cpu.reg_write(arm.UC_ARM_REG_SP, STOP + 0x1E000)
        self.cpu.reg_write(arm.UC_ARM_REG_LR, STOP)
        for i, v in enumerate(args):
            self.cpu.reg_write(arm.UC_ARM_REG_R0 + i, v)
        self.cpu.emu_start(entry, STOP, count=50000)
        assert self.cpu.reg_read(arm.UC_ARM_REG_PC) == STOP
        return self.cpu.reg_read(arm.UC_ARM_REG_R0)

    def code(self, cpu, pc, size, _):
        self.path.append(pc)
        if pc == ENTRY:
            self.output = cpu.reg_read(arm.UC_ARM_REG_R0)
        elif pc == 0x025017D4:
            self.compare = (
                cpu.reg_read(arm.UC_ARM_REG_R2),
                cpu.reg_read(arm.UC_ARM_REG_R9),
            )
        elif pc == 0x025017F8:
            self.words = self.get(self.output, "5I")
        elif pc == 0x02509BCC:
            self.division = (
                cpu.reg_read(arm.UC_ARM_REG_R3),
                cpu.reg_read(arm.UC_ARM_REG_R0),
            )

    def read(self, cpu, kind, addr, size, value, _):
        self.reads.add(addr)

    def write(self, cpu, kind, addr, size, value, _):
        pc = cpu.reg_read(arm.UC_ARM_REG_PC)
        if addr >= MMIO:
            assert pc == 0x0005AF98 and size == 4
            self.bus.append((addr, value))
        else:
            self.writes.append((pc, addr, value))

    def run(self, mode, scene):
        self.reset()
        # The setters load the scenario and the multiplier column. The caller
        # supplies a mode independently of these two fields.
        self.call(0x02509570, scene)
        self.call(0x02509590, 0)
        assert self.call(0x02508CE8, 2, mode, 0) == 0
        assert self.get(0x0337A4E2, "B") == (mode,)
        usec = self.call(0x02509B9C)
        s, h1, p, h2, q, k, n = self.get(STATE + 2, "7H")
        assert (h1, h2, k) == (27, 27, 2)
        ticks = p * s + q * (n - s)
        assert self.division == (ticks, 72) and usec == ticks // 72
        expected = []
        for offset in (0, 16):
            base = MMIO + offset
            expected.extend(
                [
                    (base, s | (1 << 16 if not offset else 0)),
                    (base + 8, h1 << 16 | p),
                    (base + 12, h2 << 16 | q),
                    (base + 4, k << 16 | n),
                    (MMIO + 32, 7),
                ]
            )
        assert self.bus == expected
        return n, s, p, q, ticks, usec


def describe(data, mode):
    info = mode_fields(data, mode)
    drive = info[8]
    addr = TABLE + drive * 28
    row = struct.unpack_from("<7I", data, addr - STREAM_BASE)
    assert row[0] == row[1] == row[4] and row[2:4] == info[-2:]
    return {
        "geometry": info[3:5],
        "nominal_fps": info[7],
        "drive": drive,
        "row_address": hex(addr),
        "row_words": row,
        "third_word_threshold": row[1] - row[6],
    }


def case(m, mode, meta, scene):
    n, s, p, q, ticks, usec = m.run(mode, scene)
    assert m.path == [pc for pc in PROBES if pc != 0x02501834], list(map(hex, m.path))
    rate = SCENES[scene & ~1]
    request = m.get(REQ, "IHBBII")
    assert request == (rate * 100 // 1001, 1, 2, 0, 1001, rate)
    row = meta["row_words"]
    addr = int(meta["row_address"], 16)
    assert {a for a in m.reads if TABLE <= a < 0x0283E7A8} == set(
        range(addr, addr + 28, 4)
    )
    assert INDEX + 4 * mode in m.reads and (p, q) == row[2:4]
    assert {PROFILE + 0x3252, PROFILE + 0x705F + (scene - 1786) // 2} <= m.reads
    assert (0x02507074, STATE + 2, row[4]) in m.writes and (
        0x0250708C,
        STATE + 14,
        row[0],
    ) in m.writes
    assert m.writes[-2:] == [(0x02507160, STATE + 14, n), (0x02507168, STATE + 2, s)]
    threshold = meta["third_word_threshold"]
    assert m.compare == (n, threshold)
    assert m.words == (mode, n, max(n - threshold, 0), s, 1)
    assert m.get(0x0337A63C, "II") == (0, n)
    assert ticks * rate == 72_000_000 * 1001
    assert n == (ticks // p & ~1) and n - s == ((ticks - n * p) // (q - p) & ~1)
    return {
        "scenario": scene,
        "request": request,
        "profile_keys": [hex(a - PROFILE) for a in sorted(m.reads) if a >= PROFILE],
        "output_words": m.words,
        "long_count": n - s,
        "total_minus_threshold": n - threshold,
        "ticks": ticks,
        "firmware_us_floor": usec,
        "mmio": [(hex(a), hex(v)) for a, v in m.bus],
    }


def boundary(m, mode, meta):
    # Synthesize exact multiples of the short period just below, at and
    # above the unsigned compare at 0x025017D4. Only the calculator is run.
    threshold = meta["third_word_threshold"]
    row = meta["row_words"]
    cases = []
    for n in (threshold - 2, threshold, threshold + 2):
        den = n * row[2]
        num = 72_000_000
        m.reset()
        m.put(REQ, "IHBBII", num * 100 // den, 1, 2, 0, den, num)
        assert m.call(ENTRY, OUT, mode, REQ) == OUT
        assert m.compare == (n, threshold) and m.words == (
            mode,
            n,
            max(n - threshold, 0),
            n,
            1,
        )
        cases.append(m.words)
    # A separate caller builds a reference-limited request. Its centi-fps
    # match selects the table fast path, bypassing the unsigned compare.
    m.reset()
    assert m.call(0x0250CF28, mode, OUT) == row[1]
    assert 0x02501834 in m.path and m.compare is None
    assert m.words == (mode, row[1], row[6], row[4], 1)
    return {"synthetic_near_threshold": cases, "separate_cf28_result": m.words}


def controls(m):
    # A synthetic flag and profile selector test which path keeps the
    # initial table counts. Restore the decoded profile before later cases.
    values = []
    for flag, code in (
        (0, 0x83),
        (1, 0),
        (1, 0x82),
        (1, 0x83),
        (1, 0x89),
        (1, 0x8A),
        (1, 0x8B),
        (1, 0x8C),
    ):
        m.put(FLAG, "B", flag)
        m.put(PROFILE + 0x80, "B", code)
        n, s, *_ = m.run(0x5B, 1796)
        skipped = flag and code in (0x83, 0x8A, 0x8B)
        assert (ENTRY not in m.path) == bool(skipped)
        assert (n, s) == ((2582, 2582) if skipped else (1290, 540))
        values.append([flag, hex(code), ENTRY in m.path, n, s])
    a1 = []
    for scene in (1786, 1792, 1796):
        for flag in (0, 1):
            m.put(FLAG, "B", flag)
            m.put(PROFILE + 0x80, "B", 0x8B)
            n, s, _, _, ticks, us = m.run(0xA1, scene)
            assert (ENTRY in m.path) == (not flag)
            assert 0x0246DA48 in m.path and m.get(REQ, "IHBBII")[-2:] == (
                1001,
                SCENES[scene],
            )
            assert (
                (n, s) == (2986, 2986)
                if flag
                else ticks * SCENES[scene] == 72_000_000 * 1001
            )
            a1.append(dict(scene=scene, flag=flag, n=n, short=s, ticks=ticks, us=us))
    m.put(FLAG, "B", 0)
    m.put(PROFILE + 0x80, "B", 0)

    # Check actual input bounds at the individual lower-level setters.
    tests = []
    for setter, first, limit in (
        (0x011B5CB8, 1, 65535),
        (0x011B5EE0, None, 65535),
        (0x011B5D3C, 2, 65535),
        (0x011B5F40, 2, 65535),
        (0x011B5DC8, 27, 16383),
        (0x011B5E54, 27, 16383),
        (0x011B5FCC, 27, 16383),
        (0x011B6058, 27, 16383),
        (0x011B60E4, None, 15),
    ):
        results = []
        for value in (0, 1, limit, limit + 1):
            m.reset()
            if first is None:
                m.put(OUT, "I", value)
            else:
                m.put(OUT, "II", first, value)
            ret = m.call(setter, OUT)
            valid = 1 <= value <= limit
            assert ret == (0 if valid else 0xFFFFFFE2) and len(m.bus) == int(valid)
            results.append([value, hex(ret), len(m.bus)])
        tests.append([hex(setter), results])
    # Exercise the actual clamp independently with otherwise valid state.
    n, s, *_ = m.run(0x5B, 1796)
    clamped = []
    for short in (n - 2, n, n + 2):
        m.reset()
        m.put(STATE + 2, "H", short)
        m.cpu.ctl_flush_tb()
        m.cpu.emu_start(0x02507118, 0x02507130, count=10)
        assert m.cpu.reg_read(arm.UC_ARM_REG_PC) == 0x02507130
        (final,) = m.get(STATE + 2, "H")
        assert final == min(n, short)
        assert m.writes == ([(0x0250712C, STATE + 2, n)] if short > n else [])
        clamped.append([n, short, final])
    m.cpu.ctl_flush_tb()
    m.put(STATE + 2, "H", s)
    m.put(STATE + 14, "H", n + 1)
    m.reset()
    assert m.call(0x024FBBA8, 2) == 0 and m.get(STATE + 14, "H") == (n,)
    assert [v & 0xFFFF for a, v in m.bus if a in (MMIO + 4, MMIO + 20)] == [n, n]
    # A zero short count is rejected at both setters. Submission still
    # returns zero, despite missing both first-register writes.
    m.run(0x5B, 1796)
    m.put(STATE + 2, "H", 0)
    rejected = [m.call(pc, STATE) for pc in (0x02393548, 0x02393600)]
    m.reset()
    returned = m.call(0x024FBBA8, 2)
    assert rejected == [0x86, 0x86] and returned == 0 and len(m.bus) == 8
    assert all(a not in (MMIO, MMIO + 16) for a, _ in m.bus)
    return {
        "flag_selector_calculator_total_short": values,
        "A1_selector_8b": a1,
        "setter_value_return_write_count": tests,
        "total_input_short_final_short": clamped,
        "odd_total_before_after": [n + 1, n],
        "zero_short": {
            "pair_status": rejected,
            "outer_status": returned,
            "writes": len(m.bus),
        },
    }


def wide_modes(m, data):
    """Cross 4K-sized HD/EXZM windows with six explicit scenario requests."""
    rates = (
        (24000, 1001),
        (240, 10),
        (250, 10),
        (30000, 1001),
        (500, 10),
        (60000, 1001),
    )
    groups = {}
    for mode in range(0xD1):
        tag, category, geometry, w, h, _, _, _, drive, ref, *_ = mode_fields(data, mode)
        if category not in ("HD", "EXZM") or w < 3840 or h < 2160:
            continue
        meta = describe(data, mode)
        branch = m.call(0x023991C8, mode)
        assert branch == data[0x028DE98C - STREAM_BASE + 12 * mode + 2]
        cases = []
        for index, (num, den) in enumerate(rates):
            # Class 0 may carry over the previous short period. Use an
            # explicit common predecessor for the whole matrix.
            m.run(0x5E, 1786)
            scene = 1786 + 2 * index
            n, s, p, q, ticks, us = m.run(mode, scene)
            if branch < 2:
                assert 0x51 <= mode <= 0x55 and m.get(REQ, "IHBBII")[-2:] == (100, 2998)
                assert m.words is None and 0x0246DA48 not in m.path
                assert (n, s, p, q, ticks) == (2582, 2582, 930, 932, 2401260)
                cases.append([n, s, None])
                continue
            assert m.get(REQ, "IHBBII")[-2:] == (den, num)
            assert ticks * num == 72_000_000 * den and m.compare == (
                n,
                meta["third_word_threshold"],
            )
            assert (p, q) == meta["row_words"][2:4]
            assert m.words == (mode, n, max(0, n - meta["third_word_threshold"]), s, 1)
            cases.append([n, s, m.words[2]])
        group = groups.setdefault(
            f"{drive}/{branch}",
            dict(
                modes=[],
                category=category,
                geometry=geometry,
                dimensions=(w, h),
                reference_fps=ref,
                threshold=meta["third_word_threshold"],
                n_s_third_by_rate=cases,
            ),
        )
        assert (geometry, (w, h), cases) == (
            group["geometry"],
            group["dimensions"],
            group["n_s_third_by_rate"],
        )
        group["modes"].append(tag)
    assert {k: len(v["modes"]) for k, v in groups.items()} == {
        "35/0": 3,
        "35/1": 2,
        "35/3": 8,
        "36/3": 8,
        "30/2": 1,
        "40/2": 1,
    }
    assert all(
        v[2] == (None if key in ("35/0", "35/1") else 0)
        for key, group in groups.items()
        for v in group["n_s_third_by_rate"][-2:]
    )
    transitions = []
    for prev in (0x5E, 0xA1):
        for nxt in (0x51, 0x52, 0x53, 0x54, 0x55, 0x5B, 0x5E):
            period = m.run(prev, 1786)[2]
            low = m.get(INDEX + 4 * prev + 2, "H")[0] & 7
            first = m.run(nxt, 1786)
            second = m.run(nxt, 1786)
            inherit = low in (2, 3) and nxt in (0x51, 0x54, 0x55)
            assert first[2] == (period if inherit else 930)
            assert second[2] == 930 and first[3] == second[3] == 932
            transitions.append(
                dict(
                    previous=hex(prev),
                    low=low,
                    mode=hex(nxt),
                    short_periods=(period, first[2], second[2]),
                    ticks=(first[4], second[4]),
                )
            )
    return dict(
        rates=rates,
        predecessor="0x5e",
        groups_by_drive_and_branch=groups,
        transitions=transitions,
    )


def main():
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    segments, profile = read_segments_and_profile(parser.parse_args().dat)
    m = Replay(segments, profile)
    report = {
        "inputs": "0x02509570(scene), 0x02509590(0), 0x02508CE8(2,mode,0). Scenario and mode are paired manually.",
        "limits": "Zero runtime flags, stock profile unless stated. MMIO modeled as RAM. No pixel or bus timing evidence.",
        "request_fields": [
            "centi_fps",
            "multiplier",
            "rounding",
            "padding",
            "denominator",
            "numerator",
        ],
        "result_fields": ["mode", "total", "third_word", "short", "multiplier"],
        "checked_path": [hex(a) for a in PROBES if a != 0x02501834],
        "modes": {},
    }
    for mode in MODES:
        meta = describe(segments[STREAM_BASE], mode)
        rows = []
        for scene in SCENES:
            a = case(m, mode, meta, scene)
            b = case(m, mode, meta, scene + 1)
            assert a["mmio"] == b["mmio"] and a["output_words"] == b["output_words"]
            rows.extend((a, b))
        report["modes"][hex(mode)] = {**meta, "cases": rows, **boundary(m, mode, meta)}
    for left, right in [("0x5e", "0x5b"), ("0xa1", "0xa2")]:
        a, b = (report["modes"][key]["cases"] for key in (left, right))
        assert all(x["mmio"] == y["mmio"] for x, y in zip(a, b))
    report["wide_HD_EXZM"] = wide_modes(m, segments[STREAM_BASE])
    report["controls"] = controls(m)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
