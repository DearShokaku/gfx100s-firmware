"""GFX100S 2.13 recorder mode selection, geometry indexing and isolated class 3.

Replay the two metadata readers, event fragments, alternate index and geometry
lookup. A transient Unicorn-only control routes A1 to a class absent from the
stock classifier. Its pre-existing record is distinct from the movie target.
Profile and OB probes stop before pixel correction. The allocator selector
and the separate 0x0229A5F0 input are controlled; neither is evidence that
A1 follows that route. No output firmware or device work is modeled.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_outer_slots import setup
from replay_sensor_windows import RAM

CLASSIFIER = 0x02296420
LOOKUP = 0x02295D1C
G3 = 0x02736988
G4 = 0x02736AA8
CLASS3_CONTROL = RAM + 0x48000


def install_class3(cpu):
    """Extend the failed-lookup branch for A1 in a disposable ARM emulator.

    Requires mapped, unused scratch RAM from 0x70048000 through 0x7004801B.
    Retains the two original prologue words for other unrecognized modes.
    Does not touch geometry, split functions, or the second mode lookup.
    """
    if not isinstance(cpu, unicorn.Uc):
        raise TypeError("Unicorn instance required")
    fail = 0x022964A0
    prologue = bytes(cpu.mem_read(fail, 8))
    assert prologue == struct.pack("<2I", 0xE92D4800, 0xE28DB004)
    assert cpu.mem_read(CLASS3_CONTROL, 28) == bytes(28)
    test = struct.pack(
        "<3I",
        0xE35100A1,  # cmp r1, #0xA1
        0x03A00003,  # moveq r0, #3
        0x012FFF1E,  # bxeq lr
    )
    cpu.mem_write(
        CLASS3_CONTROL, test + prologue + struct.pack("<2I", 0xE51FF004, fail + 8)
    )
    cpu.mem_write(fail, struct.pack("<2I", 0xE51FF004, CLASS3_CONTROL))
    cpu.ctl_flush_tb()


def watch_window(cpu, allow_a1=False):
    """Observe geometric row selection, optionally admit just (A1, 30) in Unicorn.

    Call once per emulator. The returned list accumulates (submode, row) pairs.
    """
    visits = []

    def row(uc, pc, n, user):
        pair = (uc.reg_read(arm.UC_ARM_REG_R5), uc.reg_read(arm.UC_ARM_REG_R3))
        visits.append(pair)
        if allow_a1 and pair == (0xA1, 30):
            uc.reg_write(arm.UC_ARM_REG_PC, pc + 4)

    cpu.hook_add(unicorn.UC_HOOK_CODE, row, begin=0x0239A3AC, end=0x0239A3AC)
    return visits


MODE_TABLE = 0x028DE98C
A1 = MODE_TABLE + 12 * 0xA1
CTX = RAM + 0x1000
EVENT = RAM + 0x11000
BANK = RAM + 0x12000
WINDOW = RAM + 0x13000
AUX = RAM + 0x24000
FP = RAM + 0x40000
MISS = "recfGetCmosMode()"
FALLBACK = "recfGetCorrectCaseFmS()"


def _probe(segments, profile, extend, admit, private_record, sample=None):
    cpu, put, get, read, run = setup(segments, profile, 0xA1)
    # The OB routine uses a VFP stack frame even before the first comparison.
    reg = arm.UC_ARM_REG_C1_C0_2
    cpu.reg_write(reg, cpu.reg_read(reg) | (0xF << 20))
    cpu.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    if extend:
        install_class3(cpu)
    visits = watch_window(cpu, admit)
    errors = []
    calls = []
    keys = []
    ob_keys = []
    route = 0

    def trace(uc, pc, n, data):
        lr = uc.reg_read(arm.UC_ARM_REG_LR)
        if pc == CLASSIFIER:
            calls.append((lr - 4, read(1)))
        elif pc == 0x0129D578:
            keys.append(read(0))
        elif pc == 0x0129D5FC:
            ob_keys.append(read(0))
        else:
            if pc == 0x012D3878:
                uc.reg_write(arm.UC_ARM_REG_R0, route)
            else:
                errors.append(
                    bytes(cpu.mem_read(read(0), 64)).split(b"\0")[0].decode("ascii")
                )
            uc.reg_write(arm.UC_ARM_REG_PC, lr)

    for pc in (CLASSIFIER, 0x02311548, 0x021D0CF8, 0x0129D578, 0x0129D5FC, 0x012D3878):
        cpu.hook_add(unicorn.UC_HOOK_CODE, trace, begin=pc, end=pc)

    put(FP + 8, "I", EVENT + 0xBC)

    def metadata(mode):
        errors.clear()
        put(EVENT + 0xDD, "B", mode)
        run(0x02314F24, 0x02314F64, R4=CTX, R6=CTX + 0x4000, R11=FP)
        k, m, selector = get(CTX + 0xE8C, "3I")
        assert get(CTX + 0x4020, "I") == (m,) == (mode,)
        expected = [] if k else [MISS]
        if (not k) or mode == 0xA1:
            expected.append(FALLBACK)
            assert selector == 5
        assert errors == expected
        return (k, selector, tuple(errors))

    # The classifier and correction function have byte inputs. Do not index
    # the 209-entry mode table beyond its bounds during the exhaustive scan.
    table = [metadata(m) for m in range(256)]
    assert all(k == 0 for k, _, _ in table[209:])
    records = {}
    for k in range(8):
        errors.clear()
        address = run(LOOKUP, R0=k)
        if k in (0, 2):
            assert address == 0x02736F28 and errors == ["CMOS_MODE_ERROR!!"]
            records[k] = None
        else:
            assert not errors and get(address, "I") == (k,)
            records[k] = dict(
                address=hex(address),
                stage0=get(address + 0x10, "2I"),
                pitch=get(address + 0x88, "I")[0] * 2,
            )
    assert records[3] == dict(address=hex(G3), stage0=(9552, 6368), pitch=19392)
    assert get(A1 + 1, "BBxH") == (30, 2, 0xA040)
    assert get(0x0275BCD8 + 0x14, "8H") == (16, 44, 3887, 2912, 19, 44, 3882, 2912)

    def window(m):
        sentinel = (0xAAAAAAAA,) * 10
        put(WINDOW, "10I", *sentinel)
        run(0x0239A33C, R0=m, R1=0, R2=WINDOW)
        row = get(WINDOW, "10I")
        return None if row == sentinel else row

    windows = [window(m) for m in range(209)]
    assert sum(v is not None for v in windows) == 108 + admit

    # Two additional metadata call sites use the active-record accessor.
    active = {}
    for m in (0x5E, 0x5F, 0xA1, 0xA2):
        put(BANK + 8, "H", 0)
        put(0x03292CD0 + 0x21, "B", m)
        run(0x022E7978, 0x022E79A8, R4=CTX, R6=BANK)
        assert get(CTX + 0x4020, "I") == (m,)
        v = run(0x022E9384, 0x022E939C, R4=CTX, R5=BANK)
        assert v == get(CTX + 0xE8C, "I")[0] == table[m][0]
        active[hex(m)] = v

    def correction():
        # Count four OB samples in each of the five checked groups. Supply
        # controlled context fields and stop before processing any samples.
        keys.clear()
        ob_keys.clear()
        errors.clear()
        run(0x02313EC4, 0x02313F64, R4=CTX, R11=FP)
        cfg = list(map(hex, keys))
        put(CTX + 0x4088, "I", AUX)
        put(AUX + 0xAB0, "4I", 4, 4, 4, 4)
        put(AUX + 0xAE0, "I", 4)
        put(CTX + 0x1B60, "H", 400)
        put(CTX + 0xD48, "I", 0)
        run(0x022B38D0, 0x021DAFF8, R4=CTX, R11=FP, SP=FP - 0xA0)
        f = read(11)
        assert read(7) == get(CTX + 0xE94, "I")[0]
        assert len(ob_keys) == 3
        return dict(
            profile_keys=cfg,
            profile_values=get(CTX + 0xE98, "8I"),
            ob_pair=(get(f - 0x60, "I")[0], get(f - 0x6C, "I")[0]),
            ob_threshold_keys=list(map(hex, ob_keys)),
        )

    cases = {}
    for m in (0x5E, 0x5F, 0x15, 0xA1):
        k, sel, diags = metadata(m)
        cases[hex(m)] = dict(
            metadata=(k, m, sel), diagnostics=diags, correction=correction()
        )
    assert cases["0xa1"]["correction"] == cases["0x15"]["correction"]
    assert cases["0x5e"]["correction"] == cases["0x5f"]["correction"]
    assert cases["0x5e"]["correction"]["ob_pair"] == (2, 3)
    assert cases["0xa1"]["correction"]["ob_pair"] == (0, 1)

    # Isolate the allocator's two literal modes. Verify all ten addresses.
    allocator = []
    for route in (0, 1):
        n = len(calls)
        run(0x0232C6C8, R0=BANK)
        mode = 0x5F if route else 0x5B
        assert calls[n:] == [(0x022964F8, mode)] * 10
        assert get(BANK + 0x400, "I") == (10,)
        for i in range(10):
            base = get(0x027445B8 + i * 8, "Q")[0]
            assert get(BANK + i * 16, "QI") == (base + 540800, 19242880)
        allocator.append(dict(route=route, mode=hex(mode), prefix=540800))
    assert sorted(set(pc for pc, m in calls)) == [
        0x022964F8,
        0x022E79A0,
        0x022E9398,
        0x02313EE0,
        0x02314F40,
    ]

    def crop(mode, aspect):
        k, _, _ = metadata(mode)
        assert k
        put(CTX + 0x8DA, "B", aspect)
        visits.clear()
        run(0x022967D0, R0=CTX, R1=k, R2=0)
        assert visits == [(0x15, 0), (mode, get(MODE_TABLE + mode * 12 + 1, "B")[0])]
        run(0x02296F90, R0=CTX, R1=RAM + 0x400, R2=RAM + 0x200)
        return dict(
            local_81c=get(CTX + 0x81C, "3I"),
            stage0=get(CTX + 0x830, "2I"),
            ratio_838=get(CTX + 0x838, "2I"),
            origin_8a8=get(CTX + 0x8A8, "2I"),
            descriptor=get(RAM + 0x418, "4I"),
        )

    stock5e = crop(0x5E, 2)
    assert stock5e["local_81c"] == (3887, 1860, 3887)
    assert stock5e["ratio_838"] == (3868, 2175)
    output = dict(
        stock_records=records,
        active=active,
        allocator=allocator,
        cases=cases,
        stock5e=stock5e,
    )
    if extend:
        output["default3"] = crop(0xA1, 0)
        cpu.mem_write(G3, private_record)
        assert run(LOOKUP, R0=3) == G3
        assert crop(0x5E, 2) == stock5e
        variants = {}
        for kind in (2, 3):
            for flags in (0xA040, 0xA046):
                put(A1 + 2, "B", kind)
                put(A1 + 4, "H", flags)
                w = window(0xA1)
                if admit:
                    assert w == (
                        0,
                        16,
                        44,
                        2912,
                        3887,
                        1184 if kind == 2 else 19,
                        44,
                        2912,
                        3882,
                        1,
                    )
                else:
                    assert w is None
                variants[f"{kind}/{flags:#x}"] = w
        result = crop(0xA1, 0)
        assert result["local_81c"] == (
            (3887, 2868, 3887) if admit else (0, 0xFFFFFFD4, 0)
        )
        assert result["origin_8a8"] == (0, 44)
        assert result["stage0"] == (3882, 2912)
        assert result["ratio_838"] == (3882, 2911)
        assert result["descriptor"] == (23855104, 8192, 7774, 2912)
        output.update(variant_windows=variants, private3=result)
        # Compare another entry independently. Its mode-pair choice is made
        # from format fields, not from the classification at context +0xE8C.
        # Use the hypothetical full-height descriptor as a sensitivity test.
        if sample is not None:
            src, dst = RAM + 0x16000, RAM + 0x17000
            cpu.mem_write(src, sample)
            put(CTX + 0x8CC, "B", 0x2C)
            put(CTX + 0x8D9, "B", 8)
            visits.clear()
            run(0x0229A5F0, R0=CTX, R1=src, R2=dst, R3=dst + 0x80)
            assert visits == [(0x15, 0), (0x5B, 4)]
            first = get(dst, "Q4H2I")
            second = get(dst + 0x80, "Q4H2I")
            delta = first[0] - get(src + 8, "Q")[0]
            assert delta == 540800 and first[0] == second[0]
            assert first[1:] == (1278, 930, 1943, 1943, 8192, 23855104)
            assert second[1:] == (1450, 1451, 1934, 1934, 8192, 23855104)
            assert get(CTX + 0xE8C, "3I") == (3, 0xA1, 5)
            assert get(CTX + 0x830, "2I") == (3868, 2176)
            output["separate_format_probe"] = dict(
                entry="0x0229a5f0",
                mode_rows=visits.copy(),
                delta=delta,
                stage0=get(CTX + 0x830, "2I"),
                first=first,
                second=second,
            )
    return table, windows, output


def replay(segments, profile):
    from replay_outer_card import prepare

    # A separate emulated ISP experiment supplies geometry only. No row,
    # frame, or correction constants are learned from hardware.
    event = dict(pitch=8192, span=2956 * 8192, split=(1456, 1456))
    _, _, pair = prepare(segments, profile, 2956, 3, 0, event=event)
    private_record = bytearray(pair[0][1])
    struct.pack_into("<I", private_record, 0, 3)
    a, w, stock = _probe(segments, profile, False, False, None)
    b, v, controlled = _probe(segments, profile, True, False, bytes(private_record))
    c, u, admitted = _probe(
        segments, profile, True, True, bytes(private_record), pair[0][0]
    )
    assert b == c and w == v
    assert [i for i in range(256) if a[i] != b[i]] == [0xA1]
    assert [i for i in range(209) if w[i] != u[i]] == [0xA1]
    assert b[0xA1] == (3, 5, (FALLBACK,))
    assert stock["allocator"] == controlled["allocator"] == admitted["allocator"]
    recognized = {hex(i): (k, s) for i, (k, s, _) in enumerate(a) if k}
    assert len(recognized) == 26 and not any(k == 3 for k, s in recognized.values())
    assert [recognized[hex(m)] for m in (0x3D, 0x5E, 0x5F)] == [
        (2, 11),
        (4, 12),
        (4, 13),
    ]
    return dict(
        scope=__doc__,
        recognized_mode_to_class_and_correction=recognized,
        byte_inputs=256,
        changed_mode="0xa1",
        window_scans=209,
        writable_window_counts=[
            sum(x is not None for x in sequence) for sequence in (w, u)
        ],
        stock=stock,
        controlled=controlled,
        admitted=admitted,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
