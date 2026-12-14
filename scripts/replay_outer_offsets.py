"""Check the 2.13 capture and 0x126E address conversions on synthetic events.

Run the event unpacking, classification and descriptor fragments, not the
scheduler or complete workers. Stock 5E uses the route-3 pool and geometry.
For A1 only, model a pool and supply a private geometry after checking class 0.
The table projections are layout hypotheses, not measurements of DMA writes,
pixel order, EXZM horizontal coordinates, ISP margins or hardware alignment.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_recorder_slots import slot_cpu

RAM, CFG = 0x70000000, 0x04E08000
CTX, EVENT, MSG = RAM + 0x2000, RAM + 0x100, RAM + 0x1100
GEOM, POOL, FP, SP = RAM + 0xC000, RAM + 0xC200, RAM + 0xF000, RAM + 0xE000
G4 = 0x02736AA8
POOL_ENTRY = 0x02734DA0 + (3 * 33 + 0x19) * 8
BASE = 0x60000000


def build_source(
    segments, profile, *, address, allocation, capacity, pitch, span, geometry, slot=0
):
    """Return a worker-compatible synthetic A1 tuple after matching both paths."""
    if len(geometry) != 0x120 or not allocation <= address < allocation + capacity:
        raise ValueError(
            "Provide one geometry record and an event inside the allocation"
        )
    return _exercise(
        segments,
        profile,
        (address, allocation, capacity, pitch, span, bytes(geometry), slot),
    )


def replay(segments, profile):
    return _exercise(segments, profile, None)


def _exercise(segments, profile, probe):
    cpu = slot_cpu(segments)
    for a, n in (
        (RAM, 0x10000),
        (0x018C3000, 4096),
        (0x02FEC000, 4096),
        (CFG, len(profile)),
    ):
        cpu.mem_map(a, n)
    cpu.mem_write(CFG, bytes(profile))

    def put(a, fmt, *args):
        cpu.mem_write(a, struct.pack("<" + fmt, *args))

    def get(a, fmt):
        return struct.unpack("<" + fmt, cpu.mem_read(a, struct.calcsize("<" + fmt)))

    def run(pc, end, **regs):
        for r, v in dict(sp=SP, lr=RAM, r11=FP, **regs).items():
            cpu.reg_write(getattr(arm, "UC_ARM_REG_" + r.upper()), v)
        cpu.emu_start(pc, end, count=10000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == end
        return cpu.reg_read(arm.UC_ARM_REG_R0)

    errors = []
    override = False

    def enter(u, pc, n, x):
        r0 = u.reg_read(arm.UC_ARM_REG_R0)
        if pc == 0x02311548:
            errors.append(bytes(u.mem_read(r0, 48)).split(b"\0")[0].decode("ascii"))
        elif override:
            assert r0 == 0
            u.reg_write(arm.UC_ARM_REG_R0, GEOM)
        else:
            return
        u.reg_write(arm.UC_ARM_REG_PC, u.reg_read(arm.UC_ARM_REG_LR))

    for a in (0x02311548, 0x02295D1C):
        cpu.hook_add(unicorn.UC_HOOK_CODE, enter, begin=a, end=a)
    put(0x018C3CF0, "I", CFG)
    put(0x02FECD64, "B", 3)
    put(MSG, "H", 0x126E)
    put(MSG + 16, "I", EVENT)
    put(FP + 0x14, "I", EVENT)
    put(FP + 8, "I", EVENT + 0xBC)

    def table(mode):
        idx = get(0x028DE98D + 12 * mode, "B")[0]
        a = 0x0275B60C + 58 * idx
        return dict(
            outer=get(a, "2H"),
            ccd=get(a + 4, "4H"),
            middle=get(a + 0x14, "4H"),
            static_work=get(a + 0x1C, "4H"),
        )

    uhd, a1 = table(0x5E), table(0xA1)
    assert get(G4 + 0x28, "2I") == uhd["middle"][2:]
    assert get(G4 + 0x10, "2I") == uhd["static_work"][2:]
    assert get(G4 + 0x30, "4I") == (10, 9, 16, 16)
    assert get(G4 + 0x60, "4I") == (10, 9, 16, 16)
    assert get(G4 + 0x90, "4I") == (74, 154, 82, 82)
    assert get(G4 + 8, "2I") == (8, 16)
    assert get(POOL_ENTRY, "H") == (10,)
    (rom,) = get(POOL_ENTRY + 4, "I")
    stock_base, stock_bytes = get(rom + 0x10, "QI")
    assert (stock_base, stock_bytes) == (0xBAF9C000, 19783680)
    stock_event = stock_base + 66 * 8192 + 128
    assert stock_event == 0xBB020080
    assert a1["middle"] == (16, 44, 3887, 2912)
    assert a1["static_work"] == (19, 44, 3882, 2912)
    assert a1["outer"] == (3968, 2956)
    cases = {}

    def convert(capture, mode, event, pitch, span):
        cpu.mem_write(CTX, bytes(0x9000))
        cpu.mem_write(FP - 0xC0, bytes(0xC0))
        put(EVENT + 8, "Q", event)
        put(EVENT + 0x18, "2I", pitch, span)
        put(EVENT + 0xDD, "B", mode)
        errors.clear()
        if capture:
            run(0x02334ACC, 0x02334B30, r5=CTX, r2=CTX + 0x7000, r7=0)
            tmp = FP - 0x5C
        else:
            run(0x0232DFB0, 0x0232E058, r4=CTX, r5=MSG)
            tmp = FP - 0x54
        assert get(tmp + 8, "Q") == (event,)
        assert get(tmp + 0x1C, "I") == (pitch,)
        allocation = get(tmp + 0x10, "Q")[0]
        run(0x02314F30, 0x02314F48, r4=CTX)
        klass = get(CTX + 0xE8C, "I")[0]
        assert klass == (4 if mode == 0x5E else 0)
        assert errors == ([] if klass else ["recfGetCmosMode()"])
        if not klass and not override:
            fallback = run(0x02295D1C, RAM, r0=klass)
            assert fallback == 0x02736F28 and get(fallback + 8, "I") == (0,)
            assert errors[-1] == "CMOS_MODE_ERROR!!"
            return None, dict(
                klass=klass,
                allocation=hex(allocation),
                fallback=hex(fallback),
                errors=list(errors),
            )
        if capture:
            run(0x02334BF0, 0x02334C7C, r5=CTX)
        else:
            run(0x0232E114, 0x0232E1A0, r4=CTX, r8=1)
        tmp_addr = get(tmp + 8, "Q")[0]
        addr, base, n, p, active, h = get(CTX + 0x38 + 8, "2Q4I")
        assert base == allocation
        geom = GEOM if not klass else G4

        def origin(stage):
            a = geom + 0x10 + stage * 24
            return get(a + 8, "I")[0] * 2 + get(a + 16, "I")[0] * pitch

        assert tmp_addr == event + origin(3) - origin(5)
        assert addr == tmp_addr + origin(5) - origin(1) == event + origin(3) - origin(1)
        assert p == 2 * get(geom + 0x88, "I")[0]
        assert active == get(geom + 0x28, "I")[0] * 2
        assert h == get(geom + 0x2C, "I")[0] and n == p * h
        return bytes(cpu.mem_read(CTX + 0x38, 48)), dict(
            klass=klass,
            allocation=hex(base),
            temporary=hex(tmp_addr),
            deltas=[tmp_addr - event, addr - tmp_addr],
            address=hex(addr),
            pitch=p,
            row_bytes=active,
            rows=h,
            span=n,
            last_active_exclusive=hex(addr + (h - 1) * p + active),
            span_end_exclusive=hex(addr + n),
        )

    def sample(name, mode, event, pitch, span):
        (x, a), (y, b) = (convert(f, mode, event, pitch, span) for f in (True, False))
        assert x == y
        assert a == b
        cases[name] = dict(
            event=hex(event), event_pitch=pitch, event_span=span, descriptor=a
        )
        return a

    if probe is not None:
        address, allocation, capacity, pitch, span, geometry, slot = probe
        override = True
        put(EVENT, "I", slot)
        put(POOL_ENTRY, "H", 1)
        put(POOL_ENTRY + 4, "I", POOL)
        put(POOL + 0x10, "QI", allocation, capacity)
        cpu.mem_write(GEOM, geometry)
        a, b = (convert(f, 0xA1, address, pitch, span) for f in (True, False))
        assert a == b and a[0] is not None and a[1]["allocation"] == hex(allocation)
        assert get(CTX + 0x7A04, "I") == (slot,)
        return a[0], geometry, 0

    stock = sample("stock_5E", 0x5E, stock_event, 8192, 2204 * 8192)
    assert stock["address"] == hex(stock_event)
    assert stock["temporary"] == hex(stock_base)
    assert stock["rows"] == 2208
    assert (
        sample("5E_pitch_only", 0x5E, stock_event, 8320, 2204 * 8192)["pitch"] == 8192
    )
    # The six records reachable from 0x02295D1C need not all be reachable
    # from movie events. These are origin differences, not image dimensions.
    origins = {}
    for k in (1, 3, 4, 5, 6, 7):
        a = run(0x02295D1C, RAM, r0=k)
        assert a != 0x02736F28 and get(a, "I") == (k,)
        assert get(a + 8, "2I") == (8, 16)
        origins[k] = [
            get(a + off + 0x30, "I")[0] - get(a + off, "I")[0] for off in (0x30, 0x38)
        ]
    assert origins == {
        1: [48, 93],
        3: [0, 0],
        4: [0, 0],
        5: [16, 332],
        6: [0, 0],
        7: [16, 332],
    }
    put(POOL_ENTRY, "H", 1)
    put(POOL_ENTRY + 4, "I", POOL)
    pitch = 7936
    outer = 2956 * pitch
    put(POOL + 0x10, "QI", BASE, outer + 0x93000)
    sample("A1_no_geometry", 0xA1, BASE, pitch, outer)
    override = True
    cpu.mem_write(GEOM, bytes(cpu.mem_read(G4, 0x120)))
    put(GEOM + 0x28, "2I", 3882, 2912)
    put(GEOM + 0x88, "I", 3968)
    compact = sample("A1_compact", 0xA1, BASE, pitch, 2912 * pitch)
    assert compact["address"] == hex(BASE) and int(compact["temporary"], 16) < BASE
    assert compact["deltas"] == [-523904, 523904]

    def a1_case(name, *, event=BASE, step=pitch, span=outer, change=None):
        saved = bytes(cpu.mem_read(GEOM, 0x120))
        for off, value in (change or {}).items():
            put(GEOM + off, "I", value)
        result = sample("A1_" + name, 0xA1, event, step, span)
        cases["A1_" + name]["geometry_vs_compact"] = {
            hex(i): v for i, v in (change or {}).items()
        }
        cpu.mem_write(GEOM, saved)
        return result

    assert a1_case("span_2940", span=2940 * pitch) == a1_case("span_2956") == compact
    assert a1_case("outer_height_only", change={0x8C: 2956}) == compact
    assert a1_case("stage3_height_only", change={0x5C: 2956}) == compact
    assert a1_case("stage1_height_only", change={0x2C: 2956})["rows"] == 2956
    for off, unit, sign in (
        (0x30, 2, -1),
        (0x38, pitch, -1),
        (0x60, 2, 1),
        (0x68, pitch, 1),
        (0x90, 2, 0),
        (0x98, pitch, 0),
    ):
        current = get(GEOM + off, "I")[0]
        case = a1_case(f"one_more_{off:x}", change={off: current + 1})
        assert case["address"] == hex(BASE + sign * unit)
        if not sign:
            assert int(case["temporary"], 16) == int(compact["temporary"], 16) - unit

    # Test whether an offset can enter via the producer or via a geometry
    # difference. Vertical-only examples deliberately keep x unchanged.
    y44 = BASE + 44 * pitch
    producer = a1_case("producer_y44", event=y44)
    geometry = a1_case("stage3_y_plus44", change={0x68: 60})
    assert dict(producer, deltas=geometry["deltas"]) == geometry and producer[
        "allocation"
    ] == hex(BASE)
    assert producer["address"] == hex(y44)
    assert a1_case("stacked_y44", event=y44, change={0x68: 60})[
        "span_end_exclusive"
    ] == hex(BASE + outer + 44 * pitch)
    assert a1_case("y44_pitch_only", step=8192, change={0x68: 60})["address"] == hex(
        BASE + 44 * 8192
    )
    from_ccd = a1_case(
        "producer_y16_stage3_plus28", event=BASE + 16 * pitch, change={0x68: 44}
    )
    assert dict(from_ccd, deltas=producer["deltas"]) == producer

    # A table-based projection explicitly imposed on the currently absent A1
    # record. Keep the static x projection separate from the dynamic EXZM x.
    x, y, w, h = a1["middle"]
    wx, wy, ww, wh = a1["static_work"]

    def stage(i, rect):
        px, py, pw, ph = rect
        values = (pw, ph, wx - px, px + pw - wx - ww, wy - py, py + ph - wy - wh)
        assert min(values) >= 0
        return {0x10 + 24 * i + 4 * k: v for k, v in enumerate(values)}

    outer_rect = (0, 0, *a1["outer"])
    projection = {
        **stage(0, a1["static_work"]),
        **stage(1, a1["middle"]),
        **stage(3, outer_rect),
        **stage(5, outer_rect),
    }
    projected = a1_case("static_middle_from_outer", change=projection)
    assert projected["temporary"] == projected["allocation"] == hex(BASE)
    assert projected["address"] == hex(y44 + 2 * x)
    assert projected["rows"] == h and projected["row_bytes"] == 2 * w
    end = BASE + outer
    assert int(projected["last_active_exclusive"], 16) == end - 130
    assert int(projected["span_end_exclusive"], 16) == end + 32
    return dict(
        scope=__doc__,
        matched_48_byte_paths=["0x02334acc + 0x02334bf0", "0x0232dfb0 + 0x0232e114"],
        stock_stage3_minus_stage1_xy=origins,
        table_5e=uhd,
        table_a1=a1,
        outer_end_exclusive=hex(end),
        cases=cases,
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
