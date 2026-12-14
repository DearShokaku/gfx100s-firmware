"""GFX100S 2.13 mode gates on the 0x024D39B0 ready-slot path.

Execute the ARM flag builders, arm step and caller fragments in isolation.
Supply a pool selection, route 3 bank, mode, synthetic ready slots and task
services. The driver state replay omits physical setup and assumes success.
Intercept 0x0235F2D8 / 0x0235F514 at entry. No autonomous scheduling, hardware
activity or registration in a live scene is established by these controls.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm
from replay_sensor_windows import CFG, RAM, MODE
from replay_movie_events import read_segments_and_profile
from replay_slot_geometry import MODE_ROWS

B = 0x035179B8
DRIVER = 0x02D91F80
STATE = DRIVER + 0x238
FIRST = 0x0235F2D8
NEXT = 0x0235F514
EARLY, LATE = 0x024D45DC, 0x024D46D0
FLAGS = (0x56A, 0x56F, 0x5BC, 0x5F5, 0x570)


def replay(segments, profile):
    u = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    u.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for a, n in (
        (0x40000, 0x20000),
        (0x1000000, 0x2800000),
        (CFG, len(profile)),
        (RAM, 0x50000),
    ):
        u.mem_map(a, n)
    for a, data in segments.items():
        u.mem_write(a, data)
    u.mem_write(CFG, bytes(profile))

    def put(a, f, *v):
        u.mem_write(a, struct.pack("<" + f, *v))

    def get(a, f):
        return struct.unpack("<" + f, u.mem_read(a, struct.calcsize("<" + f)))

    def byte(a):
        return get(a, "B")[0]

    def reg(n):
        return getattr(arm, "UC_ARM_REG_" + n)

    def rd(n):
        return u.reg_read(reg(n))

    def run(start, end=RAM, **regs):
        for n, v in dict({"SP": RAM + 0x4E000, "LR": RAM}, **regs).items():
            u.reg_write(reg(n), v)
        try:
            u.emu_start(start, end, count=300000)
        except unicorn.UcError as exc:
            raise RuntimeError(f"{start:#x} halted at {rd('PC'):#x}") from exc
        assert rd("PC") == end, hex(rd("PC"))
        return rd("R0")

    path = []
    calls = []

    def hook(uc, pc, size, data):
        if pc in (0x024D39B0, 0x024D3CDC, 0x02362C5C, 0x024D386C):
            path.append(hex(pc))
            return
        if pc == FIRST:
            p, h, w, step = get(rd("R0"), "Q3I")
            assert rd("LR") == 0x024D3A80 and rd("R1") == 0x024D3EB4
            calls.append(
                dict(
                    pc=hex(pc),
                    address=hex(p),
                    h=h,
                    w=w,
                    step=step,
                    kind=get(rd("R0") + 0x18, "I")[0],
                )
            )
        elif pc == NEXT:
            calls.append(dict(pc=hex(pc), address=hex(rd("R0") + (rd("R1") << 32))))
        uc.reg_write(reg("R0"), 0)
        uc.reg_write(reg("PC"), rd("LR"))

    for p in (
        0x01328EE4,
        0x01328F1C,
        0x012B5F28,
        0x0237B484,
        0x0237AEFC,
        0x024D39B0,
        0x024D3CDC,
        0x02362C5C,
        0x024D386C,
        FIRST,
        NEXT,
    ):
        u.hook_add(unicorn.UC_HOOK_CODE, hook, begin=p, end=p)
    put(0x018C3CF0, "I", CFG)
    put(0x02FECD64, "B", 3)
    put(DRIVER, "B", 3)
    put(MODE + 0x60, "2I", 12, 8)
    put(0x0354CB08, "B", 1)

    def flags():
        return tuple(byte(B + i) for i in FLAGS)

    # Replay a mode-setup caller from reset, not just isolated logical predicates.
    # Pool and mode are taken from the caller's two input records.
    def setup(mode, pool=1, arm_now=True):
        put(0x032ADD54 + 0x14, "B", mode)
        put(0x03294338 + 0xB, "B", pool)
        put(MODE, "B", mode)
        put(0x0350FD60, "B", mode)
        run(0x024CA810, 0x024CA82C, R5=0x032ADD54, R6=0x03294338)
        assert byte(0x035059C0) == pool and byte(B + 0x56A) == 0
        if arm_now:
            run(0x024C8C70, 0x024C8C74)
        return flags()

    scan = {}
    for pool in (0, 1):
        active = []
        for mode in range(0xD1):
            a, f, m, s, r = setup(mode, pool)
            v = byte(MODE_ROWS + mode * 12 + 9)
            assert (a, f, r) == (int(v and (s or pool)),) * 2 + (0,)
            if f:
                active.append(hex(mode))
        scan[pool] = active
    edge = [*range(0x96, 0x9C), *range(0xB7, 0xBD)]
    both = sorted(edge + list(range(0x76, 0x7A)) + list(range(0x9C, 0xA0)))
    assert scan == {0: list(map(hex, edge)), 1: list(map(hex, both))}

    writes = []

    def trace(uc, op, addr, size, value, data):
        writes.append((hex(rd("PC")), value))

    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, trace, begin=STATE, end=STATE)

    # The wrapper selects 0x2365820. Resume after device setup with empty
    # auxiliary channel arguments. Test the native writes to +0x238 and
    # the nonzero check, not the success of unrelated initialization.
    def state_start(mode):
        put(MODE, "B", mode)
        run(0x02366158, 0x023658A0, R0=RAM + 0x2000, R1=0, R2=0, R3=0)
        run(0x02365B48, 0x02365BB4, SP=rd("SP"), R11=rd("R11"))
        assert run(0x02362C5C) == 1
        run(0x02368624)

    def shutdown():
        assert run(0x0235FB64) == 0 and run(0x02362C5C) == 3
        assert run(0x0237B02C) == 0 and run(0x02362C5C) == 0

    def trial(mode, armed=True, state=1, force_direct=False, byte9=None):
        pool = 1
        pos = MODE_ROWS + mode * 12 + 9
        saved = byte(pos)
        if byte9 is not None:
            put(pos, "B", byte9)
        writes.clear()
        before = setup(mode, pool, armed)
        assert not byte(STATE)
        if state:
            state_start(mode)
        if state == 3:
            run(0x0235FB64)
        bank = RAM + 0x1000
        run(0x0232CF20, R0=bank - 16)
        run(0x024D0564, R0=bank, R1=mode)
        count, slot = get(0x02DA5730, "II")
        assert count == 10
        run(0x024D3ED4, 0x024D4328, R0=mode)
        path.clear()
        calls.clear()
        put(slot + 0x30, "B", 3)
        run(EARLY)
        early = len(calls)
        run(LATE)
        later = len(calls) - early
        if force_direct:
            assert not calls
            run(0x024D39B0)
        item = dict(
            mode=hex(mode),
            byte9=byte(pos),
            byte9_control=byte9,
            early_calls=early,
            late_calls=later,
            row=byte(MODE_ROWS + mode * 12 + 1),
            pool=pool,
            armed=armed,
            state=state,
            force_direct=force_direct,
            initial=before,
            path=path.copy(),
            requests=calls.copy(),
            slot_mask=get(slot + 0x34, "I")[0],
            again=byte(B + 0x570),
        )
        # Independent alternative consumer. Stop immediately after its
        # slot claim, before building the normal movie event.
        if before[2]:
            assert run(0x024D849C, 0x024D84BC) == 0
        else:
            run(0x024D849C)
        item["mask_after_movie_probe"] = get(slot + 0x34, "I")[0]
        assert item["mask_after_movie_probe"] == item["slot_mask"] | (before[2] << 4)
        if calls:
            put(slot + 0x30, "B", 0)
            put(slot + 0x70, "B", 3)
            run(EARLY)
            run(LATE)
            item["next"] = calls[1:]
            item["next_slot_mask"] = get(slot + 0x74, "I")[0]
        if state == 1:
            shutdown()
        if state == 3:
            run(0x0237B02C)
        assert byte(STATE) == 0
        assert writes == (
            [("0x2365bb0", 1), ("0x235fbc0", 3), ("0x237b040", 4), ("0x237b068", 0)]
            if state
            else []
        )
        item["driver_changes"] = writes.copy()
        put(pos, "B", saved)
        if calls:
            assert (
                item["slot_mask"] == 2
                and item["next_slot_mask"] == (0 if force_direct else 2)
                and item["again"] == 1
            )
            assert calls[0]["pc"] == hex(FIRST) and (
                len(calls) == 1 if force_direct else calls[1]["pc"] == hex(NEXT)
            )
            assert (early, later) == (
                (0, 0) if force_direct else (1 - before[3], before[3])
            )
        else:
            assert item["slot_mask"] == 0 and item["again"] == 0
        return item

    rows = {}
    for m in (0x5E, 0x5F, 0x71, 0x76, 0x9C, 0x96, 0xA1):
        rows[hex(m)] = trial(m)
    controls = dict(
        state_zero=trial(0x76, state=0),
        state_three=trial(0x76, state=3),
        omit_arm=trial(0x76, armed=False),
        remove_76_field=trial(0x76, byte9=0),
        add_71_field=trial(0x71, byte9=1),
        add_a1_field=trial(0xA1, byte9=1),
        direct_5e=trial(0x5E, force_direct=True),
        direct_71=trial(0x71, force_direct=True),
        direct_a1=trial(0xA1, force_direct=True),
    )
    for key in ("0x5e", "0x5f", "0x71", "0xa1"):
        assert not rows[key]["path"]
    assert rows["0x76"]["row"] == rows["0x71"]["row"] == 9
    first = rows["0x76"]["requests"][0]
    assert first == dict(
        pc=hex(FIRST), address="0xbb020080", h=1128, w=4096, step=4096, kind=2
    )
    assert rows["0x76"]["next"] == [dict(pc=hex(NEXT), address="0x101084080")]
    assert controls["state_three"]["requests"] == [first]
    assert controls["state_zero"]["path"] == ["0x24d39b0", "0x2362c5c"]
    assert not controls["omit_arm"]["path"] and not controls["remove_76_field"]["path"]
    assert (
        controls["direct_71"]["requests"]
        == controls["add_71_field"]["requests"]
        == [dict(first, kind=1)]
    )
    assert (
        controls["direct_a1"]["requests"]
        == controls["add_a1_field"]["requests"]
        == [dict(first, kind=1, h=0, w=0, step=0)]
    )
    assert controls["direct_5e"]["requests"] == [dict(first, kind=1, h=2222)]
    assert controls["direct_5e"]["mask_after_movie_probe"] == 0x12
    assert rows["0x5e"]["mask_after_movie_probe"] == 0x10
    assert rows["0x96"]["late_calls"] == 1 and rows["0x76"]["early_calls"] == 1
    return dict(
        scope=__doc__,
        flag_offsets=[hex(n) for n in FLAGS],
        pool_to_enabled_modes=scan,
        rows=rows,
        controls=controls,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
