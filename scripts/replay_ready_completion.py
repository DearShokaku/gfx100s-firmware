"""Trace the 2.13 ready-slot owner and driver completion fan-in.

The projected second pool, active driver, registration tail, RTOS, device
services and event delivery are controlled. Only slot geometry is taken from
the separate two-plane probe. Caller reachability and joint ownership are
not assumed. The selected callbacks, mask logic, slot transitions
and message envelopes run ARM instructions. No pixel DMA or timing model.
"""

import argparse
from pathlib import Path
import json
import struct
import unicorn
from unicorn import arm_const as arm
from replay_movie_events import read_segments_and_profile
from replay_sensor_windows import CFG, RAM, MODE
from replay_outer_slots import case as slot_case

D = 0x02D91F80
C = D + 0x1000
POOL = 0x02DA5730
SLOTS = 0x03440E90
PENDING = 0x03518CA8
DISPATCH = 0x024B8B44
HANDLERS = 0x028DF924
IRQ = 0x02364CC4
DONE = 0x024D3EB4


def exercise(segments, profile):
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for a, size in (
        (0x40000, 0x20000),
        (0x1000000, 0x2900000),
        (CFG, len(profile)),
        (RAM, 0x50000),
    ):
        cpu.mem_map(a, size)
    for a, data in segments.items():
        cpu.mem_write(a, data)
    cpu.mem_write(CFG, bytes(profile))

    def put(a, fmt, *args):
        cpu.mem_write(a, struct.pack("<" + fmt, *args))

    def get(a, fmt="I"):
        return struct.unpack("<" + fmt, cpu.mem_read(a, struct.calcsize("<" + fmt)))

    def rd(i):
        return cpu.reg_read(arm.UC_ARM_REG_R0 + i)

    def call(a, *args):
        for i, v in enumerate(args):
            cpu.reg_write(arm.UC_ARM_REG_R0 + i, v)
        cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x4F000)
        cpu.reg_write(arm.UC_ARM_REG_LR, RAM)
        cpu.emu_start(a, RAM, count=500000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == RAM
        return rd(0)

    # Locks, tracing, device setup/teardown, clock services and RTOS.
    # The event producers below are called by this test, not by hardware.
    skip = (
        0x1328EE4,
        0x1328F1C,
        0x237B484,
        0x2379F6C,
        0x2379FBC,
        0x237AEB8,
        0x235E600,
        0x235D8C4,
        0x2364410,
        0x235DC94,
        0x235D1A0,
        0x235E41C,
        0x235EA08,
        0x21F3E54,
        0x237AEFC,
        0x237AD34,
        0x12B6C9C,
        0x12B6094,
    )
    messages = []
    results = []
    selected = []
    callbacks = []
    address = []

    def hook(u, pc, size, data):
        if pc == 0x12B6C9C:
            msg, src, dst, n, p = get(rd(1), "HBBII")
            assert (rd(0), msg, dst, n, p) == (0x4F, 0x154A, 0x4F, 0, 0)
            messages.append(hex(msg))
        if pc in (0x24D3A80, 0x24D3D54):
            results.append([hex(pc - 4), hex(rd(0))])
        if pc == 0x24D0474:
            selected.append([rd(1), rd(2)])
        if pc == DONE:
            callbacks.append(hex(cpu.reg_read(arm.UC_ARM_REG_LR) - 4))
        if pc == 0x235F514:
            address.append(
                [hex(cpu.reg_read(arm.UC_ARM_REG_LR) - 4), hex(rd(0) + (rd(1) << 32))]
            )
        if pc == 0x235F2D8:
            assert rd(1) == DONE
        if pc in skip:
            u.reg_write(arm.UC_ARM_REG_R0, 0x4A if pc == 0x12B6094 else 0)
            u.reg_write(arm.UC_ARM_REG_PC, u.reg_read(arm.UC_ARM_REG_LR))

    for pc in skip + (0x24D3A80, 0x24D3D54, 0x24D0474, DONE, 0x235F514, 0x235F2D8):
        cpu.hook_add(unicorn.UC_HOOK_CODE, hook, begin=pc, end=pc)
    put(0x18C3CF0, "I", CFG)
    put(0x035059C0, "B", 1)
    put(POOL, "2I", 2, SLOTS)
    put(0x034E99F8, "I", 0x4F)
    put(0x035059BC, "I", RAM + 0x1100)

    def state(i=0):
        return get(SLOTS + 64 * i + 0x30, "B3xIB")

    def driver():
        return get(C + 0x130, "B") + get(C + 0x2E0, "4I") + get(D + 0x8B4, "I")

    def reset(mode, ready, mask=0xC00):
        messages.clear()
        results.clear()
        selected.clear()
        callbacks.clear()
        address.clear()
        cpu.mem_write(D, bytes(0x2000))
        cpu.mem_write(SLOTS, bytes(0x80))
        put(PENDING, "B", 0)
        put(MODE, "B", mode)
        put(0x0350FD60, "B", mode)
        put(D, "B", 3)
        # Replay the registration tail only. Choose nonzero descriptor
        # pairs at each of three input positions; their values are synthetic.
        fp = RAM + 0x48000
        for i, v in enumerate([mask & 0x200, 0, mask & 0x400, 0]):
            cpu.reg_write(arm.UC_ARM_REG_R4 + i, v)
        put(fp + 4, "Q", mask & 0x800)
        cpu.reg_write(arm.UC_ARM_REG_R11, fp)
        cpu.reg_write(arm.UC_ARM_REG_SP, fp - 0x1000)
        cpu.emu_start(0x02365B34, 0x02365BB4, count=50000)
        assert cpu.reg_read(arm.UC_ARM_REG_PC) == 0x02365BB4
        assert get(D + 0x8B4, "2I") == (0, mask) and get(D + 0x238, "B") == (1,)
        for i in range(2):
            put(SLOTS + 64 * i + 0x18, "Q4I", 0x60000000 + i * 0x2000000, *ready)
        put(SLOTS + 0x30, "B", 3)
        call(0x24D39B0)
        assert results == [["0x24d3a7c", "0x0"]]
        assert get(C + 0x134) == (DONE,) and get(C + 0x178) == (IRQ,)
        assert state() == (3, 2, 0)
        # Deliberately combine the separate recorder claim with bit 1
        # to test release order. No simultaneous use is presumed.
        assert call(0x024D38C0) == 0
        put(SLOTS + 0x38, "B", 1)
        call(0x024D360C)
        assert state() == (4, 0x12, 1)

    events = {0x200: 0x02364D8C, 0x400: 0x02364D78, 0x800: 0x02364D64}

    def movie(index=0):
        put(RAM + 0x1110, "I", index)
        assert call(DISPATCH, HANDLERS, 6, 0x158F) == 2

    def complete(mask=0xC00):
        call(IRQ)
        for bit, pc in events.items():
            if mask & bit:
                call(pc)

    def snapshot():
        return dict(
            driver=driver(),
            submission_site_return=list(results),
            slot_a=state(),
            slot_b=state(1),
            notifications=list(messages),
            callbacks=list(callbacks),
            release_bit_slot=list(selected),
            resubmission_pc_address=list(address),
        )

    sources = {}
    for mode in (0x5E, 0x5F, 0x71, 0x76, 0xA1):
        rect = (0, 16, 28, 3968, 0, 44, 2912, 3882) if mode == 0xA1 else None
        feed = slot_case(segments, profile, mode, rect)
        w, h, aw, ah = feed["secondary_slot_active_and_allocated_wh"]
        ready = (h, w, ah, aw)
        reset(mode, ready)
        count = 2 if mode == 0x76 else 1
        submitted = get(C + 0x138, "Q3I")
        assert submitted == (0x60000000, feed["separate_consumer"]["rows"], aw, aw)
        assert driver() == (1, 0, 0, count, count - 1, 0)
        sequence = [snapshot()]
        for i in range(count):
            complete()
            sequence.append(snapshot())
            if i + 1 < count:
                assert address == [["0x23649b4", "0x60000000"]]
                assert not callbacks and state() == (4, 18, 1)
        assert callbacks == ["0x2364890"] and messages == ["0x154a"]
        assert state() == (4, 16, 1) and selected == [[1, 0]]
        for dispatch_state in range(6, 10):
            assert call(DISPATCH, HANDLERS, dispatch_state, 0x154A) == 2
            assert state() == (4, 16, 1)
        movie()
        assert state() == (0, 0, 0) and selected[-1] == [4, 0]
        sequence.append(snapshot())
        sources[hex(mode)] = dict(
            synthetic_rectangle=rect,
            slot_hw_alloc_hw=ready,
            submitted=submitted,
            sequence=sequence,
        )
    assert mode == 0xA1 and ready == (2912, 3882, 2912, 3968)
    controls = {}
    for mask in range(0, 0x1000, 0x200):
        reset(0xA1, ready, mask)
        for bit, pc in reversed(events.items()):
            if mask & bit:
                call(pc)
                call(pc)
                assert not callbacks
        call(IRQ)
        assert callbacks == ["0x2364890"] and state() == (4, 16, 1)
        controls[hex(mask)] = snapshot()
    reset(0xA1, ready)
    movie()
    assert state() == (4, 2, 0)
    controls["movie_first"] = snapshot()
    complete()
    assert state() == (0, 0, 0)
    controls["both_released"] = snapshot()
    reset(0xA1, ready)
    call(IRQ)
    assert driver() == (1, 6, 2, 1, 0, 0)
    call(IRQ)
    call(events[0x800])
    call(events[0x800])
    assert not messages and driver() == (1, 6, 2, 1, 0, 0x800)
    controls["missing_400"] = snapshot()
    call(events[0x400])
    assert messages == ["0x154a"] and state() == (4, 16, 1)
    complete()
    assert selected == [[1, 0], [1, 255]] and messages == ["0x154a"] * 2
    assert state() == (4, 16, 1)
    controls["repeated_complete_round"] = snapshot()
    reset(0xA1, ready)
    call(events[0x200])
    complete()
    assert not callbacks and driver() == (1, 6, 2, 1, 0, 0xE00)
    controls["unexpected_extra_200"] = snapshot()
    reset(0xA1, ready)
    put(D + 0xF48, "B", 1)
    complete()
    assert driver()[1] == 0x32 and not messages
    controls["additional_mask_gate"] = snapshot()
    for tag, expected in ((0, 0x1F00FF), (1, 0x3F00FF)):
        reset(0xA1, ready)
        put(0x0354CB23, "B", tag)
        put(D + 0xF48, "B", 1)
        put(C + 0x124, "I", expected - 1)
        complete()
        assert driver()[1] == 0x32 and not messages
        put(C + 0x124, "I", expected)
        call(0x0236468C)
        assert callbacks == ["0x2364890"] and state() == (4, 16, 1)
        controls["required_" + hex(expected)] = snapshot()
    put(0x0354CB23, "B", 0)
    reset(0xA1, ready)
    put(C + 0x134, "I", 0)
    complete()
    assert not callbacks and not messages and state() == (4, 18, 1)
    controls["missing_callback"] = snapshot()
    reset(0xA1, ready)
    put(SLOTS + 0x30, "B", 3)
    complete()
    assert selected == [[1, 255]] and state() == (3, 16, 1)
    controls["fallback_live_claim"] = snapshot()
    reset(0xA1, ready)
    put(PENDING, "B", 1)
    put(SLOTS + 64 + 0x30, "B", 3)
    complete()
    assert address == [["0x24d3d50", "0x62000000"]]
    assert state(1) == (3, 2, 0)
    call(0x024D360C)
    assert state(1) == (4, 2, 0)
    assert results[-1] == ["0x24d3d50", "0x0"]
    controls["next_ready"] = snapshot()
    complete()
    assert selected == [[1, 0], [1, 1]] and state(1) == (0, 0, 0)
    controls["next_released"] = snapshot()
    reset(0xA1, ready)
    put(SLOTS + 64 + 0x30, "B3xIB", 4, 2, 0)
    complete()
    assert selected == [[1, 0]] and state(1) == (4, 2, 0)
    complete()
    assert selected[-1] == [1, 1] and state(1) == (0, 0, 0)
    controls["two_bit1_claims_forced"] = snapshot()
    reset(0xA1, ready)
    put(C + 0x130, "B", 3)
    complete()
    assert callbacks == ["0x2364818"] and get(C + 0x130, "B") == (0,)
    assert get(C + 0x134) == (0,)
    controls["closing_state_3"] = snapshot()
    reset(0xA1, ready)
    put(C + 0x130, "B", 3)
    put(PENDING, "B", 1)
    put(SLOTS + 64 + 0x30, "B", 3)
    complete()
    assert selected == [[1, 0], [1, 1]] and state(1) == (3, 0, 0)
    assert messages == ["0x154a"] and address == [["0x24d3d50", "0x62000000"]]
    assert results[-1] == ["0x24d3d50", "0x81"]
    controls["next_while_closing"] = snapshot()
    reset(0xA1, ready)
    put(SLOTS + 64 + 0x30, "B", 3)
    put(0x035179B8 + 0x570, "B", 0)
    call(0x024D39B0)
    assert results[-1] == ["0x24d3a7c", "0x81"]
    assert get(0x035179B8 + 0x570, "B") == (1,) and state(1) == (3, 2, 0)
    controls["busy_initial_submit"] = snapshot()
    return dict(
        scope=__doc__,
        driver_order=[
            "state",
            "join",
            "source_event",
            "rounds",
            "remaining",
            "peer_events",
        ],
        slot_order=["state", "owners", "references"],
        modes=sources,
        controls=controls,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(exercise(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
