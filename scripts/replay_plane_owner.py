"""Track primary RAW descriptors separately from CPU pixel accesses on GFX100S 2.13.

Warm two-slot movie startup, host IRQs, deterministic device replies. A1 uses
the experimental movie row and pool, including a synthetic 28-row primary.
Payload probes use host data and a 32-bit address control, not sensor samples.
No DMA, alias translation, hardware timing or display receiver is modeled.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_R11 as FP

from plane_checks import event_plane
from replay_latch_slots import request, state
from replay_latch_window import Trace, launch, SUCCESS
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, EVENT, SLOT
from replay_transition_start import LR, PC, R0, RAM

SIDE = 0x03361220
ONE_SHOT = 0x035159B8 + 0x1EC
DISPLAY = 0x032BD278
SERVICE = (0x0252F574, 0x0252B020, 0x0252F5A8, 0x0252B600)
PRIMARY = (0xC0DF2000, 0x106E56000)
SECONDARY = (0xBB020080, 0x101084080)
PROBES = ("empty", "marked", "lag", "stale")
EVENT_SIZE = 0x7FE0


def instrument(m, variant, pcs):
    def trace(cpu, pc, size, data):
        pcs.append(pc)
        if pc == 0x024D8704 and variant == "no_secondary":
            # Only the copy returned to the event builder is changed.
            local = cpu.reg_read(FP) - 0x4C
            assert m.get(local, "Q")[0] in SECONDARY
            m.put(local, "Q", 0)
        if variant == "display":
            if pc in SERVICE:
                # Return resource index zero and omit resource bookkeeping.
                cpu.reg_write(R0, 0)
                cpu.reg_write(PC, cpu.reg_read(LR))
            elif pc == 0x02530E80:
                # Stop immediately after posting, before device operations.
                cpu.reg_write(PC, RAM)

    for pc in (
        0x024D8704,
        0x024D8834,
        0x024D876C,
        0x024D4AE4,
        0x024E19C4,
        0x024E0818,
        0x024BB0B4,
        0x02566224,
        0x02530E80,
        0x0238529C,
        0x021D40CC,
        0x021D3C74,
        *SERVICE,
    ):
        m.cpu.hook_add(uc.UC_HOOK_CODE, trace, begin=pc, end=pc)
    m.cpu.ctl_flush_tb()


def payload_test(m, variant, index, address, rows, pitch, accesses):
    """Place invented tags at both edges of every row, checking hook visibility."""
    assert address + rows * pitch <= 1 << 32 and address % 4096 == 0
    size = rows * pitch
    m.cpu.mem_map(address, (size + 4095) & ~4095)
    tag = 0xA1000010 + index
    height = 2912 if m.model else 2208
    if variant == "lag" and index == 0:
        height = 972
    if variant == "stale":
        tag = 0xA100000F
        height = 972
    data = bytearray([0x51 + index]) * size
    for row in range(rows):
        struct.pack_into("<IHH", data, row * pitch, tag, height, row)
        struct.pack_into(
            "<II", data, (row + 1) * pitch - 8, tag, 0x454E4400 + int(row == rows - 1)
        )
    if variant == "empty":
        data = bytearray(size)
    m.cpu.mem_write(address, bytes(data))

    def watch(cpu, access, a, n, v, opaque):
        accesses.append((hex(cpu.reg_read(PC)), hex(a), n, access))

    m.cpu.hook_add(
        uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
        watch,
        begin=address,
        end=address + size - 1,
    )
    m.cpu.ctl_flush_tb()
    # Host-directed firmware copy is a positive control outside the measured path.
    assert not accesses
    for offset in (0, size - 8):
        m.call(0x0132962C, RAM + 0xD000, address + offset, 8)
        assert m.cpu.mem_read(RAM + 0xD000, 8) == data[offset : offset + 8]
        assert any(
            int(a, 16) == address + offset and op == uc.UC_MEM_READ
            for _, a, _, op in accesses
        )
    checked = len(accesses)
    accesses.clear()
    return dict(
        sha256=sha256(data).hexdigest(),
        probe_accesses=checked,
        simulated_header=list(struct.unpack_from("<IHH", data)),
    )


def register_side(m, index, variant):
    # The sender at 0x024E0DF8 uses this callback. It is not issued by
    # the ordinary two-slot schedule. Supply the alternate task's join inputs.
    m.put(SIDE, "B", 2)
    m.put(SIDE + 0x90, "B", 1)
    m.put(SIDE + 0x348, "B", index)
    m.put(SIDE + 0x322, "B", 1)  # stop after storing the descriptor
    m.put(SIDE + 0x1C, "BBB", 0, 1, 1)
    if variant == "side_once" and index:
        return
    m.call(0x024BA4CC, 0x024E19C4)
    msg, src, dst, payload = m.out[-1]
    assert (msg, src, dst) == (0x158A, 0x4F, 0x4F)
    assert m.deliver(msg, payload) == 5 and m.get(ONE_SHOT) == (0x024E19C4,)


def display_control(m, index, address, storage):
    assert m.call(0x025305E8) == 0
    m.task = 0x50
    m.put(DISPLAY + 0x73, "B", 0)
    m.put(DISPLAY + 0x75, "B", 1)
    assert m.call(0x025305E8) == 1 and m.get(DISPLAY + 0xB74, "B") == (0,)
    m.call(0x02530D08)
    msg, src, dst, payload = m.out[-1]
    assert (msg, src, dst, len(payload)) == (0x1751, 0x50, 0x65, 36)
    cb, low, width = struct.unpack_from("<III", payload)
    assert (cb, low, width) == (0x02530670, address & 0xFFFFFFFF, storage)
    assert state(m, index) == (3, 8, 0)
    m.call(0x024BB158)
    assert state(m, index) == (3, 0, 0)
    m.put(DISPLAY + 0x73, "B", 1)
    m.put(DISPLAY + 0x75, "B", 0)
    return dict(msg=hex(msg), low_address=hex(low), storage_width=width)


def run(fw, mode, variant):
    label = variant
    variant = variant.removeprefix("probe_")
    m = launch(fw, mode)
    t = Trace(m, "native")
    pcs = []
    instrument(m, variant, pcs)
    rows, width, storage = (28, 3968, 3968) if m.model else (334, 11760, 11776)
    height = 2912 if m.model else 2204
    pitch = storage * 2
    assert m.tick() == 3
    assert m.get(ONE_SHOT) == (0,) and m.get(SIDE, "B") == (0,)
    assert m.get(B + 0x56E, "B") == (1,) and m.get(B + 0x5F5, "B") == (0,)
    probes = []
    accesses = []
    addresses = list(PRIMARY)
    mapped = variant in PROBES or label.startswith("probe_")
    if mapped:
        # Make both primaries CPU-addressable without treating a real 34-bit
        # bus address as an ARM pointer. Only the second primary is relocated.
        addresses[1] &= 0xFFFFFFFF
        assert m.get(SLOT + 64, "Q") == (PRIMARY[1],)
        m.put(SLOT + 64, "Q", addresses[1])
        for i, a in enumerate(addresses):
            probes.append(payload_test(m, variant, i, a, rows, pitch, accesses))
    request(m, 0)
    if mapped:
        assert m.tick() == 5
        assert m.get(DEV + 0x70, "Q") == (addresses[1],)
        assert m.get(0xFFF6C04C, "II") == (0, addresses[1])
    else:
        request(m, 1)
    records = []
    for i, primary in enumerate(addresses):
        if i:
            request(m, 2)
        m.task = 0x4F
        assert m.get(SLOT + 64 * i, "Q4IQ") == (
            primary,
            rows,
            width,
            rows,
            storage,
            SECONDARY[i],
        )
        assert m.get(DEV + 0x10, "Q") == (primary,)
        assert m.get(ONE_SHOT) == (0,)
        side = variant in ("side_once", "side_both")
        if side:
            register_side(m, i, variant)
        n = len(m.out)
        t.irq(m, SUCCESS)
        assert len(m.out) == n
        t.irq(m, SUCCESS)
        (packet,) = m.out[n:]
        assert packet[:3] == (0x1549, 0x4F, 0x4F)
        assert struct.unpack_from("<QII", packet[3]) == (primary, rows, width)
        assert m.get(ONE_SHOT) == (0,) and state(m, i) == (3, 0, 0)
        extra = None
        if side:
            value = m.get(SIDE + 0x118 + 0xD8 * i, "QII")
            expect = variant == "side_both" or i == 0
            assert value == ((primary, rows, storage) if expect else (0, 0, 0))
            assert m.get(SIDE + 0x1C, "B") == (int(expect),)
            extra = dict(joined=expect, descriptor=value)
        if variant == "display":
            extra = display_control(m, i, primary, storage)
        if variant == "special":
            assert m.call(0x0235C794, mode) == 0x28
            m.call(0x024D4834)
            assert m.get(B + 0x46C) == (0,)
        assert m.deliver(0x1549, packet[3]) == 5
        assert state(m, i) == (3, 0x10, 0)
        event = EVENT + i * EVENT_SIZE
        assert m.get(event) == (i,)
        address, top, bottom, step, span = m.get(event + 8, "QHH4xII")
        assert (top, bottom) == ((1456, 1456) if m.model else (1104, 1104))
        if variant == "no_secondary":
            assert (address, step, span) == (primary, pitch, rows * pitch)
        else:
            assert (address, step, span) == (SECONDARY[i], 8192, height * 8192)
        matched = event_plane(
            i, m.cpu.mem_read(SLOT + 64 * i, 64), packet[3], m.cpu.mem_read(event, 32)
        )
        assert matched["plane"] == (
            "primary" if variant == "no_secondary" else "secondary"
        )
        records.append(
            dict(
                slot=i,
                matched=matched,
                primary=hex(primary),
                primary_hw=[rows, width],
                packet=packet[3].hex(),
                extra=extra,
                event_address=hex(address),
                event_rows=span // step,
                split=[top, bottom],
                pitch=step,
                event_hash=sha256(m.cpu.mem_read(event, EVENT_SIZE)).hexdigest(),
            )
        )
    assert not accesses
    assert pcs.count(0x024D8704) == pcs.count(0x024D876C) == 2
    assert pcs.count(0x024D8834) == 2 * (variant == "no_secondary")
    assert (
        pcs.count(0x024D4AE4)
        == pcs.count(0x024E19C4)
        == pcs.count(0x024E0818)
        == {"side_once": 1, "side_both": 2}.get(variant, 0)
    )
    assert pcs.count(0x024BB0B4) == pcs.count(0x02566224) == 2 * (variant == "display")
    assert pcs.count(0x0238529C) == 2 * (variant == "special")
    assert not set(pcs).intersection((0x021D40CC, 0x021D3C74))
    return dict(
        mode=hex(mode),
        variant=label,
        slots=records,
        pc_trace=list(map(hex, pcs)),
        payloads=probes,
        cpu_primary_accesses=accesses if probes else None,
    )


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        rows = [
            run(fw, mode, v)
            for v in (
                "baseline",
                "side_once",
                "side_both",
                "display",
                "special",
                "no_secondary",
                *PROBES,
                "probe_side_both",
                "probe_display",
                "probe_special",
                "probe_no_secondary",
            )
        ]
        for r in rows[1:5]:
            for a, b in zip(rows[0]["slots"], r["slots"]):
                assert a["event_hash"] == b["event_hash"] and a["packet"] == b["packet"]
        for r in rows[7 : 6 + len(PROBES)]:
            assert r["slots"] == rows[6]["slots"]
        for r in rows[6:]:
            assert r["cpu_primary_accesses"] == [] and len(r["payloads"]) == 2
        for r in rows[6:-1]:
            for a, b in zip(rows[0]["slots"], r["slots"]):
                assert a["event_hash"] == b["event_hash"]
        cases.extend(rows)
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
