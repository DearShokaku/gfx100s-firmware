"""Trace the GFX100S 2.13 alternate CCDIF callback through message production.

Warm start with two prequeued slots, externally supplied IRQ snapshots.
The A1 movie row and pool are modeled. Additional branches change driver
state, descriptor words, or install the optional 0x158A handler. No message
consumption, device fault generation, DMA or exposure timing is assumed.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_latch_ccdif import IRQ, VECTOR, OTHER, STATUS, SUCCESS
from replay_latch_slots import request, state
from replay_latch_window import launch
from replay_movie_events import read_segments_and_profile
from replay_order_raw import DEV, PORT, B
from replay_plane_owner import register_side, SIDE, ONE_SHOT
from replay_transition_start import R0, LR, PC

UPPER = 0x024D4A20
SET_ADDR = 0x021F3E54
SET_PITCH = 0x021F3F84
SIDE_CB = 0x024E19C4
SELECT = 0x024B8CC0
SEND = 0x024B8BF0
VISIT = (OTHER, SUCCESS, UPPER, SET_ADDR, SET_PITCH, SIDE_CB, SELECT, SEND, 0x024D360C)
CONTROL = (
    ("success", (1, 2)),
    ("no_low_bits", (0,)),
    ("bit2", (4,)),
    ("bit3", (8,)),
    ("after_first", (1, 4)),
    ("after_second", (2, 8)),
    ("side_success", (1, 2)),
    ("side_other", (4,)),
    ("tag_success", (1, 2)),
    ("tag_other", (4,)),
    ("no_callback", (4,)),
    ("state3", (4,)),
)


def descriptor(m):
    def field(offset):
        hi, lo = m.get(PORT + offset, "II")
        return (hi << 32) | lo

    return tuple(field(o) for o in (0x4C, 0x80, 0x54, 0x88))


def case(fw, mode, name, inputs):
    m = launch(fw, mode)
    assert m.tick() == 3
    first = request(m, 0)
    second = request(m, 1)
    m.task = 0x4F
    assert m.get(VECTOR) == (IRQ,)
    assert m.get(DEV + 8, "B3xI") == (1, UPPER)
    assert m.get(DEV + 0x1C0, "B") == (1,)
    assert m.get(DEV + 0x232, "B") == (0,)
    current = int(first["primary"], 16)
    queued = int(second["primary"], 16)
    assert m.get(DEV + 0x10, "QQ") == (current, queued)
    nominal = tuple(m.get(DEV + o, "Q")[0] for o in (0x70, 0x1A8, 0x78, 0x1B0))
    assert nominal == descriptor(m)
    assert nominal[:2] == (queued, int(second["secondary"], 16))
    assert nominal[2:] == (7936 if m.model else 23552, 8192)
    assert [state(m, i) for i in (0, 1)] == [(2, 0, 0), (1, 0, 0)]
    side = name.startswith("side_")
    if side:
        register_side(m, 0, "side_both")
    if name == "state3":
        m.put(DEV + 8, "B", 3)
    if name == "no_callback":
        m.put(DEV + 0xC, "I", 0)
    if name.startswith("tag_"):
        # Separate candidate next addresses (+18 and +70), driver target
        # strides and MMIO readback to isolate both descriptor updates.
        m.put(DEV + 0x18, "Q", 0xC0DF5000)
        m.put(DEV + 0x70, "QQ", 0xC0DF6000, 0x2800)
        m.put(DEV + 0x1A8, "QQ", 0xBB026080, 0x3000)
        m.put(PORT + 0x4C, "4I", 0, 0xA0100000, 0, 0x5000)
        m.put(PORT + 0x80, "4I", 0, 0xA0200000, 0, 0x5100)
    next_primary = m.get(DEV + 0x18, "Q")[0]
    target = tuple(m.get(DEV + o, "Q")[0] for o in (0x70, 0x1A8, 0x78, 0x1B0))
    snapshots = [descriptor(m)]
    pcs = []
    counts = []
    callbacks = []
    reads = []
    writes = []
    sent = []

    def observe(cpu, pc, size, data):
        r = cpu.reg_read(R0)
        lr = cpu.reg_read(LR)
        pcs.append(pc)
        if pc == OTHER:
            assert lr == 0x011B269C
        if pc in (SET_ADDR, SET_PITCH):
            assert r == 2 and cpu.reg_read(R0 + 1) == 0x400100
            if pc == SET_ADDR:
                assert m.get(cpu.reg_read(R0 + 2), "QQ") == target[:2]
            else:
                snapshots.append(descriptor(m))
        elif pc in (UPPER, SELECT):
            a = cpu.reg_read(R0 + 2) | (cpu.reg_read(R0 + 3) << 32)
            assert a == current
            callbacks.append((hex(pc), r, hex(a)))
        elif pc == SIDE_CB:
            assert r == 0
            assert lr == 0x024D4A08
        elif pc == SEND:
            sent.append((r, cpu.reg_read(R0 + 2)))
            assert state(m, 0) == (3, 0, 0)
            assert m.get(DEV + 0x10, "Q") == (current,)

    def bus(cpu, access, a, n, v, data):
        if a == DEV + 0x232:
            counts.append((hex(cpu.reg_read(PC)), v))
        elif access == uc.UC_MEM_READ:
            reads.append(a - PORT)
        else:
            writes.append((a - PORT, v))

    for pc in VISIT:
        m.cpu.hook_add(uc.UC_HOOK_CODE, observe, begin=pc, end=pc)
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, bus, begin=DEV + 0x232, end=DEV + 0x232)
    m.cpu.hook_add(
        uc.UC_HOOK_MEM_WRITE | uc.UC_HOOK_MEM_READ, bus, begin=PORT, end=PORT + 0xFF
    )
    m.cpu.ctl_flush_tb()
    n = len(m.out)
    for i, status in enumerate(inputs):
        m.put(STATUS, "I", status)
        m.call(IRQ)
        if i + 1 < len(inputs):
            assert len(m.out) == n and m.get(DEV + 0x232, "B") == (1,)
            assert state(m, 0) == (2, 0, 0)
    snapshots.append(descriptor(m))
    alternate = not (inputs[-1] & 3)
    updated = alternate and name != "state3"
    assert pcs.count(OTHER) == int(alternate)
    assert pcs.count(SUCCESS) == len(inputs) - int(alternate)
    assert [v for pc, v in counts] == list(range(1, len(inputs) + 1)) + [0]
    assert not set(reads).intersection((0x44, 0x48, 0x6C, 0x70, 0x78, 0x7C))
    assert pcs.count(SET_ADDR) == pcs.count(SET_PITCH) == int(updated)
    if updated:
        assert snapshots[1] == target[:2] + snapshots[0][2:] and snapshots[2] == target
        assert [
            x for x in reads if x in (0x4C, 0x50, 0x54, 0x58, 0x80, 0x84, 0x88, 0x8C)
        ] == [0x4C, 0x50, 0x54, 0x58, 0x80, 0x84, 0x88, 0x8C] * 2
        assert (0x40, 0) not in writes
    else:
        assert snapshots[0] == snapshots[1]
    if name == "state3":
        assert (0x40, 0) in writes
    promoted = m.get(DEV + 0x10, "Q")[0]
    assert promoted == (
        current if name == "state3" else next_primary if alternate else target[0]
    )
    post = [state(m, i) for i in (0, 1)]
    assert m.get(B + 0x5F4, "B") == (0,)
    side_desc = None
    if side:
        assert pcs.index(0x024D360C) < pcs.index(SIDE_CB) < pcs.index(SELECT)
        assert m.get(ONE_SHOT) == (0,)
        side_desc = m.get(SIDE + 0x118, "QII")
        assert side_desc == (current, first["primary_hw"][0], nominal[2] // 2)
    if name == "no_callback":
        assert not callbacks and not sent and len(m.out) == n
        assert post == [(2, 0, 0), (1, 0, 0)]
    else:
        assert post == [(3, 0, 0), (2, 0, 0)]
        assert callbacks == [
            (hex(pc), int(alternate), hex(current)) for pc in (UPPER, SELECT)
        ]
        (packet,) = m.out[n:]
        msg, length = (0x154B, 0) if alternate else (0x1549, 24)
        assert sent == [(msg, length)] and packet[:3] == (msg, 0x4F, 0x4F)
        assert len(packet[3]) == length
        if length:
            assert struct.unpack_from("<Q", packet[3]) == (current,)
    return dict(
        mode=hex(mode),
        case=name,
        c064=inputs,
        visited=list(map(hex, pcs)),
        counter=counts,
        callbacks=callbacks,
        side_descriptor=side_desc,
        outgoing=[(hex(msg), nbytes) for msg, nbytes in sent],
        device_targets=target,
        descriptor_snapshots=snapshots,
        port_reads=list(map(hex, reads)),
        port_writes=[(hex(k), hex(v)) for k, v in writes],
        current_after=hex(promoted),
        slot_states=post,
    )


def replay(fw):
    cases = [
        case(fw, mode, name, seq) for mode in (0x5E, 0xA1) for name, seq in CONTROL
    ]
    return dict(
        scope=__doc__,
        descriptor_order="Primary and secondary addresses then primary and secondary pitches. Snapshots before, between (if both updates ran), after.",
        cases=cases,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
