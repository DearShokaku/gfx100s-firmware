"""2.13 ordinary 0x126E recorder gate, row pitch and modeled RAW slot reuse.

Mode fields, dual-plane rectangles and optional region layouts are controlled
in the emulator. The regular ARM setup chooses the gate and pitch. Simulate
task, timer, lock, driver and queue services and schedule the three completion
inputs, a recorder acceptance and an immediate return. No image acquisition,
real memory allocation, cache behavior, encoder or DMA timing is modeled.
RTOS envelopes and selected task states are supplied at fragment boundaries.
The event count limit, swapped lookup and invalid index are separate controls.
Tags identify synthetic metadata, not pixels.
"""

import argparse
import json
from pathlib import Path

import unicorn
from unicorn import arm_const as arm

from ready_pool import (
    layout,
    split_address,
    pitch_drift,
    PITCH,
    PREFIX,
    STARTS,
    BANK,
    WORK,
)
from replay_movie_events import read_segments_and_profile
from replay_outer_slots import setup
from replay_ready_single import DIRECTORY, TYPE
from replay_sensor_windows import RAM, CCD
from replay_slot_geometry import GEOMETRY, MODE_ROWS, DESCRIPTOR

B = 0x035179B8
D = 0x02D91F80
BANK_TABLE = RAM + 0x1000
DIRECTORY_ENTRY = DIRECTORY + 8 * (3 * 33 + TYPE)
CTX = RAM + 0x22000
MSG = RAM + 0x32000
FP = RAM + 0x45000


def trial(
    segments,
    profile,
    mode,
    *,
    kind=None,
    nibble=None,
    plane=None,
    proposal=None,
    cycle=False,
    limit_events=False,
    consumer=None,
    rotations=1,
):
    u, put, get, read, run = setup(segments, profile, mode)
    bank = BANK_TABLE
    task = 0x4A
    writes = []
    computed = []
    checks = []

    def stub(uc, pc, n, data):
        uc.reg_write(arm.UC_ARM_REG_R0, task if pc == 0x012B6094 else 0)
        uc.reg_write(arm.UC_ARM_REG_PC, uc.reg_read(arm.UC_ARM_REG_LR))

    for pc in (0x012B5F28, 0x012B6094, 0x025B52B8, 0x02311548):
        u.hook_add(unicorn.UC_HOOK_CODE, stub, begin=pc, end=pc)

    def monitor(uc, op, addr, n, v, data):
        if op == unicorn.UC_MEM_READ:
            put(addr, "I", 0)
        elif addr == B + 0x5BC:
            computed.append((hex(uc.reg_read(arm.UC_ARM_REG_PC)), v))
        else:
            writes.append((addr - CCD, v))

    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, monitor, begin=CCD, end=CCD + 0x1FF)
    u.hook_add(unicorn.UC_HOOK_MEM_READ, monitor, begin=CCD + 0x204, end=CCD + 0x207)
    u.hook_add(unicorn.UC_HOOK_MEM_WRITE, monitor, begin=B + 0x5BC, end=B + 0x5BC)

    def status(uc, pc, n, data):
        checks.append((hex(pc), read(0)))

    for pc in (0x021F35A8, 0x021F35B8):
        u.hook_add(unicorn.UC_HOOK_CODE, status, begin=pc, end=pc)
    m = MODE_ROWS + 12 * mode
    if kind is not None:
        put(m + 2, "B", kind)
    if nibble is not None:
        put(m + 4, "H", (get(m + 4, "H")[0] & 0xFFF0) | nibble)
    klass, flags = get(m + 2, "BxH")
    row = get(m + 1, "B")[0]
    rect = GEOMETRY + row * 32
    if plane:
        assert mode == 0xA1 and get(rect, "8I") == (0,) * 8
        put(rect, "8I", *plane)
    put(0x032ADD54 + 0x14, "B", mode)
    put(0x03294338 + 0xB, "B", 1)
    run(0x024CA810, 0x024CA82C, R5=0x032ADD54, R6=0x03294338)
    gate = get(B + 0x5BC, "B")[0]
    assert gate == int(klass == 3 and (flags & 15) == 6)
    assert computed[-1] == (("0x24d4b58", 1) if gate else ("0x24d4b2c", 0))
    run(0x0232CF20, R0=bank - 16)
    assert get(DIRECTORY_ENTRY, "H2xI") == (10, 0x02725320)
    assert get(bank + 0x400, "I") == (10,)
    count = 10
    if proposal:
        assert proposal["rows"] == plane[6] and proposal["pitch"] == PITCH
        slots = proposal["regions"]
        count = len(slots)
        records = RAM + 0x34000
        for i in range(10):
            block = STARTS[i % 2] + (BANK // 5) * (i // 2)
            assert get(0x02725320 + 48 * i + 16, "QI") == (block, BANK // 5)
            assert get(bank + 16 * i, "QI") == (block + PREFIX, BANK // 5 - PREFIX)
        # Replace only the type-0x19 range registry and its allocator output.
        # The small primary-plane addresses in the other bank remain original.
        put(DIRECTORY_ENTRY, "H2xI", count, records)
        put(bank + 0x400, "I", count)
        for i, (base, size) in enumerate(slots):
            addr = base + proposal["prefix"]
            put(bank + 16 * i, "QI", addr, size - proposal["prefix"])
            put(records + 48 * i + 16, "QI", base, size)
    run(0x024D0564, R0=bank, R1=mode)
    n, table = get(0x02DA5730, "2I")
    assert n == count
    run(0x024D3ED4, R0=mode)
    port = dict(writes)
    first = table + 0x18
    address, h, w, alloc_h, alloc_w = get(first, "Q4I")
    expected_pitch = PITCH if gate else 256 * ((w + 127) // 128)
    assert get(DESCRIPTOR + 0x58, "I")[0] == port[0x8C] == alloc_w * 2 == expected_pitch
    assert h == alloc_h and get(D + 0x188, "Q")[0] == address
    dbytes = get(D + 0x190, "I")[0]
    aligned = port.get(0x78, 0) & 0x7FFF
    assert dbytes == aligned * 2 * h, (dbytes, aligned, h)
    assert port[0x40] == 1
    assert [v for _, v in checks] == ([0, 0] if w else [0xFFFFFFE2, 0xFFFFFFE2]), checks
    output = dict(
        mode=hex(mode),
        type_byte=klass,
        flags=hex(flags),
        geometry_row=row,
        gate_writes=computed,
        gate=gate,
        register_width=aligned,
        register_rows=port.get(0x7C),
        pitch=expected_pitch,
        driver_bytes=dbytes,
        slot_bytes=expected_pitch * h,
        difference=pitch_drift(h, aligned, expected_pitch) if h else None,
        setter_returns=checks,
        events=[],
    )
    if not gate:
        put(table + 0x30, "B", 3)
        run(0x024D849C)
        assert get(table + 0x34, "I")[0] == 0
        return output

    def state(index):
        a = table + index * 64
        return get(a + 48, "B3xIB")

    assert state(0) == (2, 0, 0)
    put(0x034E99F8, "I", 0x4F)

    def holder(slot):
        return 0x02F3CDC8 + slot * 0x7FE0

    directory = 0x01A41F28 + 0x17C4
    mailbox = 0x0337AB18
    machines = 0x02DA49EC
    dispatch = []

    def register():
        """Replay the 0x1451 and 0x156E message fragments under a chosen session."""
        nonlocal task
        u.mem_map(0x0553F000, 0x10000)
        put(machines, "H", 1)
        put(machines + 52, "H", 3)
        ctx = 0x01A2F3DC
        handle = 0xB60000
        put(ctx + 8, "I", 0)
        put(ctx + 12, "I", 0)
        put(ctx + 20, "I", 0)
        put(ctx + 0x18 + 0x2D, "B", 3)
        put(0x0337A0E0, "I", handle)
        put(0x02C46BE8 + 0xE, "HI", 11, handle)
        # Registration for recorder context zero. Keep all ten event objects
        # even when our trial has fewer address regions.
        task = 0x20
        fp = RAM + 0x48500
        run(0x023306D8, 0x0233073C, R4=fp - 0x38, R5=0)
        holders = get(fp - 0x38, "11I")
        assert holders == (10, *(holder(k) for k in range(10)))
        if limit_events:
            assert 1 < count < holders[0]
            put(fp - 0x38, "I", count)
            holders = get(fp - 0x38, "11I")
        run(0x02333C9C, 0x012B6C9C, R11=fp, R4=fp - 0x38, SP=fp - 0x88)
        code, src, dst, size, ptr = get(read(1), "HBBII")
        assert (code, src, dst, size) == (0x1451, 0x20, 0x4A, 52)
        task = 0x4A
        put(mailbox + 4, "HBBII", code, src, dst, size, mailbox + 16)
        u.mem_write(mailbox + 16, bytes(u.mem_read(ptr, size)))
        run(0x023AADB4, 0x023AADE4, R5=mailbox)
        assert get(0x02D7821C, "13I") == (0x0232EB68, *holders, 0x0232EAD4)
        run(0x02409500, 0x02409524)
        assert get(0x02C46BE8 + 0x22, "B") == (1,)
        assert get(directory, "11I") == holders
        job = 0x02A7CDD0
        run(0x02408374, 0x024083A8, R11=fp, R4=job, R5=0x02C46BE8)
        prev = get(0x035059BC, "I")[0]
        run(0x02408C40, 0x012B6C9C, R4=job)
        setup_code, src, dst, size, ptr = get(read(1), "HBBII")
        assert (setup_code, src, dst, size, get(ptr, "2I")) == (
            0x156E,
            0x4A,
            0x4F,
            8,
            (0x02404024, job),
        )
        envelope = RAM + 0x36000
        put(envelope + 4, "HBBII", setup_code, src, dst, size, envelope + 16)
        u.mem_write(envelope + 16, bytes(u.mem_read(ptr, size)))
        put(0x035059BC, "I", envelope)
        task = 0x4F
        run(0x024B8B44, 0x024CF244, R0=0x028DF924, R1=0, R2=setup_code)
        # Skip the remaining configuration; execute just the table import.
        run(0x024D68F8, 0x024D6928, R4=0x035059B8)
        assert get(B + 0x5C8, "11I") == get(job + 0x11C, "11I") == holders
        put(0x035059BC, "I", prev)
        task = 0x4A
        output["registration"] = dict(
            code=hex(code),
            setup_code=hex(setup_code),
            holders=holders[0],
            regions=count,
        )
        return holders

    holders = register()
    if cycle:

        def observe(uc, pc, size, data):
            dispatch.append((read(0), get(machines + 2 * read(0), "H")[0]))

        u.hook_add(unicorn.UC_HOOK_CODE, observe, begin=0x023A3810, end=0x023A3810)

    def deliver(body, stop=0x012B6C9C):
        dispatch.clear()
        put(mailbox + 4, "HBBII", 0x14DE, 0x4F, 0x4A, 8, mailbox + 16)
        u.mem_write(mailbox + 16, body)
        run(0x023AADB4, stop, R5=mailbox, R6=0xFFFFFFFF, R7=mailbox + 16)

    def forward(i, ev, addr, pitch, result):
        """Supply two missing completion inputs, then follow the receiver's lookup."""
        nonlocal task
        assert get(B + 0x5C4, "I")[0] == i and get(B + 0x5F4, "B")[0] == 1
        assert get(ev + 0x78, "I") == (ev + 0xFD0,)
        task = 0x4F
        attachment = RAM + 0x10000
        tag = bytes([0xC0 + sequence]) * 0x838
        u.mem_write(attachment + 0x60, tag)
        run(0x024D8338, R0=2, R1=attachment, R2=0x02404188)
        assert get(B + 0x5F4, "B") == (3,)
        run(0x024D8338, 0x012B6C9C, R0=4, R1=attachment, R2=0x02404188)
        assert get(B + 0x5F4, "B") == (0,)
        assert u.mem_read(ev + 0xFD0 + 0x2B0, 0x838) == tag
        msg, src, dst, size, payload = get(read(1), "HBBII")
        assert (msg, src, dst, size, get(payload, "I")[0]) == (
            0x14DE,
            0x4F,
            0x4A,
            8,
            i,
        ), (msg, src, dst, size, get(payload, "I")[0])
        body = bytes(u.mem_read(payload, 8))
        lr = u.reg_read(arm.UC_ARM_REG_LR)
        assert lr == 0x239EEB0
        u.reg_write(arm.UC_ARM_REG_R0, 0)
        u.ctl_flush_tb()
        u.emu_start(lr, RAM, count=50000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == RAM and state(i)[2] == 1
        task = 0x4A
        deliver(body)
        assert dispatch == [(0, 1), (11, 0), (1, 0), (12, 0), (26, 3)], dispatch
        output["dispatch"] = dispatch.copy()
        result["completion"] = hex(msg)
        msg, _, dst, size, payload = get(read(1), "HBBII")
        assert (read(0), msg, dst, size, get(payload, "I")[0]) == (
            0x20,
            0x126E,
            0x20,
            48,
            ev,
        )
        put(MSG, "H", msg)
        u.mem_write(MSG + 16, bytes(u.mem_read(payload, size)))
        # An optional consumer resumes the conversion after the receiver
        # has initialized its temporary descriptor. Keep that stack intact.
        if consumer is None:
            run(0x0232DF88, 0x0232E048, R0=CTX, R1=MSG, R2=0)
        else:
            if sequence == 0:
                consumer.install(u)
            run(0x0232DF88, 0x0232E058, R0=CTX, R1=MSG, R2=0, SP=RAM + 0x4C000)
        frameptr = read(11)
        assert u.mem_read(ev + 0xFD0 + 0x2B0, 0x838) == tag
        assert get(CTX + 0x7A04, "I")[0] == i
        source, region = get(frameptr - 0x4C, "2Q")
        assert source == addr and get(frameptr - 0x38, "I")[0] == pitch
        result.update(message=hex(msg), region=hex(region))
        put(FP + 8, "I", ev + 0xBC)
        run(0x02314F30, 0x02314F48, R4=CTX, R11=FP)
        cls = get(CTX + 0xE8C, "I")[0]
        pair = [run(0x022ACC24, R0=cls, R1=k) for k in (0, 1)]
        result.update(
            tag=hex(tag[0]),
            accepted=get(CTX + 0x7A04, "I")[0],
            mode_class=cls,
            isp=pair,
        )
        release = None
        if consumer is not None:
            release = consumer.process(u, run, put, get, ev, frameptr, result)
        return body, region, release

    run(0x024D360C)
    assert 1 <= rotations <= 63 // count and (cycle or rotations == 1)
    for sequence in range(count * rotations if cycle else 1):
        i = sequence % count
        assert state(i) == (3, 0, 0), (i, state(i))
        nxt = (i + 1) % count
        ev = holder(i)
        event_addr, remaining = get(bank + 16 * i, "QI")
        assert get(table + i * 64 + 0x18, "Q") == (event_addr,)
        if cycle:
            writes.clear()
            run(0x024D441C)
            expected = get(bank + 16 * nxt, "Q")[0]
            assert get(DESCRIPTOR + 0x40, "Q")[0] == expected
            assert state(nxt) == (1, 0, 0)
            port = dict(writes)
            assert (port.get(0x84), port.get(0x80)) == split_address(expected), writes
        run(0x024D849C)
        assert get(ev, "I")[0] == i and state(i)[1] == 0x10
        addr, top, bottom, _, _, pitch, span = get(ev + 8, "Q4H2I")
        assert (addr, pitch, span) == (event_addr, expected_pitch, expected_pitch * h)
        assert get(ev + 0xDD, "B") == (mode,)
        result = dict(
            slot=i,
            address=hex(addr),
            split=(top, bottom),
            pitch=pitch,
            span=span,
            after_span=remaining - span,
            owner=state(i)[1],
        )
        output["events"].append(result)
        if not cycle:
            break
        assert 0 < span <= remaining
        result["next_registers"] = [hex(port[0x80]), hex(port[0x84])]
        body, region, release = forward(i, ev, addr, pitch, result)
        if sequence == 0:
            first_body = body
        if proposal:
            base, size = proposal["regions"][i]
            assert base == region
            end = base + proposal["scratch_row"] * pitch + WORK
            assert addr + span + 32 <= end - WORK and end <= base + size
            for loc in [addr, addr + span - 1, end - 1]:
                lo, hi = split_address(loc)
                record = run(0x022950B8, R0=lo, R1=hi, R2=TYPE)
                assert get(record + 16, "QI") == (base, size)
        run(0x024D360C)
        assert state(i) == (4, 0x10, 1)
        task = 0x20
        if consumer is None:
            run(0x023392AC, 0x012B6C9C, R9=CTX)
            msg, _, dst, size, payload = get(read(1), "HBBII")
            assert read(0) == 0x4F
        else:
            # Forward the actual worker release across the two CPU contexts.
            msg, src, dst, body = release
            size = len(body)
            payload = RAM + 0x38900
            put(payload - 12, "HBBII", msg, src, dst, size, payload)
            u.mem_write(payload, body)
        assert (msg, dst, size, get(payload, "I")[0]) == (0x158F, 0x4F, 4, i)
        put(0x035059BC, "I", payload - 16)
        run(0x024B8B44, 0x024D36E8, R0=0x028DF924, R1=6, R2=msg)
        assert read(0) == i
        u.ctl_flush_tb()
        u.emu_start(0x024D36E8, RAM, count=50000)
        assert u.reg_read(arm.UC_ARM_REG_PC) == RAM and state(i) == (0, 0, 0)
        task = 0x4A
        result["returned"] = hex(msg)
        run(0x024D360C)
        assert state(nxt) == (3, 0, 0)
    if cycle:
        # Replay slot zero after rotation, changing only the lookup conditions.
        put(machines + 52, "H", 2)
        deliver(first_body, 0x023C15D4)
        assert dispatch[-1] == (26, 2)
        put(machines + 52, "H", 3)
        deliver(holders[0].to_bytes(4, "little") + first_body[4:], 0x024198C8)
        assert read(3) == read(2) == holders[0]
        if count < holders[0]:
            # An out-of-pool number can still refer to an unused event.
            deliver(count.to_bytes(4, "little") + first_body[4:])
            msg, _, dst, size, payload = get(read(1), "HBBII")
            assert (msg, dst, size, get(payload, "I")[0]) == (
                0x126E,
                0x20,
                48,
                holder(count),
            )
            output["unused"] = dict(
                request=count,
                forwarded=hex(holder(count)),
                stored_slot=get(holder(count), "I")[0],
                address=hex(get(holder(count) + 8, "Q")[0]),
            )
        put(directory + 4, "2I", holder(1), holder(0))
        deliver(first_body)
        msg, _, dst, size, payload = get(read(1), "HBBII")
        assert (msg, dst, size, get(payload, "I")[0]) == (0x126E, 0x20, 48, holder(1))
        put(MSG, "H", msg)
        u.mem_write(MSG + 16, bytes(u.mem_read(payload, size)))
        run(0x0232DF88, 0x0232E048, R0=CTX, R1=MSG, R2=0)
        accepted = get(CTX + 0x7A04, "I")[0]
        source = get(read(11) - 0x4C, "Q")[0]
        assert accepted == 1 and source == get(bank + 16, "Q")[0]
        output["controls"] = dict(
            state2_handler="0x023c15d4",
            rejected_index=holders[0],
            swapped_request=0,
            swapped_accepted=accepted,
            swapped_source=hex(source),
        )
    return output


def replay(segments, profile):
    def probe(mode=0xA1, **kwargs):
        return trial(segments, profile, mode, **kwargs)

    rect = (0, 16, 28, 3968, 0, 44, 2912, 3882)
    cases = {
        hex(k): probe(k, cycle=k in (0x5E, 0x5F)) for k in (0x5E, 0x5F, 0x71, 0xA1)
    }
    for name, params in [
        ("rect", dict(plane=rect)),
        ("rect_type", dict(plane=rect, kind=3)),
        ("rect_flags", dict(plane=rect, nibble=6)),
        ("no_rect", dict(kind=3, nibble=6)),
        ("stock_bank", dict(plane=rect, kind=3, nibble=6)),
    ]:
        cases[name] = probe(**params)
    for name in ("rect", "rect_type", "rect_flags"):
        assert not cases[name]["gate"] and cases[name]["pitch"] == 7936
    assert cases["no_rect"]["events"][0]["span"] == 0
    assert cases["stock_bank"]["events"][0]["after_span"] == -4612224
    budgets = [layout(h, p) for h in (2912, 2940, 2956) for p in (0, PREFIX)]
    for name, plan, plane in [
        ("repacked", layout(2912, 0), rect),
        ("preserve_prefix", layout(2912, PREFIX), rect),
        ("width_control", layout(2912, 0), (*rect[:-1], 4096)),
        # Hold the primary rectangle fixed even where it overlaps the
        # secondary rectangle. These measure descriptor length only.
        ("rows_2940", layout(2940, 0), (*rect[:5], 16, 2940, 3882)),
        ("rows_2956", layout(2956, 0), (*rect[:5], 0, 2956, 3882)),
    ]:
        out = probe(kind=3, nibble=6, plane=plane, proposal=plan, cycle=True)
        assert out["difference"]["span_delta"] == (
            0 if name == "width_control" else 256 * plan["rows"]
        )
        assert len(out["events"]) == plan["count"]
        assert out["register_rows"] == plan["rows"]
        for event in out["events"]:
            assert event["span"] == PITCH * plan["rows"] and event["split"] == (
                1456,
                1456,
            )
        cases[name] = out
    for rows, name in [(2912, "repacked"), (2956, "rows_2956")]:
        plan = layout(rows, 0)
        candidate = probe(
            kind=3,
            nibble=6,
            plane=(*rect[:5], 2956 - rows, rows, 3882),
            proposal=plan,
            cycle=True,
            limit_events=True,
        )
        assert candidate["events"] == cases[name]["events"]
        assert candidate["controls"]["rejected_index"] == plan["count"]
        assert cases[name]["unused"]["request"] == plan["count"]
        assert cases[name]["unused"]["address"] == "0x0"
        cases[name + "_limited"] = candidate
    for case in cases.values():
        for event in case["events"]:
            if "accepted" not in event:
                continue
            assert event["accepted"] == event["slot"]
            expected = (0, [0, 0]) if case["mode"] == "0xa1" else (4, [1112, 1092])
            assert (event["mode_class"], event["isp"]) == expected
    return dict(scope=__doc__, cases=cases, budgets=budgets)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
