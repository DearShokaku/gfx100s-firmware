"""Follow the GFX100S 2.13 CCDIF interrupt from its vector to RAW slot zero.

The host supplies each interrupt opportunity and the C064 snapshot independently.
It never treats a prior CPU acknowledgement write as another device status.
No pixel transfers, interrupt timing, flag legality or hardware clearing semantics
are modeled. A1 uses the simulated movie row, geometry and six-slot pool.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_SP
from order_checks import TARGETS
from replay_apply_bus import setup
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, EVENT, PORT, SLOT, RawSwitch
from replay_transition_start import LR, PC, R0, RAM
from transition_checks import window

VECTOR = 0x0159EE10
IRQ = 0x011B257C
SUCCESS = 0x0235D498
OTHER = 0x0235D31C
STATUS = PORT + 0x64
DIAGNOSTICS = (0x28, 0x34, 0x68, 0xE8)


def arm(firmware, mode, stale):
    """Obtain a live driver registration and first slot via two start routes."""
    if stale:
        # The previous display pair generates a real 1630 before the first 1540.
        m = RawSwitch(*firmware)
        m.prepare(mode, mode == 0xA1)
        m.prior_completion()
        m.drain()
        assert m.tick() == 2
        m.drain()
    else:
        m, _ = setup(firmware, mode, False, 0, "PAB")
        m.watch_batch("joined")
        assert m.start(True, m.model, a1_record_state=3)["packet_fb"] == 1
    (fields,) = [window([b]) for b in m.batches if len(b) == 255]
    assert fields == ((83, 972) if stale else TARGETS[mode])
    assert m.tick() == 3 and not m.writes
    if stale:
        m.drain()
    requests = []

    def config(cpu, pc, size, data):
        requests.append((cpu.reg_read(R0 + 4), cpu.reg_read(R0 + 5)))

    m.cpu.hook_add(uc.UC_HOOK_CODE, config, begin=0x021F25C0, end=0x021F25C0)
    m.cpu.ctl_flush_tb()
    assert m.tick() == 5
    assert requests == [(0x01400100, DEV + 0x30)]
    if stale:
        m.drain()
    assert [window([b]) for b in m.batches if len(b) == 255] == [fields]
    assert m.get(VECTOR) == (IRQ,)
    assert m.get(0x01A41024) == m.get(DEV + 0x58) == (SUCCESS,)
    assert m.get(0x01A41034) == (OTHER,)
    assert m.get(DEV + 0x1C0, "B") == (1,) and m.get(DEV + 0x232, "B") == (0,)
    assert m.get(SLOT + 0x30, "B3xI") == (2, 0)
    assert m.get(B + 0x5F4, "B") == (0,)
    assert m.writes[-3:] == [(0x64, 15), (0x60, 15), (0x40, 1)]
    assert dict(m.writes)[0x74] == 1 and 0x70 not in dict(m.writes)
    return m, fields


def observe(m):
    reads, callbacks, counter = [], [], []

    def read(cpu, access, addr, size, value, data):
        assert size == 4 and cpu.reg_read(PC) == 0x0005AFE0
        reads.append(addr - PORT)

    def tap(cpu, pc, size, data):
        callbacks.append((pc, cpu.reg_read(LR)))

    def write(cpu, access, addr, size, value, data):
        assert size == 1
        counter.append(value)

    m.cpu.hook_add(uc.UC_HOOK_MEM_READ, read, begin=PORT, end=PORT + 0xFFF)
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=DEV + 0x232, end=DEV + 0x232)
    for site in (SUCCESS, OTHER):
        m.cpu.hook_add(uc.UC_HOOK_CODE, tap, begin=site, end=site)
    m.cpu.ctl_flush_tb()
    return reads, callbacks, counter


def replay(firmware, mode, flags, stale=False):
    m, fields = arm(firmware, mode, stale)
    m.task = 0x4F
    reads, callbacks, counter = observe(m)
    start = len(m.out)
    ack = []
    expected = []
    diag = [0, 0, 0, 0]
    initial = m.get(0x01870204, "II")
    # Four diagnostic inputs. The IRQ helper compares each to exactly one.
    for off, value in zip(DIAGNOSTICS, (1, 2, 1, 0x101)):
        m.put(PORT + off, "I", value)
    for index, flag in enumerate(flags):
        m.put(STATUS, "I", flag)
        n = len(m.writes)
        first = len(reads)
        m.call(m.get(VECTOR)[0])
        assert m.get(0x01A47298) == (flag,)
        mask = 2 if flag & 2 else 13
        assert [(off, val) for off, val in m.writes[n:] if off == 0x64] == [
            (0x64, mask)
        ]
        ack.append(mask)
        observed = [0x64]
        if mask == 13:
            observed.extend(DIAGNOSTICS)
            diag = [0, 1, 1, 0]
        if not flag & 3:
            # The alternate callback also reads back both DMA descriptors.
            observed.extend(
                [0x5C, 0x4C, 0x50, 0x54, 0x58, 0x5C, 0x80, 0x84, 0x88, 0x8C] * 2
            )
        assert reads[first:] == observed
        assert m.get(0x018701FC, "4B") == tuple(diag)
        if flag & 1:
            expected.append((SUCCESS, 0x011B2608))
        if flag & 2:
            expected.append((SUCCESS, 0x011B2634))
        if not flag & 3:
            expected.append((OTHER, 0x011B269C))
        assert callbacks == expected
        if index + 1 < len(flags):
            assert len(m.out) == start and counter == [1]
            assert m.get(SLOT + 0x30, "B3xI") == (2, 0)
    delta = [after - before for before, after in zip(initial, m.get(0x01870204, "II"))]
    assert delta == [sum(bool(f & bit) for f in flags if not f & 2) for bit in (8, 4)]
    (packet,) = m.out[start:]
    assert packet[1:3] == (0x4F, 0x4F)
    assert m.get(SLOT + 0x30, "B3xI") == (3, 0)
    ready = None
    if packet[0] == 0x1549:
        assert counter == [1, 2, 0]
        assert m.get(DEV + 0x232, "B") == (0,)
        assert int.from_bytes(packet[3][:8], "little") == m.get(SLOT, "Q")[0]
        assert m.deliver(0x1549, packet[3]) == 5
        assert m.get(B + 0x5F4, "B") == (1,)
        assert m.get(SLOT + 0x30, "B3xI") == (3, 0x10)
        pitch, span = m.get(EVENT + 0x18, "II")
        ready = 2912 if mode == 0xA1 else 2204
        assert (pitch, span) == (8192, 8192 * ready)
        assert m.get(EVENT + 8, "Q") == m.get(SLOT + 0x18, "Q")
        assert dict(m.writes)[0x7C] == ready
    else:
        assert counter == [1, 0]
        assert packet[0] == 0x154B and expected == [(OTHER, 0x011B269C)]
        assert m.get(B + 0x5F4, "B") == (0,)
    if ready is not None:
        assert not set(reads).difference((0x64, *DIAGNOSTICS))
    assert not set(reads).intersection((0x6C, 0x70, 0x74, 0x7C, 0x90))
    return dict(
        mode=hex(mode),
        route="early_1630" if stale else "immediate",
        preset=fields,
        request_mask="0x1400100",
        injected_c064=list(map(hex, flags)),
        written_c064=list(map(hex, ack)),
        bank_reads_after_request=list(map(hex, reads)),
        callback_returns=[hex(lr) for _, lr in callbacks],
        device_232=counter,
        diag_018701fc=diag,
        delta_01870204_208=delta,
        posted=hex(packet[0]),
        ready_descriptor_rows=ready,
    )


def accessors(firmware):
    """Probe the ARM getter and setter pairs separately from IRQ delivery."""
    m, _ = arm(firmware, 0x5E, False)
    handle = m.get(0x01A41004)[0]
    arg = RAM + 0x1100
    probes = []
    for offset, write, read, values in (
        (0x70, 0x011B4FE0, 0x011B50A8, (972, 2204, 2912, 0x3FFE, 0x3FFF)),
        (0x74, 0x011B4758, 0x011B4828, (0, 1, 2)),
        (0x90, 0x011B56C4, 0x011B57C0, (0, 1, 2, 3)),
    ):
        cases = []
        for value in values:
            before = m.get(PORT + offset)[0]
            rc = m.call(write, arg, handle, value)
            actual = m.get(PORT + offset)[0]
            if value == values[-1]:
                assert rc == 0xFFFFFFE2 and actual == before
            else:
                assert rc == 0 and actual == value
            m.put(arg, "I", 0)
            assert m.call(read, handle, arg) == 0 and m.get(arg) == (actual,)
            cases.append([value, rc if not rc else -30, actual])
        probes.append(
            dict(
                port=hex(PORT + offset),
                setter=hex(write),
                getter=hex(read),
                input_rc_readback=cases,
            )
        )
    decoded = []
    for word in (0, 1, 2, 0x103, 0x201, 0x302, 0xFFFFFCFC):
        m.put(PORT + 0x6C, "I", word)
        assert m.call(0x011B4ED8, handle, arg) == 0
        result = m.get(arg, "3B")
        assert result == (word & 1, (word >> 1) & 1, (word >> 8) & 3)
        decoded.append([hex(word), result])
    # The same 14-bit field is recovered with the top 18 bits set.
    m.put(PORT + 0x70, "I", 0xFFFFC000 | 2911)
    assert m.call(0x011B50A8, handle, arg) == 0 and m.get(arg, "H") == (2911,)
    return dict(
        writable=probes,
        c06c_fields=decoded,
        c070_masked=2911,
        descriptor_controls=descriptor_controls(m, arg),
    )


def descriptor_controls(m, arg):
    """Retain both native branches at 0x021F25C0, varying mask and +0x144."""

    def stop(cpu, pc, size, data):
        cpu.emu_stop()

    cpu = m.cpu
    cpu.hook_add(uc.UC_HOOK_CODE, stop, begin=0x021F25C8, end=0x021F25C8)
    cpu.ctl_flush_tb()
    controls = []
    for mask, rows in ((0x01400100, 2911), (0x01C00100, 2911), (0x01C00100, 2912)):
        cpu.reg_write(UC_ARM_REG_SP, RAM + 0x15000)
        cpu.reg_write(R0 + 11, RAM + 0x15400)
        cpu.reg_write(R0 + 4, mask)
        cpu.reg_write(R0 + 5, arg)
        cpu.reg_write(R0 + 6, 0)
        m.put(arg + 0x140, "4BH", 1, 1, 2, 0, rows)
        n = len(m.writes)
        cpu.emu_start(0x021F25C0, 0x021F25C8, count=40000)
        assert cpu.reg_read(PC) == 0x021F25C8 and cpu.reg_read(R0 + 6) == 0
        expected = [(0x6C, 0x203), (0x70, rows)] if mask & 0x800000 else []
        assert m.writes[n:] == expected
        controls.append(
            dict(
                mask=hex(mask),
                descriptor_144=rows,
                offset_writes=[[hex(k), v] for k, v in m.writes[n:]],
            )
        )
    return controls


def main():
    if not __debug__:
        raise RuntimeError("Run without -O to retain checks")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    fw = read_segments_and_profile(parser.parse_args().dat)
    cases = [
        replay(fw, mode, seq)
        for mode in (0x5E, 0xA1)
        for seq in ((1, 2), (2, 1), (1, 1), (2, 2), (3,), (4,), (8,), (0,), (0xF,))
    ]
    cases.extend(replay(fw, mode, (3,), True) for mode in (0x5E, 0xA1))
    print(
        json.dumps(dict(scope=__doc__, accessors=accessors(fw), cases=cases), indent=2)
    )


if __name__ == "__main__":
    main()
