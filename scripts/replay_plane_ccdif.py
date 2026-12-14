"""GFX100S 2.13 CCDIF primary and secondary window controls at submission.

The warm 0x5E route is the reference. A1 uses a synthetic movie selection,
dual geometry and six slots. Controls alter one field at 0x0235EAD4, after
slot allocation. All cases supply a successful C064 snapshot even if the
window setter rejected a rectangle. These probe software dependencies only.
No pixel data, hardware timing, or legal combinations of IRQ bits are modeled.
"""

import argparse
import json
from pathlib import Path
import struct

import unicorn as uc

from replay_latch_ccdif import IRQ, STATUS, VECTOR
from replay_latch_slots import DESC
from replay_latch_window import launch
from replay_movie_events import read_segments_and_profile
from replay_order_raw import B, DEV, EVENT, PORT
from replay_transition_start import PC, R0

# Baseline (x, y, height, width, pitch). The second width precedes alignment.
LAYOUT = {
    0x5E: ((0, 14, 334, 11760, 23552), (16, 348, 2204, 4096, 8192)),
    0xA1: ((0, 16, 28, 3968, 7936), (0, 44, 2912, 3882, 8192)),
}
OTHER = {
    0x5E: (0x100F30, 0x13E08CE, 0xF50, 0x13E08BC),
    0xA1: (0x100F30, 0x100B7C, 0xF50, 0x100B7C),
}
# Offset, increment or None for a zero primary height.
EDITS = {
    "reference": (None, 0),
    "primary_x": (0x10, 7),
    "primary_y": (0x14, 3),
    "primary_height": (0x18, -4),
    "no_primary_height": (0x18, None),
    "primary_width": (0x1C, -32),
    "primary_pitch": (0x20, 256),
    "secondary_y": (0x4C, 11),
    "secondary_height": (0x50, 4),
    "secondary_width": (0x54, -128),
    "secondary_pitch": (0x58, 128),
    "option_2e": (0x2E, 1),
    "option_2f": (0x2F, -1),
}


def replay(firmware, mode, case):
    m = launch(firmware, mode)
    original, other = LAYOUT[mode]
    offset, delta = EDITS[case]
    writes = []
    windows = []
    result = []
    alignment = []
    inputs = []

    def code(cpu, pc, size, data):
        r0 = cpu.reg_read(R0)
        r2 = cpu.reg_read(R0 + 2)
        if pc == 0x0235EAD4:
            assert (r0, r2) == (1, DESC)
            assert m.get(r2 + 0x10, "5I") == original
            assert m.get(r2 + 0x48, "5I") == other
            assert m.get(r2 + 0x2E, "BB") == (0, 2)
            if offset is not None:
                fmt = "B" if offset in (0x2E, 0x2F) else "I"
                old = m.get(r2 + offset, fmt)[0]
                m.put(r2 + offset, fmt, 0 if delta is None else old + delta)
            inputs.append((m.get(r2 + 0x10, "5I"), m.get(r2 + 0x48, "5I")))
        elif pc == 0x023857D0:
            alignment.append(cpu.reg_read(R0 + 4))
        elif pc in (0x011B2AFC, 0x011B4B20):
            assert cpu.reg_read(R0 + 1) == 0
            assert r2 == 0x0328ACB8 + 8 * len(windows)
            windows.append(m.get(r2, "4H"))
        else:
            result.append(r0 if r0 < 1 << 31 else r0 - (1 << 32))

    def write(cpu, access, addr, size, value, data):
        assert cpu.reg_read(PC) == 0x0005AF98 and size == 4
        writes.append((addr - PORT, value))

    for pc in (0x0235EAD4, 0x023857D0, 0x011B2AFC, 0x011B4B20, 0x021F35A8, 0x021F35B8):
        m.cpu.hook_add(uc.UC_HOOK_CODE, code, begin=pc, end=pc)
    m.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, write, begin=PORT, end=PORT + 0xFF)
    m.cpu.ctl_flush_tb()
    assert m.tick() == 3 and m.tick() == 5
    ((primary, secondary),) = inputs
    x, y, h, w, p = primary
    sx, sy, sh, sw, sp = secondary
    unit = 256 if offset == 0x2F else 128
    aligned = ((sw + unit - 1) // unit) * unit
    assert alignment == [unit]
    assert windows == [(x, w, y, h), (sx, aligned, sy, sh)]
    assert result == [0 if h else -30, 0]
    assert m.get(DEV + 0x48)[0] == w * h * 2
    assert m.get(DEV + 0x190)[0] == aligned * sh * 2
    assert m.get(DEV + 0x50, "Q")[0] == p and m.get(DEV + 0x198, "Q")[0] == sp

    other_regs = dict(zip((0x1C, 0x20, 0x2C, 0x30), OTHER[mode]))
    for k, v in other_regs.items():
        assert [value for off, value in writes if off == k] == [v, v]
    expected = {
        0x40: 1,
        0x4C: 0,
        0x50: 0xC0DF2000,
        0x54: 0,
        0x58: p,
        0x5C: 0x50000 if offset == 0x2F else 0x40000,
        0x60: 15,
        0x64: 15,
        0x74: 1,
        0x78: (sx << 16) | aligned,
        0x7C: sh,
        0x80: 0,
        0x84: 0xBB020080,
        0x88: 0,
        0x8C: sp,
        0x90: int(offset == 0x2E),
        0xC0: 0,
    }
    if h:
        expected.update({0x44: (x << 16) | w, 0x48: (y << 16) | h})
    # Explicitly test that no primary rectangle was written if h == 0.
    assert sorted((a, v) for a, v in writes if a not in other_regs) == sorted(
        expected.items()
    )
    assert m.get(VECTOR) == (IRQ,)
    m.task = 0x4F
    m.put(STATUS, "I", 3)
    start = len(m.out)
    m.call(IRQ)
    (packet,) = m.out[start:]
    assert packet[0] == 0x1549
    assert struct.unpack_from("<QII", packet[3]) == (0xC0DF2000, h, w)
    assert m.deliver(packet[0], packet[3]) == 5
    assert m.get(B + 0x5F4, "B") == (1,)
    assert m.get(EVENT + 8, "Q") == (0xBB020080,)
    # Event geometry still comes from the unchanged upstream slot.
    assert m.get(EVENT + 0x18, "II") == (other[4], other[2] * other[4])
    return dict(
        mode=hex(mode),
        case=case,
        edited_offset=hex(offset) if offset else None,
        primary_xyhwp=primary,
        secondary_xyhwp=secondary,
        width_alignment=unit,
        setters_xwyh=windows,
        return_codes=result,
        device_lengths=[w * h * 2, aligned * sh * 2],
        ccdif_1c_20_2c_30=[hex(v) for v in other_regs.values()],
        ccdif_request={hex(k): hex(v) for k, v in sorted(expected.items())},
        injected_c064=3,
        report_1549=packet[3].hex(),
        event_pitch_span=m.get(EVENT + 0x18, "II"),
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    fw = read_segments_and_profile(parser.parse_args().dat)
    cases = [replay(fw, mode, case) for mode in LAYOUT for case in EDITS]
    print(json.dumps(dict(scope=__doc__, cases=cases), indent=2))
