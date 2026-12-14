"""GFX100S 2.13 standby display teardown and 0x15D1 completion controls.

Use the existing display 4/0x1631 prelude, then give the two-channel registration
routine synthetic client descriptors. The original ARM shutdown routines use
simulated peripheral responses. No live hardware or RAW pixel data.
"""

import argparse
import json
from pathlib import Path

import unicorn as uc
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile
from replay_order_display import CALLBACK, DEVICE, register
from replay_order_sender import D, DisplayHandoff, display, expected
from replay_transition_start import DISPLAY, LR, PC, R0, RAM

HISTORY = 0x02C0E34A
ACK = {
    0x011BEB48: ((0xFFF74000,), 1),
    0x011C0050: ((0xFFF720DC, 0xFFF730DC), 0x100),
    0x011BEAC4: ((0xFFF72000, 0xFFF73000), 1),
    0x011C0F80: ((0xFFF50000,), 1),
    0x011B8168: ((0xFFF70000,), 1),
    0x011B8180: ((0xFFF702E8,), 0x10000),
    0x011B3500: ((0xFFF6C000,), 1),
}
SITES = (
    0x02511644,
    0x025194F0,
    0x0237B02C,
    0x0237B08C,
    CALLBACK,
    0x0251B52C,
    0x0251B7CC,
    0x02514E34,
    0x02514E9C,
    0x02514F24,
    0x024187A4,
)


class Held(Exception):
    """A control has no further callback at this observation point."""


class ExitRaw(DisplayHandoff):
    exit_group = 0
    control = "normal"

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.states = []
        self.registration_acks = []
        self.exit_acks = []
        self.exit_sites = []
        for pc in (*ACK, *SITES):
            self.cpu.hook_add(uc.UC_HOOK_CODE, self.exit_watch, begin=pc, end=pc)

    def exit_watch(self, cpu, pc, size, data):
        if pc in ACK:
            addresses, mask = ACK[pc]
            reg = cpu.reg_read(R0 + 4)
            assert reg in addresses
            self.put(reg, "I", self.get(reg)[0] | mask)
            self.exit_acks.append((hex(pc), hex(reg), hex(mask)))
        else:
            self.exit_sites.append(
                (hex(pc), hex(cpu.reg_read(LR)), self.get(DISPLAY, "B")[0])
            )
            if pc == CALLBACK and self.get(DISPLAY, "B") == (15,):
                assert cpu.reg_read(LR) == 0x0237B090 and cpu.reg_read(R0) == 1

    def register_exit(self):
        """Replay the whole call at 0x0251B0D4, including callback selection."""
        assert self.get(DISPLAY, "B") == (4,)
        assert self.get(DEVICE + 0x238, "B") == (0,)
        assert self.get(DEVICE + 0x23C) == (0,)
        self.put(DEVICE, "B", 0 if self.control == "device_zero" else 3)
        # Two synthetic descriptor addresses in the state-4 slot tables.
        self.put(0x032BE900, "I", 0x62000000)
        self.put(D + 0x1478, "I", 0x63000000)
        self.cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x18000)
        self.cpu.reg_write(arm.UC_ARM_REG_R4, D)
        start = len(self.exit_acks)
        self.cpu.emu_start(0x0251B0CC, 0x0251B0D8, count=500000)
        assert self.cpu.reg_read(PC) == 0x0251B0D8
        self.registration_acks = self.exit_acks[start:]
        del self.exit_acks[start:]
        assert self.get(HISTORY, "B") == (4,)
        if self.control == "device_zero":
            assert self.get(DEVICE + 0x23C) == (0,) and not self.registration_acks
            return
        assert self.get(DEVICE + 0x23C) == (CALLBACK,)
        assert self.get(DEVICE + 0x238, "B") == (1,)
        assert self.get(DEVICE + 0x8B4, "II") == (0, 0x600)
        assert [x[1] for x in self.registration_acks] == [
            "0xfff50000",
            "0xfff72000",
            "0xfff73000",
            "0xfff74000",
        ]

    def arm_exit(self):
        if self.control == "unregistered":
            return
        if self.control == "fragments":
            # Compare with the earlier partial registration including a
            # synthetic callback pointer and separate history save.
            register(self)
            self.cpu.reg_write(arm.UC_ARM_REG_R4, D)
            self.cpu.emu_start(0x025191C4, 0x025191D4, count=10)
            assert self.cpu.reg_read(PC) == 0x025191D4
            assert self.get(HISTORY, "B") == (4,)
            return
        self.register_exit()
        if self.control == "no_history":
            self.put(HISTORY, "B", 0)
        if self.control == "no_callback":
            self.put(DEVICE + 0x23C, "I", 0)

    def call(self, entry, *args):
        if entry != 0x024187A4:
            return super().call(entry, *args)
        item = self.out[-1]
        assert item[0] == 0x15D1 and self.get(DISPLAY, "B") == (4,)
        self.arm_exit()
        assert len(item[3]) == 12 and item[3][0] == 0
        assert item[3][8:] == entry.to_bytes(4, "little")
        if self.exit_group:
            # Synthetic alternative to the original first byte, normally zero.
            item = (*item[:3], bytes([self.exit_group]) + item[3][1:])
        self.exit_sites.clear()
        old = len(self.out)
        display(self, item)
        state = self.get(DISPLAY, "B")[0]
        self.states.append(("0x15d1", state))
        assert state == 15
        if len(self.out) == old:
            raise Held("no_15e4")
        assert self.out[-1] == (0x15E4, 0x50, 0x50, b"")
        if self.control == "hold_15e4":
            raise Held("queued_15e4")
        if self.control == "count_zero":
            self.put(D + 0xC, "I", 0)
        display(self, self.out[-1])
        state = self.get(DISPLAY, "B")[0]
        self.states.append(("0x15e4", state))
        if self.control == "count_zero":
            assert state == 15 and len(self.out) == old + 1
            raise Held("ignored_15e4")
        assert self.out[-1] == (0x14E6, 0x50, 0x4A, b"\0")
        return 0


def case(firmware, mode=None, bit=0, group=0, control="normal"):
    m = ExitRaw(*firmware)
    m.exit_group = group
    m.control = control
    m.put(0xFFF41254, "I", bit << 9)
    m.start(False, False)
    m.put(DISPLAY, "B", 4)
    stop = None
    try:
        m.transition(bool(bit))
    except Held as error:
        stop = str(error)
    assert m.get(D + 0x1D, "B") == (group,)
    assert m.get(DEVICE + 0x23C) == (0,)
    messages = [hex(x[0]) for x in m.out]
    sites = [int(x[0], 16) for x in m.exit_sites]
    data = dict(
        control=control,
        bit9=bit,
        first_byte_15d1=group,
        history=m.get(HISTORY, "B")[0],
        display=m.states,
        messages=messages[3:6],
        pc_lr_state=m.exit_sites,
        registration_responses=m.registration_acks,
        ack_count=len(m.exit_acks),
    )
    if stop is not None:
        length, reason = {
            "device_zero": (2, "no_15e4"),
            "unregistered": (2, "no_15e4"),
            "no_callback": (3, "no_15e4"),
            "no_history": (5, "no_15e4"),
            "hold_15e4": (6, "queued_15e4"),
            "count_zero": (7, "ignored_15e4"),
        }[control]
        assert stop == reason and tuple(sites) == SITES[:length]
        assert m.get(DISPLAY, "B") == (15,) and "0x14e6" not in messages
        assert ("0x15e4" in messages) == (length >= 6)
        data["stopped_at"] = stop
        return data
    assert control in ("normal", "fragments")
    state = 1 if group in (1, 2) else 2
    assert tuple(sites) == (
        *SITES[:8],
        0x02514F24 if state == 1 else 0x02514E9C,
        0x024187A4,
    )
    assert m.states == [("0x162c", 4), ("0x1631", 4), ("0x15d1", 15), ("0x15e4", state)]
    assert messages[3:6] == ["0x15d1", "0x15e4", "0x14e6"]
    assert data["history"] == 4 and m.get(D + 0x24, "B") == (0,)
    assert [x[1] for x in m.exit_acks] == [
        "0xfff720dc",
        "0xfff72000",
        "0xfff730dc",
        "0xfff73000",
        "0xfff50000",
        "0xfff70000",
        "0xfff702e8",
        "0xfff6c000",
    ]
    result = m.start(True, mode == 0xA1)
    assert m.get(DISPLAY, "B") == (state,) and result["packet_fb"] == 1
    assert 0x024DA910 in m.trace and all(x[0] != 0x1630 for x in m.out)
    fresh = result["fresh_program"]
    assert fresh["fields_06_09"] == expected(mode) and fresh["ticks"] == 3003000
    data.update(
        movie=hex(mode),
        packet_fb=result["packet_fb"],
        fields_06_09=fresh["fields_06_09"],
        period_us=fresh["period_us"],
    )
    return data


def warm_control(firmware, flag):
    """Separate registration from state 3, two completions and a 0x15E5 probe."""
    from replay_order_display import COMPLETIONS

    m = ExitRaw(*firmware)
    m.start(False, False)
    m.task = 0x50
    m.clear()
    m.put(DEVICE, "B", 3)
    m.put(0x032BE8D0, "I", 0x62000000)
    m.put(D + 0x1448, "I", 0x63000000)
    m.cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x18000)
    m.cpu.reg_write(arm.UC_ARM_REG_R4, D)
    m.cpu.emu_start(0x0251B0C4, 0x0251B1AC, count=500000)
    assert m.cpu.reg_read(PC) == 0x0251B1AC
    assert m.get(HISTORY, "B") == m.get(DISPLAY, "B") == (3,)
    assert m.get(DEVICE + 0x23C) == (CALLBACK,) and m.get(DEVICE + 0x8B4, "II") == (
        0,
        0x600,
    )
    # Simulated pulse and device completions. Hold 0x1540 on its own queue.
    m.call(0x01327520)
    assert m.out[-1][0] == 0x15E3
    display(m, m.out[-1])
    for pc in COMPLETIONS:
        m.call(pc)
    assert m.out[-1][0] == 0x15E4
    display(m, m.out[-1])
    assert m.get(D + 0xC, "II") == (2, 1)
    # Inject a separate completion opportunity and a harmless return function.
    # The producer of +0x26 is outside the test.
    assert m.get(D + 0x26, "B") == (0,)
    m.put(D + 0x26, "B", flag)
    m.put(0x02DC6F38, "I", 0x02514E20)
    m.call(0x0251B470)
    assert m.out[-1][0] == 0x15E5
    display(m, m.out[-1])
    state = m.get(DISPLAY, "B")[0]
    assert state == 3 + flag
    return dict(
        supplied_flag_26=flag,
        initial=3,
        after_15e5=state,
        emitted=[hex(x[0]) for x in m.out],
    )


def replay(firmware):
    return dict(
        scope="0x5E standby, assumed display 4, 0x1631 opportunity supplied. Two synthetic descriptors, device byte 3, and full registration call from 0x0251B0CC before 0x15D1. Only the fragments control supplies the registration pointer. The independent state-3 controls start at 0x0251B0C4, supply 0x0251B470 and a return stub, and do not feed the exit tests. Host schedules tasks and supplies shutdown responses. No physical timing or RAW.",
        response_masks={
            hex(pc): [[hex(a) for a in addresses], hex(mask)]
            for pc, (addresses, mask) in ACK.items()
        },
        native=[case(firmware, mode, bit) for mode in (0x5E, 0xA1) for bit in (0, 1)],
        independent_state3_controls=[warm_control(firmware, flag) for flag in (0, 1)],
        fragment_control=case(firmware, 0xA1, control="fragments"),
        modified_payload_controls=[case(firmware, 0xA1, group=g) for g in (1, 2, 3)],
        stopped_controls=[
            case(firmware, control=c)
            for c in (
                "device_zero",
                "unregistered",
                "no_callback",
                "no_history",
                "hold_15e4",
                "count_zero",
            )
        ],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions for the firmware replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
