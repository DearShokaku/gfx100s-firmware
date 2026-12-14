"""Replay GFX100S 2.13 standby and recording starts in one emulated ARM instance.

Host chooses settings, delivers asynchronous events and supplies device status.
A1 is a temporary one-byte lookup experiment. A timing/preset pair only proves
what was submitted. No sensor data, elapsed time or recorded frames are inferred.
"""

import argparse
from collections import Counter
import json
from pathlib import Path
import struct

import unicorn as uc
from unicorn import arm_const as arm
from replay_movie_events import read_segments_and_profile
from transition_checks import MMIO, timing, preset, window

CFG = 0x04E08000
RAM = 0x70000000
HANDLE = 0xFE0000
DISPLAY = 0x032BD294
PAIR = 0x0276885A
PACKET = 0x02A7CDD0
STATE = 0x035059B8
DRIVER = 0x0337A4E2
INBOX = 0x034E9A00
# Host-provided services. The interpreted code still copies all three records,
# decodes profile offsets, builds the hardware queue and writes the timing banks.
ZERO = {0x01328EE4, 0x01328F1C, 0x012B8F14, 0x012B8F60, 0x011F7820, 0x012B64BC}
START_PATH = (
    0x024CF244,
    0x024D62E0,
    0x024D4B10,
    0x024CEC28,
    0x024DA910,
    0x024DA66C,
    0x02509570,
    0x02509590,
    0x0250A7D8,
    0x02509964,
    0x0250700C,
    0x024FCCD8,
    0x024FEE38,
    0x024FBBA8,
    0x024FED4C,
    0x024FC10C,
    0x023939D8,
)
OBSERVE = set(START_PATH) | {
    0x024DA890,
    0x023936B0,
    0x02462644,
    0x0240FCBC,
    0x024081F0,
    0x02408DD4,
    0x02404C28,
    0x02403FD4,
    0x0239EE5C,
    0x0240AF50,
    0x0245F6E8,
    0x024625C8,
    0x023C073C,
    0x02404A34,
    0x024CF568,
    0x024BB7E0,
    0x02508A44,
    0x0240404C,
    0x02404DC4,
    0x024187A4,
    0x024187CC,
    0x024B80B4,
    0x024F66FC,
    0x024F670C,
    0x011DACD8,
    0x024B8124,
    0x024B811C,
    0x024BB714,
    0x024D13FC,
    0x02508CE8,
    0x02508D64,
    0x02519C68,
    0x0250B390,
    0x02509910,
    0x0250F840,
}
R0 = arm.UC_ARM_REG_R0
LR = arm.UC_ARM_REG_LR
PC = arm.UC_ARM_REG_PC


class Switch:
    def __init__(self, segments, profile, normal=True):
        cpu = self.cpu = uc.Uc(uc.UC_ARCH_ARM, uc.UC_MODE_ARM)
        cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
        for base, size in [
            (0x40000, 0x120000),
            (0x01000000, 0x02A00000),
            (CFG, 0x800000),
            (RAM, 0x20000),
            (0xFF700000, 0x100000),
            (0xFFF00000, 0x100000),
        ]:
            cpu.mem_map(base, size)
        for a, b in segments.items():
            cpu.mem_write(a, b)
        cpu.mem_write(CFG, profile)
        cpu.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
        self.put(0x018C3CF0, "I", CFG)
        self.put(INBOX - 8, "I", 0x4F)
        for group in (0x1B, 0x14):
            self.put(0x01A2F3DC + 0x18 + group, "B", 3)
        self.put(0x02C46BE8 + 14, "HI", 11, HANDLE)
        for addr in (0x02C47CD0, 0x0337A0E0):
            self.put(addr, "I", HANDLE)
        for i, addr in enumerate((0x02D7DAAC, 0x02DA5730), 1):
            self.put(addr, "II", 1, RAM + i * 0x1000)
        self.put(0x018131AC, "I", RAM + 0x3000)
        for addr, v in [
            (0x01A41FBC, 1),
            (0x01A41FC3, 13),
            (0x01A434AC, 1),
            (0x01A41FF5, 1),
            (0x01A41FD9, int(normal)),
        ]:
            self.put(addr, "B", v)
        assert self.get(PAIR, "BB") == (0x5E, 0x5E)
        assert self.get(CFG + 0x6DF0, "B") == self.get(CFG + 0x6DFC, "B") == (87,)
        self.put(0x02D68838, "B", 1)
        self.task = 0x4A
        self.stubs = Counter()
        self.log = []
        self.clear()
        for pc in ZERO | OBSERVE | {0x012B6094, 0x012B6C9C, 0x024F718C}:
            cpu.hook_add(uc.UC_HOOK_CODE, self.hook, begin=pc, end=pc)
        for addr in (0xFFF6C204, 0xFF70A080, 0xFF701080):
            cpu.hook_add(uc.UC_HOOK_MEM_READ, self.ready, begin=addr, end=addr)
        cpu.hook_add(uc.UC_HOOK_MEM_READ, self.pin, begin=0xFFF41254, end=0xFFF41254)
        cpu.hook_add(uc.UC_HOOK_MEM_WRITE, self.write, begin=MMIO, end=MMIO + 32)

    def clear(self):
        self.trace = []
        self.pin_reads = []
        self.pin_result = []
        self.cells = []
        self.bus = []
        self.batches = []
        self.out = []
        self.feedback = []

    def put(self, a, f, *values):
        self.cpu.mem_write(a, struct.pack("<" + f, *values))

    def get(self, a, f="I"):
        return struct.unpack("<" + f, self.cpu.mem_read(a, struct.calcsize("<" + f)))

    def call(self, entry, *args):
        cpu = self.cpu
        cpu.reg_write(arm.UC_ARM_REG_SP, RAM + 0x18000)
        cpu.reg_write(arm.UC_ARM_REG_R11, RAM + 0x18800)
        cpu.reg_write(LR, RAM)
        for i, value in enumerate(args):
            cpu.reg_write(R0 + i, value)
        cpu.emu_start(entry, RAM, count=2000000)
        if cpu.reg_read(PC) != RAM:
            raise RuntimeError(f"0x{entry:08X} stalled at 0x{cpu.reg_read(PC):08X}")
        return cpu.reg_read(R0)

    def ready(self, cpu, access, addr, size, value, data):
        if addr == 0xFFF6C204 or cpu.reg_read(LR) == 0x011F7C60:
            self.put(addr, "I", 0)

    def pin(self, cpu, access, addr, size, value, data):
        assert (
            cpu.reg_read(PC) == 0x0005AFE0
            and cpu.reg_read(LR) == 0x011DAA18
            and size == 4
        )
        self.pin_reads.append(self.get(addr)[0])

    def write(self, cpu, access, addr, size, value, data):
        assert cpu.reg_read(PC) == 0x0005AF98 and size == 4
        self.bus.append((addr, value))

    def hook(self, cpu, pc, size, data):
        r0 = cpu.reg_read(R0)
        r1 = cpu.reg_read(R0 + 1)
        if pc in OBSERVE:
            self.trace.append(pc)
            if pc == 0x024F670C:
                self.pin_result.append(r0)
            elif pc == 0x02462644:
                cell = r0 + cpu.reg_read(R0 + 7)
                self.cells.append((cell, self.get(cell, "B")[0]))
            elif pc == 0x023936B0:
                self.batches.append([self.get(r0, "II")])
            elif pc == 0x023939D8:
                records = preset(cpu.mem_read(r0, 8 * r1))
                if r1 == 255:
                    first = 0x02508A44 in self.trace and not any(
                        len(b) == 255 for b in self.batches
                    )
                    staged = cpu.mem_read(0x02FED698 if first else 0x02FEDED0, 8 * r1)
                    assert records == list(struct.iter_unpack("<II", staged))
                self.batches.append(records)
            return
        result = 0
        self.stubs[hex(pc)] += 1
        if pc == 0x012B6094:
            result = self.task
        elif pc == 0x012B6C9C:
            msg, src, dst, n, ptr = self.get(r1, "HBBII")
            self.out.append((msg, src, dst, bytes(cpu.mem_read(ptr, n)) if n else b""))
        elif pc == 0x024F718C:
            result = cpu.reg_read(R0 + 6)
            self.feedback.append((r0, result))
        cpu.reg_write(R0, result)
        cpu.reg_write(PC, cpu.reg_read(LR))

    def packet(self, msg):
        (item,) = [x for x in self.out if x[0] == msg]
        assert item[1:3] == (0x4A, 0x4F)
        return item[3]

    def deliver(self, event, payload=b"", src=0x4F):
        self.task = 0x4F
        before = self.get(STATE)[0]
        self.put(INBOX, "HBBII", event, src, 0x4F, len(payload), INBOX + 16)
        self.cpu.mem_write(INBOX + 16, payload.ljust(16, b"\0"))
        outer = self.get(0x02D68838, "B")[0]
        rc = self.call(0x024B8B44, 0x028DF7FC, outer, event)
        after = self.get(STATE)[0]
        self.log.append(
            [hex(event), outer, self.get(0x02D68838, "B")[0], before, after, rc]
        )
        return after

    def event(self, number):
        self.task = 0x4A
        self.call(0x023A62F4, number, HANDLE)

    def handoff(self, direct=False):
        # Supply the upper event loop's already-running standby state.
        # Neither driver mode nor either sensor state machine is reset here.
        self.call(0x02404A5C, 0x0A)
        for addr, v in ((0x02DA4A04, 6), (0x02DA4A06, 1), (0x02DA4A20, 4)):
            self.put(addr, "H", v)
        self.event(0x0A)
        for msg, callback, event in [
            (0x162C, 0x024187CC, 0xA1),
            (0x15D1, 0x024187A4, 0xA0),
        ]:
            (item,) = [x for x in self.out if x[0] == msg]
            assert item[1:3] == (0x4A, 0x50) and struct.unpack_from(
                "<I", item[3], 8
            ) == (callback,)
            self.task = 0x50
            self.call(callback, 0)
            assert (event + 0x1446, 0x50, 0x4A, b"\0") in self.out
            self.event(event)
        stop = self.packet(0x156F)
        assert struct.unpack("<II", stop) == (0x0240404C, 0)
        self.deliver(0x1540)
        assert self.deliver(0x1540) == 5
        assert self.deliver(0x156F, stop, 0x4A) == 10
        assert self.deliver(0x154D) == 10
        assert self.deliver(0x154B) == 0
        assert (0x14A9, 0x4F, 0x4A, b"\0") in self.out
        self.event(0x63)
        next_job = self.packet(0x1556)
        assert struct.unpack("<II", next_job) == (0x02403FD4, 0x101)
        assert self.get(0x01A2F828, "B") == (0,)
        assert self.get(0x0337A4E0, "BB") == (6, 2)
        self.deliver(0x1556, next_job, 0x4A)
        assert self.pin_reads and set(self.pin_reads) == {int(direct) << 9}
        assert self.pin_result == [int(direct)]
        if direct:
            assert 0x024B811C in self.trace and 0x02508A44 not in self.trace
            return
        assert 0x024B8124 in self.trace
        assert not self.bus and not any(len(b) == 255 for b in self.batches)
        self.call(0x024BB6C0)
        assert (0x1557, 0x4F, 0x4F, b"") in self.out
        self.deliver(0x1557)
        assert 0x024BB7E0 in self.trace and 0x02508A44 in self.trace
        self.deliver(0x153F)

    def select(self, record, replace):
        assert self.get(PAIR, "B") == (0x5E,)
        if replace:
            self.put(PAIR, "B", 0xA1)
        try:
            if record:
                self.event(0x60)
            else:
                self.call(0x02404A34)
                self.call(0x023C073C, HANDLE)
                self.call(0x024081F0, 1)
        finally:
            if replace:
                self.put(PAIR, "B", 0x5E)
        assert self.packet(0x156E) == struct.pack("<II", 0x02404024, PACKET)
        selected = self.get(0x01BE1382, "BxHB")
        assert (
            selected
            == self.get(PACKET + 0x4A, "BxHB")
            == self.get(PACKET + 0x72, "BxHB")
        )
        assert self.get(PACKET + 0x18, "B") == selected[:1]
        assert self.get(PACKET + 0xEC, "B") == (int(record),)
        assert self.get(PACKET + 0xF4) == (15,)
        assert self.cells == [
            (PAIR if selected[1] != 1806 else 0x0276890A, selected[0])
        ]
        assert not self.bus and not self.batches
        return selected

    def start(self, record, replace, normal=True, *, a1_record_state=4):
        previous = self.get(DRIVER, "B")[0]
        self.clear()
        mode, scene, column = self.select(record, replace)
        assert column == 0
        assert (mode, scene) == (
            (0x62, 1806)
            if record and not normal
            else (0xA1 if replace else 0x5E, 1786 if record else 1946)
        )
        reinit = self.get(PACKET + 0xFB, "B")[0]
        assert self.deliver(0x156E, self.packet(0x156E), 0x4A) == 1
        assert self.get(STATE + 0x2C, "BxHB") == (mode, scene, column)
        assert self.get(0x03517F47, "B") == (reinit,)
        assert any(x[:3] == (0x1661, 0x4F, 0x52) for x in self.out)
        assert not self.bus and not self.batches
        state = self.deliver(0x154F, src=0x52)
        assert self.get(0x03510458, "BxHB") == (mode, scene, column)
        result = dict(
            menu=self.get(0x01BE0F84, "H")[0],
            scene=scene,
            mode=hex(mode),
            overrode_cell=replace,
            lookup=hex(self.cells[0][0]),
            packet_fb=reinit,
            state=state,
            driver_pair=list(map(hex, self.get(DRIVER, "BB"))),
            trace=list(map(hex, self.trace)),
            batch_counts=list(map(len, self.batches)),
            synthetic_readback=self.feedback,
        )
        if not reinit:
            assert (
                state == 2 and 0x024DA890 in self.trace and 0x024DA910 not in self.trace
            )
            assert not self.bus and not self.batches
            result["fresh_program"] = None
            return result
        # A synthetic A1 movie row can arm the RAW path (3) instead of state 4.
        expected_a1 = a1_record_state if record else 4
        assert state == (expected_a1 if mode == 0xA1 else 3)
        assert self.get(DRIVER, "BB") == (mode, previous)
        assert self.get(0x0337A698, "IHBBII") == (2397, 1, 2, 0, 1001, 24000)
        cursor = iter(self.trace)
        assert all(pc in cursor for pc in START_PATH), list(map(hex, self.trace))
        values, ticks = timing(self.bus)
        pair = window(self.batches)
        assert pair == ((83, 2912) if mode == 0xA1 else (1143, 2208))
        assert values == (
            (3300, 3762, 798, 800) if mode == 0xA1 else (2748, 3228, 930, 932)
        )
        assert ticks == 3003000 and self.call(0x02509B9C) == ticks // 72
        result["fresh_program"] = dict(
            fields_06_09=pair,
            banks=values,
            ticks=ticks,
            period_us=ticks / 72,
            writes=[[hex(a), hex(v)] for a, v in self.bus],
        )
        return result

    def transition(self, direct):
        self.clear()
        previous = self.get(DRIVER, "B")[0]
        self.handoff(direct)
        assert (0x14A6, 0x4F, 0x4A, b"\0") in self.out
        assert self.get(STATE) == (0,) and self.get(0x02D68838, "B") == (4,)
        assert self.get(DRIVER, "B") == (previous if direct else 0x7E,)
        fields = [window([b]) for b in self.batches if len(b) == 255]
        assert not any(6 <= k <= 9 for b in self.batches if len(b) != 255 for k, v in b)
        if direct:
            assert not fields and not self.bus
            period = None
        else:
            assert fields == [(83, 972)] * 2
            assert timing(self.bus) == ((1600, 1804, 798, 800), 1440000)
            assert self.get(0x0337A698, "IHBBII") == (5000, 1, 2, 0, 10, 500)
            period = timing(self.bus)[1] / 72
            assert self.call(0x02509B9C) == period
        return dict(
            bit9=int(direct),
            status_reads=self.pin_reads,
            branch_result=self.pin_result,
            driver=hex(self.get(DRIVER, "B")[0]),
            preset_fields=fields,
            new_period_us=period,
            synthetic_readback=self.feedback,
            batch_counts=list(map(len, self.batches)),
            trace=list(map(hex, self.trace)),
            sent=[hex(x[0]) for x in self.out],
        )

    def display_message(self):
        # Generate a real local message. Host schedules it before/after 0x1540.
        self.task = 0x50
        assert self.call(0x02524C9C) == 0
        msg, src, dst, payload = self.out[-1]
        assert (msg, src, dst, payload) == (0x1630, 0x50, 0x50, b"")
        self.put(0x032C05C8, "HBBII", msg, src, dst, 0, 0)
        for i, value in [(4, 0x028EC3DC), (5, 0x032BD278), (6, 0x032C05C8)]:
            self.cpu.reg_write(R0 + i, value)
        self.cpu.emu_start(0x0250EB10, 0x0250EB00, count=500000)
        assert self.cpu.reg_read(PC) == 0x0250EB00

    def deferred(self, mode, display, after):
        self.clear()
        assert self.get(DISPLAY, "B") == (display,)
        before = self.get(0x02C450FC, "B")[0]
        if after == 0:
            assert before == 0x7E
            self.display_message()
        assert self.deliver(0x1540) == 2
        assert len(self.bus) == 20 and self.trace.count(0x02508CE8) == 2
        first = timing(self.bus[:10])
        assert first == timing(self.bus[10:])
        assert first == (
            (3300, 3762, 798, 800) if mode == 0xA1 else (2748, 3228, 930, 932),
            3003000,
        )
        assert self.get(0x02C450FC, "B") == (mode,)
        if after == 1:
            assert not any(len(b) == 255 for b in self.batches)
            self.display_message()
        assert self.deliver(0x1540) == (4 if mode == 0xA1 else 3)
        assert self.get(0x032A0569, "B") == (2,) and self.get(0x02C450FC, "B") == (
            mode,
        )
        if after == 2:
            assert all(len(b) != 255 for b in self.batches)
            self.display_message()
        assert len(self.bus) == 20
        sends = 3 <= display <= 8
        assert (0x02519C68 in self.trace) == (0x0250B390 in self.trace) == sends
        assert (0x0250F840 in self.trace) == (not sends)
        if sends:
            pair = window(self.batches)
            assert pair == (
                (83, 972)
                if after == 0
                else (83, 2912)
                if mode == 0xA1
                else (1143, 2208)
            )
        else:
            assert not any(6 <= k <= 9 for b in self.batches for k, v in b)
            pair = None
        return dict(
            state=display,
            mode=hex(mode),
            cached_before=hex(before),
            after_1540_count=after,
            fields_06_09=pair,
            timing_commits=2,
            period_us=first[1] / 72,
            handler="0x02519C68" if sends else "0x0250F840",
            batch_counts=list(map(len, self.batches)),
            trace=list(map(hex, self.trace)),
        )


def run(firmware, direct, standby, movie, normal=True, display=0, after=2):
    m = Switch(*firmware, normal)
    m.put(0xFFF41254, "I", int(direct) << 9)
    preview = m.start(False, standby)
    middle = m.transition(direct)
    m.put(DISPLAY, "B", display)
    recording = m.start(True, movie, normal)
    assert recording["packet_fb"] == int(not display)
    result = dict(standby=preview, switch=middle, recording=recording)
    if display:
        result["deferred"] = m.deferred(int(recording["mode"], 16), display, after)
    result.update(messages=m.log, service_calls=m.stubs)
    return result


def replay(firmware):
    m = Switch(*firmware)
    states = []
    for i in range(256):
        m.put(DISPLAY, "B", i)
        if m.call(0x02524C34) == 1:
            states.append(i)
    assert states == list(range(3, 10)) + list(range(11, 18))
    starts = {}
    for direct in (False, True):
        for a, b, name in [
            (False, False, "stock"),
            (True, False, "standby_only"),
            (False, True, "record_only"),
            (True, True, "both"),
            (True, True, "menu341"),
        ]:
            starts[f"bit9_{int(direct)}_{name}"] = run(
                firmware, direct, a, b, name != "menu341"
            )
    deferred = []
    for mode in (False, True):
        for display in states:
            case = run(firmware, False, mode, mode, display=display)
            deferred.append(case["deferred"])
    return dict(
        scope=__doc__,
        message_fields=[
            "event",
            "outer_before",
            "outer_after",
            "inner_before",
            "inner_after",
            "rc",
        ],
        bank_fields=["split", "total", "short", "long"],
        starts=starts,
        deferred_states=states,
        after_two_1540=deferred,
        between_two_1540=[
            run(firmware, False, a, a, display=3, after=1)["deferred"]
            for a in (False, True)
        ],
        before_first_1540=[
            run(firmware, False, a, a, display=3, after=0)["deferred"]
            for a in (False, True)
        ],
        direct_deferred=[run(firmware, True, True, True, display=i) for i in (3, 9)],
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate the replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
