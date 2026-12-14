"""GFX100S 2.13 IIFP address probes at the other caller, 0x022F6410.

Reuse the modeled recorder context through task 0x21. Enter 0x022F6334 on
that context directly, with a host wrapper, scheduler service result, optional
resource 0x1B/9 descriptor, worker identity and synthetic IRQ. Separately
resume two diagnostic selection fragments with the cms export bit enabled.
Stop at the export helper before file I/O. These fragments are not a normal
movie sequence. No hardware writes to either image or DMA timing are modeled.
"""

import argparse
import gc
import json
import struct
from pathlib import Path

import unicorn as uc

from replay_pressure_jobs import Stream, IIFP, R0, SP, LR, PC, SLEEP, LOOP, OWNER
from replay_ispjoin_loop import capture
from replay_movie_events import read_segments_and_profile

HANDLE = OWNER + 0x200
RESOURCE = OWNER + 0x300
TOP = OWNER + 0x38000
EXPORT = 0x022A5E20
CFG = 0x02A20718
RAW = 0xBB0200A0
OUT = 0x1100000A0


def references(segments):
    """Scan aligned A32 direct branches only, without following indirect calls."""
    calls = {0x022AE54C: [], 0x022B3880: [], 0x021E2F5C: [], 0x021E3448: []}
    for base, image in segments.items():
        for i, (word,) in enumerate(struct.iter_unpack("<I", image)):
            if (word >> 25) & 7 != 5 or word >> 28 == 15:
                continue
            pc = base + i * 4
            target = pc + 8 + 4 * ((word & 0x7FFFFF) - (word & 0x800000))
            if target in calls:
                calls[target].append(pc)
    assert calls == {
        0x022AE54C: [0x022F6410, 0x02338AF4],
        0x022B3880: [0x022F63B0, 0x022F70A4, 0x023047F0],
        0x021E2F5C: [0x022B7640],
        0x021E3448: [0x021E2EE0],
    }
    return {hex(k): list(map(hex, v)) for k, v in calls.items()}


class Pairs(Stream):
    def __init__(self, fw, mode):
        super().__init__(fw, mode)
        self.pulse.fire()
        capture(self)
        self.context = self.video_step()
        self.worker(0x21)
        m = self.m
        self.writes = []
        self.resources = []
        self.exports = []
        self.result = None
        self.profile = m.get(0x018C3CF0)[0]
        for key in (0xC4, 0xC9):
            assert m.call(0x0129D25C, key) == key
        assert m.call(0x0129D568, 0xC9) == 0
        m.put(HANDLE, "I", self.context)
        u = m.cpu
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.port, begin=IIFP + 0x10, end=IIFP + 0x1F)
        for pc in (
            0x022F4A5C,
            0x022F3E00,
            0x022F4350,
            0x022F6414,
            0x022A5FE0,
            0x023127EC,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.route_control, begin=pc, end=pc)
        u.ctl_flush_tb()

    def observe(self, u, pc, n, data):
        if pc == 0x022AE54C:
            assert u.reg_read(LR) == 0x022F6414
            assert u.reg_read(R0) == self.context
            assert u.reg_read(R0 + 1) == self.context + 0x38
            assert u.reg_read(R0 + 2) == self.context + 0x98
            return
        super().observe(u, pc, n, data)

    def route_control(self, u, pc, n, data):
        if pc == 0x022F6414:
            self.result = u.reg_read(R0)
            # Stop Stream.wakeup at its standard endpoint after IIFP returns.
            u.reg_write(PC, LOOP)
            return
        if pc == 0x022A5FE0:
            assert u.reg_read(R0 + 1) == 5
            self.exports.append(u.reg_read(R0 + 2) - self.context)
            return
        if pc in (0x022F3E00, 0x022F4350):
            assert u.reg_read(R0) == HANDLE
            assert (u.reg_read(R0 + 1), u.reg_read(R0 + 2)) == (0x1B, 9)
            self.resources.append(pc)
        # Supply scheduling, resource and export name services only.
        u.reg_write(R0, RESOURCE if pc == 0x022F4350 else 0)
        u.reg_write(PC, u.reg_read(LR))

    def port(self, u, op, addr, size, value, data):
        assert size == 4
        self.writes.append((hex(u.reg_read(LR) - 4), hex(addr), hex(value)))

    def command(self, u, op, addr, size, value, data):
        if u.reg_read(LR) != 0x021E3B24:
            return
        m = self.m
        assert m.get(CFG + 0x20, "Q") == m.get(0x029545E0 + 0x20, "Q") == (self.out,)
        assert m.get(0x02A2FE20, "Q") == (self.src,)
        assert m.get(IIFP + 0x10, "QQ") == (self.out, self.src)
        assert m.get(CFG, "B") == (2 + int(self.separate),)
        assert value == 0x83700321 + 16 * int(self.separate)
        self.commands.append(hex(value))

    def fragment(self, begin, end):
        u = self.m.cpu
        u.reg_write(SP, TOP)
        u.reg_write(R0, HANDLE)
        u.reg_write(R0 + 4, HANDLE)
        u.reg_write(R0 + 8, self.context + 0x38)
        u.emu_start(begin, end, count=500000)
        assert u.reg_read(PC) == end

    def export(self):
        m = self.m
        u = m.cpu
        # Enable the type-5 diagnostic only for these independent fragments.
        m.put(self.profile + 0xC4, "B", m.get(self.profile + 0xC4, "B")[0] | 4)
        assert m.get(0x02736F28 + 5 * 12, "IB4s") == (0xC4, 2, b"cms\x00")
        records = []
        for pc in (0x022F70A4, 0x023047F0):
            self.fragment(pc, EXPORT)
            assert u.reg_read(R0 + 1) == 5 and u.reg_read(LR) == 0x022A6090
            addr = u.reg_read(R0 + 2) | (u.reg_read(R0 + 3) << 32)
            size = m.get(u.reg_read(SP))[0]
            assert addr == self.out and size == 8192 * 2912
            records.append(
                dict(
                    entry=hex(pc),
                    descriptor_offset=hex(self.exports[-1]),
                    cms=hex(addr),
                    declared_bytes=size,
                )
            )
        assert self.exports == [0x98 if self.separate else 0x38] * 2
        return records

    def probe(self, separate, src, out):
        m = self.m
        u = m.cpu
        c = self.context
        self.src = src
        self.out = out
        self.separate = separate
        m.put(self.profile + 0xC9, "B", 8 * int(separate))
        self.in_video = True
        m.task = 0x22
        if not m.model:
            assert m.get(c + 0x40, "Q") == (0xBB020080,)
            self.fragment(0x022F6334, 0x022F6424)
            assert not (self.writes or self.commands or self.resources)
            return dict(mode="0x5e", bit3=separate, skip="0x22f6424")
        assert m.get(c + 0x40, "Q") == (RAW,)
        m.put(c + 0x40, "Q", src)
        initial = bytes(u.mem_read(c + 0x38, 48))
        if separate:
            u.mem_write(RESOURCE, bytes([0x1B]) + bytes(47))
            m.put(RESOURCE + 8, "Q", out)
        self.fragment(0x022F6334, SLEEP)
        assert self.resources == ([0x022F3E00, 0x022F4350] if separate else [])
        assert len(self.commands) == 1
        assert self.writes == [
            (hex(pc), hex(IIFP + off), hex(val))
            for pc, off, val in (
                (0x021E348C, 0x10, out & 0xFFFFFFFF),
                (0x021E349C, 0x14, out >> 32),
                (0x021E3B00, 0x18, src & 0xFFFFFFFF),
                (0x021E3B10, 0x1C, src >> 32),
            )
        ]
        assert self.waiter(0x22) == self.tcb(0x22) + 0x124 and u.reg_read(LR) == 0x54EEC
        self.saved[0x22] = (u.context_save(), self.word, c)
        m.put(0x5BB0C, "I", 0)
        m.put(0x5BB10, "I", 0)
        m.put(0x5B5EC, "II", 0, 1)
        self.wakeup(0x22)
        assert self.result == 1
        assert bytes(u.mem_read(c + 0x38, 48)) == initial
        expected = bytearray(initial)
        if separate:
            expected[0] = 0x1B
            struct.pack_into("<Q", expected, 8, out)
        assert u.mem_read(c + 0x98, 48) == expected
        self.in_video = True
        return dict(
            mode="0xa1",
            bit3=separate,
            source=hex(src),
            provided_resource=hex(out) if separate else None,
            descriptor_98_address=hex(m.get(c + 0xA0, "Q")[0]),
            writes=self.writes,
            command=self.commands[0],
            result=self.result,
            exports=self.export(),
        )


def replay(fw):
    cases = []
    # In each distinct-address control, change just one low or high word.
    for mode, separate, src, out in (
        (0x5E, False, None, None),
        (0x5E, True, None, None),
        (0xA1, False, RAW, RAW),
        (0xA1, True, RAW, OUT),
        (0xA1, True, RAW + 0x2000, OUT),
        (0xA1, True, RAW + (1 << 32), OUT),
        (0xA1, True, RAW, OUT + 0x2000),
        (0xA1, True, RAW, OUT - (1 << 32)),
    ):
        cases.append(Pairs(fw, mode).probe(separate, src, out))
        gc.collect()
    return dict(scope=__doc__, direct_a32=references(fw[0]), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
