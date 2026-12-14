"""Run the GFX100S 2.13 class-4 worker on a ten-slot 0x5E capture.

Supply the real receiver's descriptor and selected metadata, synthetic row
markers, and a previous-job snapshot so the worker can release its previous
intermediate. Card normally supplies two device interrupts and a successful
wake. The caller can mix in a separate event replay. No physical
row delivery, device reads or elapsed time are inferred.
"""

import struct

import unicorn as uc

from outer_rows import marker_words
from ready_pool import PITCH, PREFIX, STARTS
from replay_class_card import PREVIOUS
from replay_class_map import G4
from replay_encoder_pool import RELEASE
from replay_isp_card import Card, CTX, MMIO, STOCK_CAPACITY
from replay_worker_returns import SEND


class StockWorker(Card):
    def __init__(self, segments, profile):
        offset = G4 - 0x01F28000
        geometry = bytes(segments[0x01F28000][offset : offset + 0x120])
        assert struct.unpack_from("<I", geometry) == (4,)
        super().__init__(
            segments, profile, (None, geometry, 4), False, None, map_slots=False
        )
        self.frames = []
        self.cpu.mem_map(PREVIOUS, 0x10000)
        self.cpu.hook_add(
            uc.UC_HOOK_CODE, self.irq_entry, begin=0x021E922C, end=0x021E922C
        )

    def irq_entry(self, cpu, pc, size, data):
        assert self.current_message == 0x129B and self.irq == pc
        self.order.append("irq")

    def start_write(self, cpu, op, address, size, value, data):
        super().start_write(cpu, op, address, size, value, data)
        if address == MMIO + 4 and value == 1:
            self.starts[-1]["x"] = self.get(MMIO + 0x1C, "I")[0] & 0x3FFF
            self.order.append("start")

    def device(self, cpu, pc, size, data):
        if pc == 0x022B6CD0:
            self.order.append("signal")
        elif pc == 0x0229C960:
            self.order.append("isp_return")
        super().device(cpu, pc, size, data)

    def hook(self, cpu, pc, size, data):
        if pc == RELEASE:
            p = self.read("r0")
            if self.get(p + 2, "B") == (0x1B,):
                assert p == PREVIOUS + 0x7880 and self.read("lr") == 0x023393C0
                addr = self.get(p + 16, "Q")[0]
                assert hex(addr) == self.frames[-1]["devices"][2]["src"]["address"]
                self.previous.append(hex(addr))
                return
        if pc == SEND:
            msg = self.get(self.read("r1"), "H")[0]
            if msg == 0x158F:
                self.order.append("release")
        super().hook(cpu, pc, size, data)

    def raw_write(self, cpu, op, address, size, value, data):
        if self.current_message == 0x129B:
            assert size == 2
            y, offset = divmod(address - self.base - PREFIX, PITCH)
            assert not offset % 2
            self.adjusted.add((y, offset // 2))
        super().raw_write(cpu, op, address, size, value, data)

    def dispatch(self, msg):
        replies = super().dispatch(msg)
        self.receipts.extend(r for r in replies if r[0] == 0x158F)
        return replies

    def step(self, desc, meta, values, span_meta, slot, split):
        number = len(self.frames) + 1
        assert slot == (number - 1) % 10
        assert tuple(meta) == (4, 0x5E, 12) and tuple(split) == (1112, 1092)
        assert len(span_meta) == 0x8B0 - 0x81C
        assert struct.unpack_from("<4I", span_meta, 0x830 - 0x81C) == (
            3868,
            2176,
            3868,
            2175,
        )
        region, base, src, bus, span, pitch, active, rows, flags, _ = struct.unpack(
            "<IIQQ6I", desc
        )
        assert (
            region == 1 + slot % 2
            and bus == STARTS[slot % 2] + slot // 2 * STOCK_CAPACITY
        )
        assert base == (bus if region == 1 else 0xD3000000 + bus - STARTS[1])
        assert src == bus + PREFIX
        assert (span, pitch, active, rows, flags) == (
            2208 * PITCH,
            PITCH,
            7774,
            2208,
            0x20001,
        )
        if number <= 10:
            self.map_slot(base)
        if self.frames:
            self.cpu.mem_write(PREVIOUS, bytes(self.cpu.mem_read(CTX, 0xC960)))
            self.put(CTX + 0xC954, "I", PREVIOUS)
        self.cpu.mem_write(CTX + 0x81C, span_meta)
        self.put(CTX + 0xE8C, "3I", *meta)
        self.put(CTX + 0x1B60, "2H", *values)
        self.receipts = []
        self.previous = []
        self.order = []
        self.adjusted = set()
        bottom = sum(split) - 1
        # The worker adjusts a 9 by 9 block at the upper left before submission.
        # Keep the marker just beyond those stores, on a full sample boundary.
        column = 10
        tags = base + PREFIX + 2 * column
        for y in range(bottom + 1):
            self.put(tags + y * PITCH, "2H", *marker_words(number, y, column))
        frame, job = self.audit_slot(desc, number, slot, base, bus)
        self.frames.append(frame)
        assert len(self.receipts) == 1 and len(self.previous) == int(number > 1)
        assert self.adjusted == {(y, x) for y in range(9) for x in range(9)}
        assert all(
            self.get(tags + y * PITCH, "2H") == marker_words(number, y, column)
            for y in range(bottom + 1)
        )
        tag = self.get(tags + bottom * PITCH, "2H")
        assert self.order == [
            "start",
            "irq",
            "start",
            "irq",
            "signal",
            "isp_return",
            "release",
        ], self.order
        job.update(
            bottom_start=hex(src + bottom * PITCH),
            bottom_tag=hex(tag[0]),
            marker_column=column,
            bottom_tag_words=list(map(hex, tag)),
            row_headers_checked=bottom + 1,
            crop=frame["devices"][2]["src_window"],
            target=self.target,
            worker_diagnostics=frame["diagnostics"],
            previous_returned=self.previous,
            worker_order=self.order,
        )
        return self.receipts[0], job
