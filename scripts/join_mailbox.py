"""Native imgdc FIFO and lock execution for GFX100S 2.13 warm-start replays.

Supply three heap areas, task identity, IRQ depth, device snapshots and execution
order on one emulated CPU. The imgdc receiver runs only with messages queued
and no sleeping waiter. Other mailboxes remain host-delivered. No time, DMA,
sensor readout, scheduler or physical interrupt eligibility is modeled.
"""

import struct
import unicorn as uc
from unicorn.arm_const import UC_ARM_REG_CPSR as CPSR

from replay_fault_queue import Receiver, RECORD
from replay_latch_slots import request, state
from replay_latch_window import launch, STATUS
from replay_order_raw import B
from replay_transition_start import INBOX, LR, PC, RAM, R0, STATE

LOCK = 0x01BFFFAC
QUEUE = 0x0007D938
POOL = 0x0005F8D8
TCB = 0x6D92C
RING = RAM + 0x60400
BLOCKS = RAM + 0x61000
TASK = 0x4F
LOOP = 0x024B7258
END = 0x024B727C
MASK = B + 0x5F4
IRQ_DEPTH = 0x0005BA98
NATIVE_LOCKS = {0x01328EE4, 0x01328F1C, 0x012B8F14, 0x012B8F60}
VECTORS = {0x61: 0x011E83CC, 0x64: 0x011E8390, 0x66: 0x011E8368, 0x6A: 0x011E8318}


class Mailbox:
    """After two RAW requests, follow postings and consume the actual pool blocks."""

    def __init__(self, fw, mode):
        m = self.m = launch(fw, mode)
        assert m.tick() == 3
        u = m.cpu
        u.mem_map(RAM + 0x60000, 0x10000)
        u.mem_map(0x1000, 0x1000)  # Virtual GIC notification page (CBAR zero).
        m.call(0x59518)
        assert m.get(0x85250) == (TCB,)
        self.initialize()
        self.slots = [request(m, i) for i in range(2)]
        assert m.get(TCB + 0x2C) == m.get(TCB + 0x3C) == (3,)
        assert all(m.get(0x5C13C + 8 * i) == (v,) for i, v in VECTORS.items())
        self.rx = Receiver(m)
        self.rx.run(0x024B71FC, 0x024B7214)
        assert m.get(INBOX + 8) == (INBOX + 16,)
        m.task = TASK
        u.reg_write(CPSR, u.reg_read(CPSR) & ~0x80)
        m.native_service = lambda pc: pc in NATIVE_LOCKS or (
            pc == 0x012B6C9C and u.reg_read(R0) == TASK
        )
        assert m.get(STATE) == (5,) and m.get(0x02D68838, "B") == (14,)
        assert m.get(0x01CA925C) == (0,)
        m.call(0x012B68F0, 0x012C824C)
        self.trace = []
        self.posts = []
        self.consumed = []
        self.recorder = []
        self.lock_trace = []
        self.aux = []
        self.selected = []
        self.mask_writes = []
        self.returns = []
        self.pool_moves = []
        for pc in (
            0x024D3620,
            0x024D36CC,
            0x024D38DC,
            0x024D03E0,
            0x024D3908,
            0x024D8528,
            0x00054860,
            0x00053C64,
            0x00040D50,
            0x024D36E8,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.code, begin=pc, end=pc)
        u.hook_add(uc.UC_HOOK_MEM_READ, self.supply, begin=0xFFF7000C, end=0xFFF7000C)
        u.hook_add(uc.UC_HOOK_MEM_WRITE, self.write_mask, begin=MASK, end=MASK)
        u.ctl_flush_tb()

    def initialize(self):
        m = self.m
        u = m.cpu
        areas = []

        def heap(cpu, pc, n, data):
            size = cpu.reg_read(R0 + 1)
            areas.append(size)
            m.put(
                cpu.reg_read(R0 + 2),
                "I",
                {192: RING, 12096: BLOCKS, 8192: RAM + 0x65000}[size],
            )
            cpu.reg_write(R0, 0)
            cpu.reg_write(PC, cpu.reg_read(LR))

        h = u.hook_add(uc.UC_HOOK_CODE, heap, begin=0x4F568, end=0x4F568)
        u.ctl_flush_tb()
        try:
            assert m.call(0x024B87C8) == 0
        finally:
            u.hook_del(h)
        assert areas == [192, 12096, 8192]
        assert m.get(TCB + 0x2C) == m.get(TCB + 0x3C) == (5,)
        assert m.get(TCB + 0x98)[0] & 15 == 13
        assert m.get(TCB + 0xCC, "I5s") == (TASK, b"imgdc") and m.get(TCB + 0xE4) == (
            0x024B71F4,
        )
        assert m.get(0x5D8A0) == (QUEUE,) and m.get(0x5DC88) == (POOL,)
        assert m.get(QUEUE, "9I") == (0, 48, RING, RING, 0, 0, 0, 0, 0)
        assert m.get(POOL + 8, "6I") == (48, 48, BLOCKS, BLOCKS, 12096, 248)
        assert m.get(0x019D73BC) == (248,)

    def supply(self, u, op, addr, n, value, data):
        self.m.put(addr, "I", self.aux.pop(0))

    def write_mask(self, u, op, addr, n, value, data):
        self.mask_writes.append((hex(u.reg_read(PC)), value))

    def code(self, u, pc, n, data):
        m = self.m
        if pc == 0x024D8528:
            self.selected.append(u.reg_read(R0))
        elif pc == 0x024D36E8:
            self.returns.append(u.reg_read(R0))
        elif pc == 0x00054860:
            ptr = u.reg_read(R0 + 7)
            assert BLOCKS + 4 <= ptr < BLOCKS + 12096 and (ptr - BLOCKS - 4) % 252 == 0
            assert m.get(ptr - 4) == (POOL,)
            msg, src, dst, size = m.get(ptr, "HBBI")
            assert dst == TASK and size <= 240
            self.posts.append((msg, src, bytes(u.mem_read(ptr + 8, size)), ptr))
        elif pc == 0x00053C64:
            self.pool_moves.append("take")
            assert u.reg_read(R0 + 3) == RING
            assert m.get(RING + u.reg_read(R0 + 2) * 4) == (
                self.posts[len(self.consumed)][3],
            )
        elif pc == 0x00040D50:
            self.pool_moves.append("free")
            assert u.reg_read(R0 + 4) == self.posts[len(self.consumed)][3]
        else:
            lock, _, valid = m.get(LOCK, "IIB")
            masked = (u.reg_read(CPSR) >> 7) & 1
            held = int(pc not in (0x024D36CC, 0x024D3908))
            assert (lock, valid, masked) == (held, held, held), (
                hex(pc),
                lock,
                valid,
                masked,
            )
            self.lock_trace.append((hex(pc), lock, masked))

    def pending(self):
        return self.m.get(QUEUE + 24)[0]

    def mark(self, op, **detail):
        m = self.m
        n = self.pending()
        assert n == len(self.posts) - len(self.consumed)
        assert m.get(POOL + 8) == (48 - n,)
        assert m.get(QUEUE + 16, "II") == (
            len(self.posts) % 48,
            len(self.consumed) % 48,
        )
        self.trace.append(
            dict(
                op=op,
                depth=n,
                mask=m.get(MASK, "B")[0],
                slots=[state(m, i) for i in range(3)],
                **detail,
            )
        )

    def irq(self, number, status=None):
        m = self.m
        u = m.cpu
        assert number in VECTORS and not u.reg_read(CPSR) & 0x80
        assert m.get(LOCK) == (0,)
        if number == 0x61:
            m.put(STATUS, "I", status)
        if number == 0x6A:
            self.aux = [1, 0]
        before = len(self.posts)
        m.task = TASK
        # Supply ISR context for the kernel's nonblocking allocate/post branch.
        assert m.get(IRQ_DEPTH) == (0,)
        m.put(IRQ_DEPTH, "I", 1)
        self.rx.run(0x4C54C, RAM, r0=number, sp=RAM + 0x5F000)
        m.put(IRQ_DEPTH, "I", 0)
        assert u.reg_read(R0) == 1 and not self.aux
        self.mark(
            "irq",
            vector=hex(number),
            status=status,
            emitted=[hex(p[0]) for p in self.posts[before:]],
        )

    def forward(self, packet):
        return self.rx.accept(packet, limit=self.m.count)

    def take(self, cut=None, second=4):
        m = self.m
        u = m.cpu
        assert self.pending()
        msg, src, body, ptr = self.posts[len(self.consumed)]
        before = len(m.out)
        start = len(self.selected)
        write = len(self.mask_writes)
        m.task = TASK
        self.rx.run(LOOP, cut or END, r4=INBOX - 8, r5=0x02D68838, r6=INBOX)
        point = None
        if cut:
            # Interrupt only at an unmasked instruction with lock 8 free.
            assert msg == 0x1549 and m.get(INBOX, "H") == (msg,)
            assert self.pending() == 0 and m.get(POOL + 8) == (48,)
            point = dict(pc=hex(cut), owner=state(m, 0)[1], depth=self.pending())
            self.consumed.append(msg)
            saved = u.context_save()
            self.irq(0x61, second)
            u.context_restore(saved)
            u.emu_start(cut, END, count=500000)
            assert u.reg_read(PC) == END
        else:
            self.consumed.append(msg)
        assert m.get(INBOX, "HBBII") == (msg, src, TASK, len(body), INBOX + 16)
        assert bytes(u.mem_read(INBOX + 16, len(body))) == body
        assert m.get(STATE) == (5,)
        picked = self.selected[start:]
        assert len(picked) == int(msg == 0x1549)
        detail = dict(message=hex(msg), block=hex(ptr), writes=self.mask_writes[write:])
        if picked:
            detail.update(
                primary=hex(struct.unpack_from("<Q", body)[0]), picked=picked[0]
            )
        if msg == 0x158F:
            detail["released_slot"] = struct.unpack("<I", body)[0]
            assert self.returns[-1] == detail["released_slot"]
        if point:
            detail["interruption"] = point
        for packet in m.out[before:]:
            if packet[0] == 0x14B4:
                assert packet[1:3] == (TASK, 0x4A) and len(packet[3]) == 2
                detail["side_14b4"] = packet[3].hex()
            if packet[0] == 0x14DE:
                event = self.forward(packet)
                self.recorder.append(event)
                detail["forwarded"] = event
        self.mark("consume", **detail)
        return msg

    def drain(self):
        while self.pending():
            self.take()

    def release(self):
        # Host schedules the recorder's release fragment after descriptor intake.
        self.m.task = 0x20
        self.rx.run(0x023392AC, 0x023392B8, r9=RECORD)
        assert self.posts[-1][0] == 0x158F
        slot = self.m.get(RECORD + 0x7A04)[0]
        assert self.posts[-1][2] == struct.pack("<I", slot)
        self.mark("release", slot=slot)
        assert self.take() == 0x158F and self.returns[-1] == slot

    def result(self):
        assert not self.pending() and self.consumed == [p[0] for p in self.posts]
        assert self.m.get(POOL + 8) == (48,)
        assert self.pool_moves == ["take", "free"] * len(self.posts)
        return dict(
            mode=hex(self.m.mode),
            trace=self.trace,
            lock=self.lock_trace,
            posted=[hex(p[0]) for p in self.posts],
            pool_blocks_returned=len(self.consumed),
            messages=list(map(hex, self.consumed)),
            selected=self.selected,
            forwarded=[r["slot"] for r in self.recorder],
            returned=self.returns,
        )
