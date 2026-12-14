"""GFX100S 2.13 capture and recording FIFOs linked to a second ISP CPU.

The host supplies RTOS heap space, device replies and scheduling. The 0x14DE
registration session is modeled. Keep the native 0x126E event pointer and
resume selected metadata and conversion fragments. Transfer the worker's
0x158F envelope to the native sender, relocating only the payload pointer.
The queues have no sleeping receiver. No real DMA or camera clock is present.
"""

import struct

import unicorn as uc

from class_layout import make_geometry
from join_mailbox import Mailbox, TASK
from ready_pool import layout, PREFIX, PITCH
from replay_class_map import G3, G4, install_class3, watch_window
from replay_class_split import ROW, install_split3
from replay_class_ldf import SUM_FIELDS
from replay_fault_queue import RECORD, SIZE
from replay_latch_slots import state
from replay_order_raw import EVENT, SLOT
from replay_transition_start import RAM, R0, LR, PC

SEND = 0x012B6C9C
VIDEO = 0x20
MAIL = 0x02D6A730
FP = RAM + 0x45000
TRANSFER = RAM + 0x68000
V_RING = RAM + 0x69000
V_BLOCKS = RAM + 0x6A000


class Capture(Mailbox):
    def __init__(self, fw, mode):
        self.in_video = False
        super().__init__(fw, mode)
        m = self.m
        u = m.cpu
        self.video_posts = []
        self.taken = 0
        self.diags = []
        self.video_init()
        self.visits = watch_window(u, allow_a1=m.model)
        if m.model:
            install_class3(u)
            install_split3(u)
            self.plan = layout(2912, PREFIX)
            self.geom = make_geometry(
                u.mem_read(G4, 0x120),
                u.mem_read(ROW, 58),
                self.plan["scratch_row"],
                stored_rows=2912,
            )
            u.mem_write(G3, self.geom)

        def diag(u, pc, n, data):
            self.diags.append(hex(pc))

        u.hook_add(uc.UC_HOOK_CODE, diag, begin=0x022967BC, end=0x022967BC)
        u.ctl_flush_tb()

    def code(self, u, pc, n, data):
        # The same kernel helper handles both queues. Keep their counters separate.
        if self.in_video and pc in (0x54860, 0x53C64, 0x40D50):
            return
        super().code(u, pc, n, data)

    def video_init(self):
        m = self.m
        u = m.cpu
        alloc = []

        def heap(cpu, pc, n, data):
            size = cpu.reg_read(R0 + 1)
            alloc.append(size)
            m.put(cpu.reg_read(R0 + 2), "I", {192: V_RING, 2880: V_BLOCKS}[size])
            cpu.reg_write(R0, 0)
            cpu.reg_write(PC, cpu.reg_read(LR))

        h = u.hook_add(uc.UC_HOOK_CODE, heap, begin=0x4F568, end=0x4F568)
        u.ctl_flush_tb()
        try:
            self.rx.run(0x0232BFB4, 0x0232BFDC)
        finally:
            u.hook_del(h)
        assert u.reg_read(R0) == 0 and alloc == [192, 2880]
        self.q = m.get(0x5D768 + 4 * (VIDEO - 1))[0]
        self.pool = m.get(0x5DB50 + 4 * (VIDEO - 1))[0]
        assert m.get(self.q, "9I") == (0, 48, V_RING, V_RING, 0, 0, 0, 0, 0)
        assert m.get(self.pool + 8, "6I") == (48, 48, V_BLOCKS, V_BLOCKS, 2880, 56)
        m.call(0x0232C780)
        assert m.get(MAIL + 8) == (MAIL + 16,)
        original = m.native_service
        m.native_service = lambda pc: original(pc) or (
            self.in_video and pc == SEND and u.reg_read(R0) == VIDEO
        )
        u.ctl_flush_tb()

    def depth(self):
        n = len(self.video_posts) - self.taken
        assert self.m.get(self.q + 16, "3I") == (
            len(self.video_posts) % 48,
            self.taken % 48,
            n,
        )
        assert self.m.get(self.pool + 8) == (48 - n,)
        return n

    def forward(self, packet):
        m = self.m
        u = m.cpu
        assert packet[:3] == (0x14DE, TASK, 0x4A) and len(packet[3]) == 8
        i, code = struct.unpack_from("<IB", packet[3])
        assert i < m.count and not code and self.depth() < 48
        ev = EVENT + i * SIZE
        u.ctl_flush_tb()
        self.rx.send(*packet, SEND)
        assert u.reg_read(R0) == VIDEO
        header = m.get(u.reg_read(R0 + 1), "HBBII")
        assert header[:4] == (0x126E, 0x4A, VIDEO, 48)
        assert m.get(header[4]) == (ev,)
        body = bytes(u.mem_read(header[4], 48))
        resume = u.reg_read(LR)
        self.in_video = True
        u.ctl_flush_tb()
        u.emu_start(SEND, resume, count=500000)
        self.in_video = False
        assert u.reg_read(PC) == resume and u.reg_read(R0) == 0
        ptr = m.get(V_RING + 4 * (len(self.video_posts) % 48))[0]
        assert V_BLOCKS + 4 <= ptr < V_BLOCKS + 2880 and (ptr - V_BLOCKS - 4) % 60 == 0
        assert (
            m.get(ptr, "HBBI") == header[:4] and bytes(u.mem_read(ptr + 8, 48)) == body
        )
        self.video_posts.append((i, body))
        m.task = TASK
        base = m.get(ev + 8, "Q")[0]
        pitch, span = m.get(ev + 0x18, "II")
        assert base == m.get(SLOT + i * 64 + 0x18, "Q")[0]
        assert (pitch, span) == (PITCH, PITCH * (2912 if m.model else 2204))
        return dict(
            slot=i,
            event_126e=hex(ev),
            base=hex(base),
            pitch=pitch,
            span=span,
            receiver="queued",
            video_depth=self.depth(),
        )

    def receive(self):
        m = self.m
        u = m.cpu
        assert self.depth()
        i, body = self.video_posts[self.taken]
        ev = EVENT + i * SIZE
        self.in_video = True
        m.task = VIDEO
        assert m.call(0x0232C80C) == 0
        self.in_video = False
        self.taken += 1
        self.depth()
        assert m.get(MAIL, "HBBII") == (0x126E, 0x4A, VIDEO, 48, MAIL + 16)
        assert bytes(u.mem_read(MAIL + 16, 48)) == body
        run = self.rx.run
        run(0x0232DF88, 0x0232E058, r0=RECORD, r1=MAIL, r2=0, sp=RAM + 0x4C000)
        fp = u.reg_read(R0 + 11)
        slot_addr = SLOT + i * 64
        assert m.get(RECORD + 0x7A04) == (i,)
        assert m.get(fp - 0x4C, "Q") == m.get(slot_addr + 24, "Q") == m.get(ev + 8, "Q")
        assert m.get(fp - 0x38) == (PITCH,) and m.get(ev + 0xDD, "B") == (m.mode,)
        evt = m.get(ev + 16, "2H")
        assert evt == ((1456, 1456) if m.model else (1104, 1104))
        m.put(FP + 8, "I", ev + 0xBC)
        m.put(FP - 0x88, "I", 1)
        run(0x02314674, 0x023146F4, r4=RECORD, r11=FP)
        run(0x02314D54, 0x02314D70, r4=RECORD, r11=FP)
        run(0x02314F24, 0x02314F64, r4=RECORD, r6=RECORD + 0x4000, r11=FP)
        meta = m.get(RECORD + 0xE8C, "3I")
        assert meta == ((3, 0xA1, 5) if m.model else (4, 0x5E, 12))
        vals = m.get(RECORD + 0x1B60, "2H")
        assert vals[0] == sum(m.get(ev + d, "h")[0] for d in SUM_FIELDS) & 0xFFFF
        split = [m.call(0x022ACC24, meta[0], k) for k in (0, 1)]
        assert split == ([1456, 1456] if m.model else [1112, 1092])
        m.put(RECORD + 0x8DA, "B", 2)
        self.visits.clear()
        run(0x0232E104, 0x0232E1A0, r4=RECORD, r6=0, r8=1, r11=fp, sp=fp - 0x100)
        assert (m.mode, 30 if m.model else 4) in self.visits
        desc = bytes(u.mem_read(RECORD + 0x38, 48))
        span = bytes(u.mem_read(RECORD + 0x81C, 0x94))
        assert m.get(RECORD + 0x81C, "II") == (
            (3887, 2868) if m.model else (3887, 1860)
        )
        assert state(m, i) == (3, 16, 1)
        self.mark("video_receives", slot=i, event_split=evt, isp_split=split)
        return desc, meta, vals, span, i, split

    def enqueue_return(self, worker):
        # At the worker's BL, transport its header and body, then run the
        # destination kernel's send routine while the worker is suspended.
        m = self.m
        msg, src, dst, n, ptr = worker.get(worker.read("r1"), "HBBII")
        assert (msg, src, dst, n) == (0x158F, 0x26, TASK, 4)
        assert worker.read("r0") == dst
        body = bytes(worker.cpu.mem_read(ptr, n))
        i = struct.unpack("<I", body)[0]
        assert i < m.count
        m.task = src
        m.put(TRANSFER, "HBBII", msg, src, dst, n, TRANSFER + 16)
        m.cpu.mem_write(TRANSFER + 16, body)
        before = len(self.posts)
        assert m.call(SEND, dst, TRANSFER) == 0
        receipt = (msg, src, dst, body)
        assert len(self.posts) == before + 1 and self.posts[-1][:3] == (msg, src, body)
        self.mark("worker_enqueued", slot=i, source=hex(src), slot_state=state(m, i))
        return receipt
