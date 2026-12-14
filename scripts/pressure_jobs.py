"""Run the 2.13 movie job list, native pool allocator and front-end workers."""

import unicorn as uc
from replay_transition_start import R0, PC, LR
from replay_order_raw import EVENT
from replay_fault_queue import SIZE
from replay_isp_card import SERVICES
from ready_pool import PITCH
from ispjoin_wait import COUNTER

JOBS = 0x78C06000
OWNER = 0x74000000
TEMPLATE = OWNER + 0x20000
META = OWNER + 0x31000
POOL = 0x02D88A6C
FRAMES = 0x02FDB750
WORKER = 0x02338674
AUX = {
    0x012B6834,
    0x012B6884,
    0x012B7254,
    0x023120D8,
    0x023120C8,
    0x023221C8,
    0x025B52B8,
    0x022B8990,
    *SERVICES,
} - {0x011F7820}


class Jobs:
    # Use Dispatch's original mailbox, replacing its fixture job with the
    # allocator from the same image. Supply a RAM template and service returns.
    def install_jobs(self):
        m = self.m
        u = m.cpu
        self.jobs = []
        self.diagnostics = []
        self.starts = []
        self.allocations = []
        u.mem_map(OWNER, 0x50000)
        u.mem_map(0x78B06000, 0x2000)
        u.mem_map(JOBS, 60 * 65536)
        u.mem_map(0x75000000, 0x200000)
        m.put(0x02F8CC8C, "I", OWNER)
        m.put(OWNER + 0x16430, "I", TEMPLATE)
        m.put(FRAMES, "2I", 0xFFFFFFFF, 0xFFFFFFFF)
        for off, b in (
            (0x8CC, 0x2C),
            (0x8D9, 8),
            (0x8E2, 1),
            (0xD46, 8),
            (0x8DA, 2),
            (0xCC8, 1),
            (0xCDA, 1),
            (0xE10, 1),
        ):
            m.put(TEMPLATE + off, "B", b)
        m.put(TEMPLATE + 0x4088, "I", 0x75000000)
        assert m.get(0x02FECD64, "B") == (3,)
        for pc in AUX | {
            0x02313D20,
            0x023146F4,
            0x02314D70,
            0x02314F64,
            0x02311548,
            0x0232DF88,
            0x02294CDC,
            0x021EA2C0,
            0x021E922C,
        }:
            u.hook_add(uc.UC_HOOK_CODE, self.job_code, begin=pc, end=pc)
        u.ctl_flush_tb()
        m.call(0x02293FDC)
        assert [self.usage(t) for t in (0, 0x1B, 0x1C)] == [(0, 60), (0, 8), (0, 22)]

    def usage(self, t):
        m = self.m
        p = m.get(POOL + t * 4)[0]
        held, total = m.get(p + 12, "2I")
        assert held == sum(m.cpu.mem_read(p + 20, total))
        return held, total

    def job_code(self, u, pc, n, data):
        m = self.m
        rd = u.reg_read
        if pc in AUX or pc == 0x02311548:
            if pc == 0x02311548:
                self.diagnostics.append(
                    (
                        hex(rd(LR) - 4),
                        bytes(u.mem_read(rd(R0), 56))
                        .split(b"\0")[0]
                        .decode(errors="replace"),
                    )
                )
            u.reg_write(R0, 0)
            u.reg_write(PC, rd(LR))
        elif pc == 0x0232DF88:
            assert rd(LR) == 0x023327BC and rd(R0 + 2) == 1
            self.ctx = rd(R0)
            self.ev = m.get(rd(R0 + 1) + 16)[0]
            assert self.ev == EVENT + (len(self.jobs) % m.count) * SIZE
        elif pc == 0x02313D20:
            assert rd(LR) == 0x0232E0F8 and rd(R0) == self.ctx
            # Same three metadata fragments as Capture.receive. Omit other
            # tuning, then rejoin the original descriptor builder and epilogue.
            self.before_metadata = u.context_save()
            m.put(META + 8, "I", self.ev + 0xBC)
            m.put(META - 0x88, "I", 1)
            u.reg_write(R0 + 11, META)
            u.reg_write(PC, 0x02314674)
        elif pc == 0x023146F4:
            u.reg_write(PC, 0x02314D54)
        elif pc == 0x02314D70:
            u.reg_write(R0 + 6, self.ctx + 0x4000)
            u.reg_write(PC, 0x02314F24)
        elif pc == 0x02314F64:
            u.context_restore(self.before_metadata)
            u.reg_write(PC, 0x0232E104)
        elif pc == 0x02294CDC:
            self.allocations.append((hex(rd(LR) - 4), rd(R0), rd(R0 + 1)))
        elif pc == 0x021EA2C0:
            self.submitted = m.get(rd(R0), "Q")[0]
        elif pc == 0x021E922C:
            assert len(self.starts) in (1, 2) and m.get(COUNTER) == (
                len(self.starts) - 1,
            )

    def prepare(self):
        # Keep the PC on the original entry in the Dispatch instruction hook.
        assert self.m.cpu.reg_read(PC) == 0x0233250C

    def prepared(self, ctx):
        m = self.m
        index = len(self.jobs)
        assert ctx == self.ctx == JOBS + index * 65536
        assert m.get(ctx + 0xC8E8) == (index + 1,)
        assert m.get(ctx + 0xC954) == ((ctx - 65536) if index else 0,)
        assert m.get(ctx + 0x7A04) == (index % m.count,)
        assert m.get(ctx + 0xE8C, "3I") == ((3, 0xA1, 5) if m.model else (4, 0x5E, 12))
        addr = m.get(self.ev + 8, "Q")[0]
        assert m.get(ctx + 0x40, "Q") == (addr + (32 if m.model else 0),)
        assert m.get(ctx + 0x54, "3I") == (PITCH, 7774, 2912 if m.model else 2208)
        self.jobs.append(ctx)
