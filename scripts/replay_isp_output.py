"""GFX100S 2.13 ISP output to card resizer, including both start requests.

Runs the ARM wrappers on pool descriptors. The missing tuning stage in SurfaceRun
is replaced by a minimal mode 4 job with suboperation 2, +51 set and +5B clear.
Power, tuning, IRQ/RTOS service and successful device completion are controlled.
The A1 recorder inputs, full crop and 2880x2160 target are synthetic. Offset 1 and
1456-line halves are explicit probes. No DMA writes, contents or time are modeled.
"""

import argparse
import json
from pathlib import Path
import unicorn

from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import inputs, Scaler, STOCK, UHD, FULL, TARGET, POOL_PITCH
from replay_worker_returns import CTX, ORIGIN

IRQ = ORIGIN + 0x37000
CONFIG = IRQ + 4
STUB = IRQ + 8
SAFE_SP = ORIGIN + 0x3F000
ISP = 0xFFF82000
RES = 0xFFF7E000


class Probe(Scaler):
    def __init__(self, *args, halves, offset):
        self.halves = halves
        self.offset = offset
        super().__init__(*args)
        self.cpu.mem_map(0xFFF00000, 0x100000)
        self.cpu.mem_write(IRQ, bytes.fromhex("1eff2fe1") * 3)
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self.mmio, begin=0xFFF00000, end=0xFFFFFFFF
        )
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_READ, self.status, begin=0xFFF00000, end=0xFFFFFFFF
        )
        # Model both registration and removal, as well as power/tuning calls.
        self.zero = {
            0x011F7820,
            0x011F79F8,
            0x022AD244,
            0x023120C8,
            0x012B92F0,
            0x011E8BA8,
            0x011E8DE4,
            0x022B6CD0,
            0x023120D8,
            0x022AD3E0,
            0x011E8D2C,
            0x011E8CA8,
        }
        for pc in [
            IRQ,
            CONFIG,
            STUB,
            0x022B7FFC,
            0x022B80C8,
            0x012B64BC,
            *self.zero,
            0x022ACC24,
            0x021EA2C0,
            0x022B7C8C,
            0x022B7D50,
            0x0229CB68,
            0x0229CB84,
            0x022B382C,
            0x022B7E00,
            0x022B7E18,
        ]:
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.hook, begin=pc, end=pc)

    def status(self, cpu, access, a, size, v, data):
        if a == ISP:
            self.put(a, "I", 1)
        if a == ISP + 0x94:
            self.put(a, "I", 0x111)

    def mmio(self, cpu, access, a, size, v, data):
        if ISP <= a < ISP + 0x98 or RES <= a < RES + 0x120:
            self.writes.append((self.read("lr") - 4, a, v))
            if a in (ISP + 4, RES + 4) and v == 1:
                self.launches.append(self.writes)
                self.writes = []

    def jump(self, **regs):
        for k, v in regs.items():
            self.cpu.reg_write(self.reg(k), v)

    def hook(self, cpu, pc, size, data):
        if pc == 0x0005AF90:
            return
        if pc == 0x022B7BB4:
            if self.active:
                return
            self.active = True
            self.dst, self.job = self.get(self.read("sp"), "2I")
            self.out0 = self.desc(self.dst)
            self.ctx = cpu.context_save()
            assert self.read("lr") == 0x0229C960 and self.job == CTX + 0x7A10
            self.initial()
            return
        if pc == STUB:
            return self.resume()
        # Resume the same wrapper after two driver callbacks. Simulated 0x10
        # permits the native close and +2C48 adjustment to run.
        if pc == 0x012B64BC:
            self.wait = cpu.context_save()
            assert self.read("r0") == 0x30
            return self.jump(pc=0x021E922C, lr=IRQ, sp=SAFE_SP)
        if pc == IRQ:
            self.irqs += 1
            assert (self.irqs, self.signals, len(self.launches)) in (
                (1, 0, 2),
                (2, 1, 2),
            )
            if self.signals == 0 and self.irqs < 2:
                return self.jump(pc=0x021E922C, lr=IRQ, sp=SAFE_SP)
            cpu.context_restore(self.wait)
            self.put(self.read("r1"), "I", 0x10)
            return self.ret(0)
        if pc == 0x022B382C:
            assert self.get(self.read("r11") - 0x98, "I") == (self.out0["pitch"],)
            self.path.append(pc)
            return
        # The adjustment is after device processing. Neither ISP start is
        # reissued when the resizer address changes.
        if pc == 0x022B7E00:
            assert (
                self.read("r3") == 2 * self.out0["pitch"]
                and self.read("r1") == self.offset
            )
            self.path.append(pc)
            return
        if pc == 0x022B7E18:
            self.adjusted = self.read("r6") | (self.read("r7") << 32)
            self.path.append(pc)
            return
        if pc == 0x0229CB68:
            self.copied = self.get(self.read("r5") + 0x24, "I")[0]
            self.path.append(pc)
            return
        if pc == 0x0229CB84:
            assert self.read("r6") == self.copied and self.read("r5") == self.dst
            self.path.append(pc)
            return
        if pc == 0x022B7FD8:
            self.src = self.desc(self.read("r2"))
            self.win = self.get(self.read("r2") + 0x30, "4I")
            self.target = self.desc(self.read("r3"))
            self.rs_job = self.get(self.read("sp"), "I")[0]
            return
        if pc == 0x022B7FFC:
            # Bypass channel reservation, replay configuration and submission.
            self.put(0x018BE8CC, "B", 4)
            self.conf = cpu.context_save()
            return self.jump(pc=0x012902AC, r0=self.rs_job, lr=CONFIG, sp=SAFE_SP)
        if pc == CONFIG:
            assert self.read("r0") == 0
            cpu.context_restore(self.conf)
            return self.jump(pc=0x022B8080)
        if pc == 0x022B80C8:
            assert self.read("r0") == 0
            return self.jump(r4=1, pc=0x022B81A4)
        if pc in self.zero:
            if pc == 0x022B6CD0:
                self.signals += 1
            return self.ret(0)
        if pc == 0x022ACC24:
            if self.halves:
                assert self.mode_class == 0 and self.read("r1") in (0, 1)
                return self.ret(1456)
            return
        if pc in (0x021EA2C0, 0x022B7C8C, 0x022B7D50):
            if pc == 0x021EA2C0:
                self.sub = self.get(self.read("r0"), "6Q")
            else:
                assert self.read("r0") == 0
            return
        return super().hook(cpu, pc, size, data)

    def initial(self):
        # Inject the two minimal optional records at the native job offsets,
        # preserving CTX+0x7888 and the original producer's pending call frame.
        job = self.job
        self.cfg = job + 0x2B68
        self.put(job + 0xC, "I", job + 0x4E)
        self.put(job + 0x38, "I", job + 0x584)
        self.put(job + 0x4E, "B", 1)
        self.put(job + 0x584, "B", 1)
        self.put(SAFE_SP, "5I", CTX + 0x7888, job + 0xE18, job, job + 0xD10, self.cfg)
        self.idx = 0
        return self.jump(
            pc=0x022B2CBC, lr=STUB, sp=SAFE_SP, r0=CTX, r1=2, r2=CTX + 0x38, r3=0
        )

    def resume(self):
        self.idx += 1
        job = self.job
        if self.idx == 1:
            assert self.get(self.cfg + 0x51, "B") == (1,)
            return self.jump(pc=0x022ACCC4, lr=STUB, sp=SAFE_SP, r0=job)
        if self.idx == 2:
            return self.jump(
                pc=0x021E951C,
                lr=STUB,
                sp=SAFE_SP,
                r0=self.cfg,
                r1=job + 0x2C14,
                r2=job,
                r3=job + 0xD10,
            )
        assert self.idx == 3 and self.read("r0") == 0
        assert [self.get(self.cfg + i, "B")[0] for i in (0, 0x51, 0x5B, 0xA2)] == [
            4,
            1,
            0,
            1,
        ]
        assert self.get(self.cfg + 0x27, "BH") == (3, 36864)
        assert self.get(job + 0x2C48, "H") == (0,)
        if self.offset:
            self.put(job + 0x2C48, "H", self.offset)
        self.put(job + 11000, "I", job + 0xE18)
        self.cpu.context_restore(self.ctx)
        return self.jump(pc=0x022B7BB4)

    def check(self, sample, index):
        self.irqs = self.signals = 0
        self.launches = []
        self.writes = []
        self.path = []
        self.active = False
        self.checks.clear()
        stock = self.mode_class == 4
        slot = (0, 4)[index] if stock else index
        z = self.frame(sample[0], slot)
        assert self.path == [0x022B382C, 0x022B7E00, 0x022B7E18, 0x0229CB68, 0x0229CB84]
        errors = 0 if stock or self.halves else 4
        assert z["diagnostics"] == [["0x22accb8", "recfGetTopHeight()"]] * errors
        assert len(self.launches) == 3
        first, second, rs = self.launches
        assert [s[-1] for s in self.launches] == [
            (0x021EAF94, ISP + 4, 1),
            (0x021EB320, ISP + 4, 1),
            (0x011FCD20, RES + 4, 1),
        ]
        values = {addr: val for _, addr, val in first}
        raw, dst = int(z["source"]["address"], 16), int(self.out0["address"], 16)
        assert (
            dst == int(self.out0["allocation"], 16) == (0x2E6C5000, 0x3302D000)[index]
        )
        assert self.sub[:5] == (raw, 0, 0, dst, 0)
        assert self.out0["span"] == self.out0["pitch"] * self.out0["rows"] == 76972032
        assert (
            self.out0["pitch"] == 18432
            and self.out0["row_bytes"] == 13824
            and self.out0["rows"] == 4176
        )
        assert int(self.out0["flags"], 16) & 0x80802 == 0x80802
        assert (0x021EAED0, ISP + 0x70, dst & 0xFFFFFFFF) in first
        assert (0x021EAC98, ISP + 0x80, 36864) in first
        assert values[ISP + 0x70] | (values[ISP + 0x74] << 32) == dst
        assert values[ISP + 0x6C] == 3 and values[ISP + 0x84] == 0x18006C
        assert not any(ISP + 0x6C <= a <= ISP + 0x84 for _, a, _ in second)
        parts = []
        for writes in (first, second):
            values.update({a: v for _, a, v in writes})
            assert values[ISP + 0xC] | (values[ISP + 0x10] << 32) == raw
            assert values[ISP + 0x14] == z["source"]["pitch"]
            y = values[ISP + 0x1C] >> 16
            height = values[ISP + 0x24] >> 16
            assert values[ISP + 0x54] >> 16 == y
            assert all(values[ISP + i] >> 16 == height for i in (0x18, 0x50, 0x5C))
            parts.append((y, height))
        assert parts == (
            [(0, 1112), (1112, 1092)]
            if stock
            else [(0, 1456), (1456, 1456)]
            if self.halves
            else [(0, 0), (0, 0)]
        )
        resize = {a: v for _, a, v in rs}
        stride = values[ISP + 0x80]
        assert (0x011FD46C, RES + 0xD0, stride) in rs
        assert resize[RES + 0xE4] == self.target["pitch"] * 2 == 22016
        assert (
            self.adjusted == dst + self.offset * stride == int(self.src["address"], 16)
        )
        assert resize[RES + 0xC0] << 32 | resize[RES + 0xC4] == self.adjusted
        assert resize[RES + 0xD4] << 32 | resize[RES + 0xD8] == int(
            self.target["address"], 16
        )
        assert self.src["pitch"] == 18432 and self.src["row_bytes"] == 7776
        assert (
            self.src["rows"]
            == self.copied
            == z["source"]["rows"]
            == (2208 if stock else 2912)
        )
        assert (
            self.src["span"] == self.out0["span"]
            and self.src["allocation"] == self.out0["allocation"]
        )
        assert (
            self.offset * stride + self.copied * self.src["pitch"] <= self.out0["span"]
        )
        assert self.win == (STOCK if stock else FULL)
        assert self.checks == (
            [(3878, 3888), (2192, 2208)] if stock else [(3882, 3888), (2912, 2912)]
        )
        # The range check consumes origins in half-pixel units. Keep intersection
        # arithmetic separate from any claim about the actual pixel order.
        top = self.win[1] // 2
        bottom = top + self.win[3]
        assert self.checks[-1] == (bottom, self.copied)
        overlap = [max(0, min(bottom, y + h) - max(top, y)) for y, h in parts]
        assert overlap == (
            [1096, 1080] if stock else [1456, 1456] if self.halves else [0, 0]
        )
        return dict(
            slot=slot,
            raw=hex(raw),
            isp_output=hex(dst),
            isp_register_pairs_y_height=parts,
            second_rewrites_output_address=False,
            register_stride=stride,
            pitch=self.src["pitch"],
            pool_rows=self.out0["rows"],
            pool_row_bytes=self.out0["row_bytes"],
            pool_span=self.out0["span"],
            resizer_row_bytes=self.src["row_bytes"],
            resizer_bound_check=self.checks.copy(),
            offset_2c48=self.offset,
            resizer_source=hex(self.adjusted),
            resizer_rows=self.copied,
            window_half_origin_and_size=self.win,
            nominal_rows_in_resizer=[top, bottom - 1],
            common_origin_intersections=overlap if not self.offset else None,
            resizer_target=self.target["address"],
            class_diagnostic_count=errors,
        )


def compare(segments, profile, samples, stock, halves, offset):
    model = Probe(
        segments,
        profile,
        samples[0],
        STOCK if stock else FULL,
        UHD if stock else TARGET,
        POOL_PITCH,
        halves=halves,
        offset=offset,
    )
    return [model.check(s, i) for i, s in enumerate(samples)]


def replay(segments, profile):
    stock = inputs(segments, profile, True)
    full = inputs(segments, profile, False)
    results = {}
    for label, samples, is_stock, halves in (
        ("stock_5E", stock, True, False),
        ("A1_class0", full, False, False),
        ("A1_forced_halves", full, False, True),
    ):
        base = compare(segments, profile, samples, is_stock, halves, 0)
        results[label] = base
        if label != "A1_class0":
            shifted = compare(segments, profile, samples, is_stock, halves, 1)
            for a, b in zip(base, shifted):
                assert (
                    a["isp_output"] == b["isp_output"]
                    and int(b["resizer_source"], 16) - int(a["resizer_source"], 16)
                    == 36864
                )
            results[label + "_offset1"] = shifted
    return dict(scope=__doc__, cases=results)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    args = cli.parse_args()
    if not __debug__:
        cli.error("Run without -O to enable assertions.")
    print(json.dumps(replay(*read_segments_and_profile(args.dat)), indent=2))


if __name__ == "__main__":
    main()
