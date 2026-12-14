"""Replay 2.13 in-camera ISP preparation, split submission and scratch use.

Run --dat GXUP0004.DAT. The original ARM workers consume synthetic messages.
Use the 0x5E reference or two controlled full-height A1 descriptors. Intercept
the large workspace initialization request without performing it. Observe
actual CPU writes and compare labeled RAW rows before ISP submission. No
sensor, device pixel transfer or device timing is modeled.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn

from isp_slot_checks import compact, layout
from marker_frames import pattern, write_tagged_frame, PITCH, HEIGHT, ACTIVE_BYTES
from replay_encoder_surfaces import PROFILE, PRIVATE
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import (
    Scaler,
    STOCK,
    FULL,
    UHD,
    TARGET,
    POOL_PITCH,
    inputs,
    send,
)
from replay_worker_returns import CTX, RECV, STACK, STOP

JOB = CTX + 0x7A10
CFG = JOB + 0x2B68
MMIO = 0xFFF82000
WAIT = 0x012B64BC
TOP = 0x022ACC24
EXTRA = 0x93000
REQUEST = 0x92940
IMAGE = PITCH * HEIGHT
SLOTS = (0x60000000, 0x62000000)
STOCK_SLOTS = (0xBAF9C000, 0xBD558000)
STOCK_CAPACITY = 19783680
# Pair the simulated IRQ registration and deregistration. Other calls are
# for clock control, tuning, cache maintenance, tracing and cleanup.
SERVICES = (
    0x011E8BA8,
    0x011E8CA8,
    0x011F7820,
    0x011F79F8,
    0x022AD244,
    0x023120C8,
    0x023120D8,
    0x012B92F0,
    0x022AD3E0,
)
PROBES = (
    0x0229AC08,
    0x022B2CBC,
    0x022B41D0,
    0x022ABB88,
    0x022B8990,
    0x0229B030,
    0x0229B048,
    0x0229AF78,
    0x022B7C8C,
    0x022B7D50,
    0x021EA2C0,
    0x022B6CD0,
    0x022B7E1C,
    0x0229C960,
    TOP,
    WAIT,
)


class Card(Scaler):
    def __init__(
        self,
        segments,
        profile,
        sample,
        move,
        split,
        *,
        window=None,
        slot_bytes=None,
        map_slots=True,
    ):
        self.custom = sample[2] == 0
        self.move, self.split = move, split
        self.window, self.target = (FULL, TARGET) if self.custom else (STOCK, UHD)
        if window is not None:
            self.window = window
        super().__init__(
            segments, profile, sample, self.window, self.target, POOL_PITCH
        )
        # Resume the parameter builder and the profile byte reader omitted
        # from the descriptor-only experiment. Profile extension bytes and
        # unrelated tuning structures are zero-filled controls.
        self.cpu.reg_write(self.reg("FPEXC"), 0x40000000)
        self.cpu.mem_map(0xFFF00000, 0x100000)
        self.cpu.mem_map(PROFILE + len(profile), 0x800000 - len(profile))
        self.cpu.mem_map(0x75000000, 0x200000)
        self.put(CTX + 0x4088, "I", 0x75000000)
        self.put(JOB + 0x2AF8, "I", 0)
        if slot_bytes is not None:
            # Preconfigured outer-frame tests supply their own geometry and allocation.
            if (
                not self.custom
                or move
                or not 0 < slot_bytes <= SLOTS[1] - SLOTS[0]
                or slot_bytes % 4096
            ):
                raise ValueError("Invalid custom slot reservation")
        elif self.custom:
            assert self.get(PRIVATE + 0x88, "II") == (3968, 2340)
            if move:
                self.put(PRIVATE + 0x8C, "I", HEIGHT)
        self.capacity = (
            (IMAGE + (EXTRA if move else 0)) if self.custom else STOCK_CAPACITY
        )
        if slot_bytes is not None:
            self.capacity = slot_bytes
        if map_slots:
            for slot in SLOTS if self.custom else STOCK_SLOTS:
                self.map_slot(slot)
        self.stubs.update(SERVICES)
        for pc in SERVICES + PROBES:
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.device, begin=pc, end=pc)
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_READ, self.status, begin=MMIO, end=MMIO + 0x97
        )
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self.start_write, begin=MMIO, end=MMIO + 0x97
        )

    def map_slot(self, slot):
        self.cpu.mem_map(slot, self.capacity)
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE,
            self.raw_write,
            begin=slot,
            end=slot + self.capacity - 1,
        )

    def metadata(self):
        mode = 0xA1 if self.custom else 0x5E
        event = 0x75100000
        self.put(STACK + 0x408, "I", event + 0xBC)
        self.put(event + 0xDD, "B", mode)
        self.diag = []
        self.call(0x02314F30, 0x02314F64, r4=CTX, r11=STACK + 0x400)
        fields = self.get(CTX + 0xE8C, "3I")
        assert fields == ((0, 0xA1, 5) if self.custom else (4, 0x5E, 12))
        return dict(fields=fields, diagnostics=self.diag.copy())

    def hook(self, cpu, pc, size, data):
        if pc in (0x0229B9BC, 0x0129D2D8):
            return
        if pc == 0x0005AF90 and self.read("r0") & 0xFFFFF000 != 0xFFF7E000:
            return
        if pc == 0x022B7BB4:
            assert self.current_message == 0x129B and self.read("lr") == 0x0229C960
            dst, job = self.get(self.read("sp"), "2I")
            assert job == JOB and self.get(CTX + 0x1B34, "I") == (JOB,)
            self.events.append({"stage": "isp_device"})
            self.log.append(
                dict(
                    stage="ISP_submit_boundary",
                    src=self.desc(self.read("r2")),
                    dst=self.desc(dst),
                )
            )
            return
        if pc == 0x022B7FD8:
            assert self.current_message == 0x129D
            self.late = self.changed()
        return super().hook(cpu, pc, size, data)

    def raw_write(self, cpu, op, address, size, value, data):
        # Host-side marker uploads do not enter Unicorn's guest write hooks.
        assert self.base <= address and address + size <= self.base + self.capacity
        if self.current_message == 0x129A:
            self.low = min(self.low, address)
            self.high = max(self.high, address + size)
            self.writes += 1
        else:
            assert (
                self.current_message == 0x129B
                and self.read("pc") == 0x021D3FF4
                and not self.custom
            )
            self.adjustments += 1

    def changed(self):
        if not self.custom:
            return None
        image = bytes(self.cpu.mem_read(self.base, IMAGE))
        return compact(
            y
            for y in range(HEIGHT)
            if image[y * PITCH : y * PITCH + ACTIVE_BYTES] != pattern(self.number, y)
        )

    def status(self, cpu, op, address, size, value, data):
        if address == MMIO:
            self.put(address, "I", 1)
        if address == MMIO + 0x94:
            self.put(address, "I", 0x111)

    def start_write(self, cpu, op, address, size, value, data):
        if address != MMIO + 4 or value != 1:
            return
        r = self.get(MMIO, "35I")
        self.starts.append(
            dict(
                source=hex(r[3] | ((r[4] & 3) << 32)),
                pitch=r[5],
                y=r[7] >> 16 & 0x3FFF,
                width=r[8] & 0x3FFF,
                height=r[9] >> 16 & 0x3FFF,
                dst=hex(r[28] | ((r[29] & 3) << 32)),
                dst_step=r[32],
            )
        )

    def device(self, cpu, pc, size, data):
        if pc == WAIT:
            cpu.emu_stop()
        elif pc == 0x022B6CD0:
            self.fired += 1
            self.ret(0)
        elif pc in SERVICES:
            if pc == 0x011E8BA8:
                self.irq = self.read("r1")
                assert self.irq == 0x021E922C
            self.ret(0)
        elif pc == 0x0229AC08:
            assert self.current_message == 0x129A and self.read("lr") == 0x0229BAAC
            assert [self.read("r1"), self.read("r2"), self.read("r3")] == [
                4,
                2,
                CTX + 0x38,
            ]
        elif pc == 0x022B2CBC:
            assert self.read("r1") == 2 and self.get(self.read("sp") + 8, "I") == (JOB,)
        elif pc in (0x0229B030, 0x0229B048):
            self.locators.append(self.read("r0"))
        elif pc in (0x022B41D0, 0x022ABB88):
            self.preparation.append(hex(pc))
        elif pc == 0x022B8990:
            fields = self.get(self.read("r0"), "6I")
            assert fields == (self.locators[-1], 0, REQUEST, REQUEST, 1, 0)
            self.request = fields
            self.ret(0)
        elif pc == TOP:
            index = self.read("r1")
            assert self.read("r0") == self.mode_class and index in (0, 1)
            self.height_calls.append((self.read("lr") - 4, index))
            if self.split:
                self.ret(self.split[index])
        elif pc == 0x0229AF78:
            assert self.read("r0") == 0
            self.cfg = dict(
                kind=self.get(CFG, "B")[0],
                split=self.get(CFG + 0xA2, "B")[0],
                flags=[self.get(CFG + i, "B")[0] for i in (0x51, 0x5B)],
                advance=self.get(JOB + 0x2C48, "H")[0],
            )
        elif pc in (0x022B7C8C, 0x022B7D50):
            assert self.read("r0") == 0
        elif pc == 0x021EA2C0:
            submitted = self.read("r0")
            assert self.get(submitted, "Q") == (self.source,)
            self.before = self.changed()
        elif pc == 0x022B7E1C:
            self.advance_done = True
        elif pc == 0x0229C960:
            assert self.read("r0") == 1
            self.returned = True

    def call(self, addr, end=STOP, **regs):
        for key, value in dict(sp=STACK, lr=STOP, **regs).items():
            self.cpu.reg_write(self.reg(key), value)
        self.cpu.emu_start(addr, end, count=2_500_000)
        if self.read("pc") == WAIT:
            assert self.read("r0") == 0x30 and self.current_message == 0x129B
            context = self.cpu.context_save()
            for n in range(2):
                self.cpu.reg_write(self.reg("sp"), STACK - 0x6000)
                self.cpu.reg_write(self.reg("lr"), STOP)
                self.cpu.emu_start(self.irq, STOP, count=250_000)
                assert self.read("pc") == STOP and self.fired == n
            self.cpu.context_restore(context)
            self.put(self.read("r1"), "I", 0x10)
            self.ret(0)
            self.cpu.emu_start(self.read("pc"), end, count=500_000)
        assert self.read("pc") in (RECV, end), hex(self.read("pc"))

    def audit(self, sample, index):
        slot = index if self.custom else 4 * index
        region = (SLOTS if self.custom else STOCK_SLOTS)[index]
        return self.audit_slot(sample[0], index + 1, slot, region, region)

    def audit_slot(self, descriptor, number, slot, cpu_base, physical):
        self.number = number
        self.source, device_base = struct.unpack_from("<QQ", descriptor, 8)
        self.base = cpu_base
        assert device_base == physical
        pitch, active, rows = struct.unpack_from("<3I", descriptor, 28)
        self.writes = self.fired = self.adjustments = 0
        self.low, self.high = self.base + self.capacity, 0
        self.before = self.late = self.request = None
        self.advance_done = self.returned = False
        self.cfg, self.preparation, self.locators, self.starts, self.height_calls = (
            {},
            [],
            [],
            [],
            [],
        )
        self.checks.clear()
        if self.custom:
            assert self.source == self.base == SLOTS[slot] and (
                pitch,
                active,
                rows,
            ) == (PITCH, ACTIVE_BYTES, HEIGHT)
            write_tagged_frame(self.cpu, self.base, PITCH, self.number)
            assert self.changed() == []
        else:
            assert self.source - physical == 66 * pitch + 128
        cold = self.get(CTX + 0x5760, "I") == (0,)
        meta = self.metadata()
        frame = self.frame(descriptor, slot)
        assert self.fired == 1 and self.advance_done and self.returned
        assert self.get(CTX + 0x5760, "I") == (JOB,)
        assert self.preparation == ["0x22b41d0" if cold else "0x22abb88"]
        assert (self.request is not None) == cold
        assert self.before == self.late
        assert self.cfg == dict(kind=4, split=1, flags=[1, 0], advance=0), self.cfg
        expected = self.split or ((0, 0) if self.custom else (1112, 1092))
        assert [(s["y"], s["height"]) for s in self.starts] == [
            (0, expected[0]),
            (expected[0], expected[1]),
        ]
        assert self.height_calls[-4:] == [
            (0x022B31E8, 0),
            (0x022B31F8, 1),
            (0x022B3458, 0),
            (0x022B3468, 1),
        ]
        assert all(
            s["source"] == hex(self.source)
            and s["pitch"] == pitch
            and s["width"] == 3888
            for s in self.starts
        )
        scale = frame["devices"][2]
        assert all(
            s["dst"] == scale["src"]["address"]
            and s["dst_step"] == 2 * scale["src"]["pitch"]
            for s in self.starts
        )
        assert scale["src_window"] == list(self.window) and scale["src"]["rows"] == rows
        assert self.checks[-1] == (HEIGHT if self.custom else 2192, rows)
        assert scale["scale_step_q12_xy"] == (
            [5521, 5522] if self.custom else [4125, 4126]
        )
        assert frame["returned"] == slot
        origin = self.locators[0]
        anchor = HEIGHT if self.move else 2340
        assert self.locators == [origin, (physical + pitch * anchor) & 0xFFFFFFFF], (
            self.locators,
            hex(origin),
            hex(physical),
        )
        assert origin == self.base + pitch * anchor
        area = layout(
            origin - self.base,
            REQUEST,
            self.capacity,
            self.source - physical,
            rows,
            pitch,
        )
        assert self.writes > 0 and origin <= self.low < self.high <= origin + REQUEST
        if self.custom:
            assert self.before == (
                []
                if self.move
                else ([[2347, 2415]] if cold else [[2347, 2348], [2381, 2382]])
            ), self.before
            assert area["fits"] == self.move and not self.adjustments
        else:
            assert area["fits"] and self.adjustments == 81
        return frame, dict(
            frame=self.number,
            slot=slot,
            meta=meta,
            preparation=self.preparation[0],
            allocation=hex(self.base),
            raw=hex(self.source),
            scratch=hex(origin),
            layout=area,
            initializer_skipped=list(self.request) if self.request else None,
            cpu_workspace_writes=self.writes,
            cpu_workspace_bounds=[hex(self.low), hex(self.high)],
            raw_adjustment_stores=self.adjustments,
            changed_active_rows_before_isp=self.before,
            changed_active_rows_at_scaler=self.late,
            software_diagnostics=frame["diagnostics"],
            configuration=self.cfg,
            starts=self.starts,
            scaler_address=scale["src"]["address"],
            compare_y=self.checks[-1],
            yc=frame["encoder_surface"]["address"],
            returned_slot=frame["returned"],
        )


def replay(segments, profile):
    stock = inputs(segments, profile, True)
    legacy = inputs(segments, profile, False)
    reserved = inputs(segments, profile, False, extra_slot_bytes=EXTRA)
    assert legacy == reserved
    halves = (1456, 1456)
    result = {}
    for name, pair, move, split in (
        ("stock_5E", stock, False, None),
        ("A1_inherited_workspace", legacy, False, None),
        ("A1_split_only", legacy, False, halves),
        ("A1_workspace_only", reserved, True, None),
        ("A1_workspace_and_split", reserved, True, halves),
    ):
        run = Card(segments, profile, pair[0], move, split)
        frames, rows = zip(*(run.audit(sample, i) for i, sample in enumerate(pair)))
        assert [row["preparation"] for row in rows] == ["0x22b41d0", "0x22abb88"]
        result[name] = dict(
            control_split=split, window=run.window, target=run.target, frames=rows
        )
        if name in ("stock_5E", "A1_workspace_and_split"):
            packets = [
                send(segments, profile, frames, c, run.target, POOL_PITCH)
                for c in ("AVC", "HEVC")
            ]
            assert packets[0] == packets[1]
            result[name]["both_codecs"] = packets[0]
        del run
        gc.collect()
    return dict(scope=__doc__, extra_reserved_bytes=EXTRA, cases=result)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
