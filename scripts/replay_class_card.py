"""Follow six GFX100S 2.13 A1 movie slots into the ISP and back to 0x158F.

Two Unicorn contexts exchange the actual 48-byte input descriptors and return
envelopes. Preserve the ten-region source budget, old prefix and the observed
CPU/device addresses while repartitioning to six slots. Model A1 as class 3,
allow row 30, supply private geometry and output size, and derive heights via
the emulated row reader. All changes are confined to the replay. The optical
parameters are controls. RTOS, device completion and RAW contents are supplied;
no hardware pixel transfers, encoder output or timing are measured.
"""

import argparse
import gc
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn

from class_layout import make_geometry, inspect_descriptor, coverage, ldf_control
from outer_rows import tagged, compare_view, HEIGHT, OUTER, RAW_X, marker_words, VIEW_X
from ready_pool import layout, PREFIX, PITCH, WORK
from replay_class_map import install_class3, watch_window, G3, G4, A1
from replay_class_split import install_split3, ROW
from replay_class_ldf import TABLE, SUM_FIELDS
from replay_encoder_surfaces import PRIVATE, PROFILE
from replay_isp_card import Card, JOB, CTX, MMIO, WAIT
from replay_encoder_pool import RELEASE
from replay_isp_workspace_reuse import FIELDS
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import TARGET, POOL_PITCH, send
from replay_outer_card import WINDOW
from replay_ready_movie import CTX as RECEIVER, FP, trial


PREVIOUS = 0x76000000


class PoolWait(Exception):
    """Reached the allocator's wait call with no free intermediate buffer."""


class MovieCard(Card):
    def __init__(self, segments, profile, geom, plan, corrected, link):
        # Supply the target/window through the standard custom setup only.
        # All worker calls to 0x02295D1C then use the actual class-3 lookup.
        super().__init__(
            segments,
            profile,
            (None, geom, 0),
            False,
            None,
            window=WINDOW,
            slot_bytes=plan["slot_bytes"],
            map_slots=False,
        )
        self.plan = plan
        self.mode_class = 3
        self.corrected = corrected
        self.frames = []
        self.regions = []
        self.geometry = bytes(self.cpu.mem_read(PRIVATE, 0x120))
        self.cpu.mem_write(G3, self.geometry)
        install_class3(self.cpu)
        install_split3(self.cpu)
        self.put(A1 + 2, "BxH", 3, 0xA046)
        self.table = bytes(profile)
        self.link = link
        self.cpu.mem_map(PREVIOUS, 0x10000)
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self.mmio, begin=MMIO, end=MMIO + 0x1FFF
        )
        self.cpu.hook_add(
            unicorn.UC_HOOK_CODE, self.geom_read, begin=0x02295D1C, end=0x02295D1C
        )
        for pc in (0x022B2044, 0x022B2098, 0x0229A5F0):
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.ratio, begin=pc, end=pc)

    def ratio(self, cpu, pc, n, data):
        assert pc != 0x0229A5F0, "Unexpected independent format conversion"
        if pc == 0x022B2044:
            self.tuning.append(
                [self.get(CTX + 0x87C, "I")[0], self.read("r0"), self.read("r5")]
            )
        else:
            self.tuning[-1].append(self.read("r2"))

    def pool(self, kind):
        p = self.get(0x02D88A6C + kind * 4, "I")[0]
        cursor, held, total = self.get(p + 8, "3I")
        flags = bytes(self.cpu.mem_read(p + 0x14, total))
        assert sum(flags) == held
        return dict(
            held=held, total=total, used=[i + 1 for i, b in enumerate(flags) if b]
        )

    def hook(self, cpu, pc, n, data):
        if pc == RELEASE:
            p = self.read("r0")
            if self.get(p + 2, "B") == (0x1B,):
                assert p == PREVIOUS + 0x7880 and self.read("lr") == 0x023393C0
                addr = self.get(p + 16, "Q")[0]
                assert hex(addr) == self.frames[-1]["devices"][2]["src"]["address"]
                self.released.append(hex(addr))
                return  # let the ARM release run
        super().hook(cpu, pc, n, data)

    def device(self, cpu, pc, n, data):
        if pc == WAIT and self.read("lr") == 0x02294E48:
            assert self.current_message == 0x129A
            assert self.read("r0") == 0x10 and self.read("r4") == 0x1B
            raise PoolWait
        super().device(cpu, pc, n, data)

    def geom_read(self, cpu, pc, n, data):
        self.lookups.append(self.read("r0"))

    def dispatch(self, msg):
        replies = super().dispatch(msg)
        for m in replies:
            if m[0] == 0x158F:
                self.receipts.append(m)
        return replies

    def mmio(self, cpu, op, address, n, value, data):
        self.writes_mmio.append((address, n, value))

    def start_write(self, cpu, op, address, n, value, data):
        before = len(self.starts)
        super().start_write(cpu, op, address, n, value, data)
        if before != len(self.starts):
            self.starts[-1]["x"] = self.get(MMIO + 0x1C, "I")[0] & 0x3FFF
            self.ptrs.append([self.get(r, "I")[0] for r in FIELDS])

    def changed(self):
        raw = self.cpu.mem_read(self.base + PREFIX, self.plan["rows"] * PITCH)
        assert sha256(raw).digest() == self.digest
        return compare_view(
            raw,
            self.number,
            (self.plan["rows"] - HEIGHT) * PITCH + 2 * RAW_X,
            WINDOW,
            pitch=PITCH,
        )

    def expected_yc(self):
        return self.number

    def step(self, desc, meta, values, span_meta, slot, split):
        base, physical, source, scratch = inspect_descriptor(desc, self.plan, slot)
        assert slot == len(self.frames) % self.plan["count"]
        if len(self.frames) < self.plan["count"]:
            for other in self.regions:
                assert abs(base - other) >= self.capacity
            self.map_slot(base)
            self.regions.append(base)
        else:
            assert base == self.regions[slot]
        self.base = base
        self.source = source
        self.number = len(self.frames) + 1
        self.writes = self.fired = self.adjustments = 0
        self.low, self.high = base + self.capacity, 0
        self.before = self.late = self.request = None
        self.advance_done = self.returned = False
        self.cfg, self.preparation, self.locators, self.starts, self.height_calls = (
            {},
            [],
            [],
            [],
            [],
        )
        self.lookups, self.ptrs, self.receipts, self.writes_mmio = [], [], [], []
        self.released = []
        self.tuning = []
        if self.link and self.frames:
            # Mirror just the previous job lifetime. The RTOS is not running.
            self.cpu.mem_write(PREVIOUS, bytes(self.cpu.mem_read(CTX, 0xC960)))
            self.put(CTX + 0xC954, "I", PREVIOUS)
        self.checks.clear()
        raw = tagged(self.number, self.plan["rows"], pitch=PITCH)
        self.digest = sha256(raw).digest()
        self.cpu.mem_write(base + PREFIX, raw)
        self.cpu.mem_write(CTX + 0x81C, span_meta)
        self.put(CTX + 0xE8C, "3I", *meta)
        self.put(CTX + 0x1B60, "2H", *values)
        if self.corrected and self.number == 1:
            # Class 3 shares LDF group zero with class 1. Restrict this control
            # to an A1-only emulator and never write the source profile.
            self.put(PROFILE + TABLE + 2, "8H", *ldf_control(self.table, split))
        f = self.frame(desc, slot)
        self.frames.append(f)
        intermediate = self.pool(0x1B)
        yc = self.pool(0x1C)
        assert intermediate["total"] == 8 and intermediate["held"] == (
            1 if self.link else self.number
        )
        assert len(self.released) == int(self.link and self.number > 1)
        assert yc["held"] == self.expected_yc() and yc["total"] == 22
        assert len(self.receipts) == 1 and f["returned"] == slot
        assert self.before == self.late == []
        assert self.source == source and self.split is None
        assert self.fired == 1 and self.returned and self.writes > 0
        assert self.preparation == ["0x22abb88" if self.number > 1 else "0x22b41d0"]
        assert self.lookups and set(self.lookups) == {3}, self.lookups
        assert self.locators == [base + scratch, (physical + scratch) & 0xFFFFFFFF]
        assert (
            base + scratch
            <= self.low
            < self.high
            <= base + scratch + WORK
            <= base + self.capacity
        )
        last = coverage(self.starts, source)
        assert [s["height"] for s in self.starts] == split
        tag, tag2 = self.get(base + last - physical, "2H")
        assert (tag, tag2) == marker_words(self.number, OUTER - 1, VIEW_X)
        scale = f["devices"][2]
        assert scale["src_window"] == list(WINDOW)
        assert all(s["dst"] == scale["src"]["address"] for s in self.starts)
        assert (scale["dst"]["row_bytes"], scale["dst"]["rows"]) == (5760, 2160)
        assert self.get(JOB + 0x10, "I")[0] == JOB + 0x5EC
        words = self.get(JOB + 0x5EC + 12, "8H")
        xy = self.get(JOB + 0x5EC + 2, "4H")
        assert xy == (975, 727, 2918, 2183)
        assert words == (
            ldf_control(self.table, split)
            if self.corrected
            else struct.unpack_from("<8H", self.table, TABLE + 2)
        )
        mmio = {a: v for a, n, v in self.writes_mmio if n == 4}
        assert (
            mmio[MMIO + 12] == source & 0xFFFFFFFF
            and mmio[MMIO + 16] & 3 == source >> 32
        )
        params = [mmio[0xFFF83034 + i * 4] for i in range(4)]
        assert params == [(hi << 16) | lo for hi, lo in zip(words[::2], words[1::2])]
        ldf_addr = [mmio[0xFFF83044 + i * 4] for i in range(4)]
        assert ldf_addr == [self.regions[0] + scratch + i * 0x2D00 for i in range(4)]
        assert f["diagnostics"] == []
        assert self.tuning == [[2911, 2160, 5520, 5]]
        assert len(self.height_calls) == (7 if self.number == 1 else 4)
        # Check only the visible 32-bit fields of parameter addresses.
        for start in self.ptrs:
            for j, value in enumerate(start):
                origin = (self.regions[0] if j < 2 else physical) + scratch
                assert (value - origin) & 0xFFFFFFFF < WORK
        return self.receipts[0], dict(
            frame=self.number,
            intermediate=intermediate,
            yc_held=yc["held"],
            previous_returned=self.released,
            cpu_base=hex(base),
            cpu_scratch=hex(base + scratch),
            bus_scratch=hex(physical + scratch),
            geometry_reads=len(self.lookups),
            height_call_count=len(self.height_calls),
            starts=self.starts,
            raw_match=HEIGHT,
            tuning=self.tuning,
            ldf_addresses=list(map(hex, ldf_addr)),
            ldf_registers=list(map(hex, params)),
            bottom_start=hex(last),
            bottom_tag=hex(tag),
            ldf_xy=xy,
            ldf_fields=words,
            pointer_low32=[[hex(x) for x in pair] for pair in self.ptrs],
            crop=scale["src_window"],
            target=TARGET,
            worker_diagnostics=f["diagnostics"],
        )


class Bridge:
    """Consume the recorder event before the producer reclaims its slot."""

    worker_type = MovieCard

    def __init__(self, segments, profile, plan, corrected, link):
        self.link = link
        self.segments, self.profile, self.plan, self.corrected = (
            segments,
            profile,
            plan,
            corrected,
        )

    def install(self, cpu):
        cpu.mem_map(0x0399B000, 4096)
        install_class3(cpu)
        install_split3(cpu)
        self.visits = watch_window(cpu, allow_a1=True)
        geom = make_geometry(
            cpu.mem_read(G4, 0x120), cpu.mem_read(ROW, 58), self.plan["scratch_row"]
        )
        self.worker = self.worker_type(
            self.segments, self.profile, geom, self.plan, self.corrected, self.link
        )
        cpu.mem_write(G3, self.worker.geometry)
        self.diag = []

        def diagnostic(uc, addr, size, data):
            self.diag.append(hex(addr))

        cpu.hook_add(unicorn.UC_HOOK_CODE, diagnostic, begin=0x022967BC, end=0x022967BC)

    def process(self, u, run, put, get, ev, fp, result):
        # Recover the skipped metadata pieces, then resume the receiver with
        # its original stack frame. Preserve the event and both address forms.
        put(FP + 8, "I", ev + 0xBC)
        put(FP - 0x88, "I", 1)
        run(0x02314674, 0x023146F4, R4=RECEIVER, R11=FP)
        run(0x02314D54, 0x02314D70, R4=RECEIVER, R11=FP)
        run(0x02314F24, 0x02314F64, R4=RECEIVER, R6=RECEIVER + 0x4000, R11=FP)
        meta = get(RECEIVER + 0xE8C, "3I")
        assert meta == (3, 0xA1, 5) and result["mode_class"] == 3
        parts = [get(ev + i, "h")[0] for i in SUM_FIELDS]
        vals = get(RECEIVER + 0x1B60, "2H")
        assert vals[0] == sum(parts) & 0xFFFF
        put(RECEIVER + 0x8DA, "B", 2)
        self.visits.clear()
        run(0x0232E104, 0x0232E1A0, R4=RECEIVER, R6=0, R8=1, R11=fp, SP=fp - 0x100)
        assert (0xA1, 30) in self.visits
        assert result["isp"] == list(result["split"])
        desc = bytes(u.mem_read(RECEIVER + 0x38, 48))
        assert get(RECEIVER + 0x7A04, "I") == (result["slot"],)
        span_meta = bytes(u.mem_read(RECEIVER + 0x81C, 0x8B0 - 0x81C))
        assert get(RECEIVER + 0x81C, "2I") == (3887, 2868)
        assert get(RECEIVER + 0x830, "4I") == (3882, 2912, 3882, 2183)
        result.update(
            class_fields=meta,
            ldf_inputs=parts,
            ldf_sum=vals[0],
            window=get(RECEIVER + 0x81C, "2I"),
            sizes=get(RECEIVER + 0x830, "4I"),
        )
        receipt, job = self.worker.step(
            desc, meta, vals, span_meta, result["slot"], result["isp"]
        )
        result["job"] = job
        return receipt


def exercise(segments, profile, corrected, link=True):
    plan = layout(OUTER, PREFIX)
    bridge = Bridge(segments, profile, plan, corrected, link)
    try:
        output = trial(
            segments,
            profile,
            0xA1,
            kind=3,
            nibble=6,
            plane=(0, 16, 28, 3968, 0, 0, OUTER, 3882),
            proposal=plan,
            cycle=True,
            limit_events=True,
            consumer=bridge,
            rotations=2,
        )
    except PoolWait:
        m = bridge.worker
        assert not link and len(m.frames) == 8 and m.pool(0x1B)["held"] == 8
        return dict(
            waiting_frame=m.number,
            caller="0x02294e44",
            held=m.pool(0x1B),
            returned=[f["returned"] for f in m.frames],
        )
    assert link
    assert len(output["events"]) == 12
    assert len(bridge.diag) == 12
    assert all(e["returned"] == "0x158f" for e in output["events"])
    for a, b in zip(output["events"][:6], output["events"][6:]):
        assert a["address"] == b["address"] and a["slot"] == b["slot"]
        assert a["tag"] != b["tag"] and a["job"]["bottom_tag"] != b["job"]["bottom_tag"]
        assert a["job"]["bottom_start"] == b["job"]["bottom_start"]
    frames = bridge.worker.frames
    packets = [
        send(segments, profile, frames[:2], c, TARGET, POOL_PITCH)
        for c in ("AVC", "HEVC")
    ]
    assert packets[0] == packets[1]
    output.update(
        first_pair=packets[0],
        corrected_fields_control=corrected,
        index_diagnostic_calls=len(bridge.diag),
    )
    return output


def replay(segments, profile):
    cases = {}
    for key, adjust in [("original_group0", False), ("dimension_control", True)]:
        cases[key] = exercise(segments, profile, adjust)
        gc.collect()
    cases["without_previous"] = exercise(segments, profile, False, False)
    for a, b in zip(
        cases["original_group0"]["events"], cases["dimension_control"]["events"]
    ):
        assert a["job"]["ldf_fields"] != b["job"]["ldf_fields"]
        for key in (
            "starts",
            "bottom_tag",
            "crop",
            "previous_returned",
            "intermediate",
        ):
            assert a["job"][key] == b["job"][key]
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
