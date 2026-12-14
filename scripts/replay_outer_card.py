"""2.13 A1 outer-frame layout and in-camera ISP start controls.

The three memory origins are competing raster hypotheses. Rebase a modeled
secondary event into two larger allocations, use a private geometry derived
from the static rectangles and supply device success. Copy event halves to
the ISP split call only in explicit controls. No sensor, ISP or codec DMA,
optical crop, timing or launch order is inferred from the source markers.
"""

import argparse
import gc
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn
from outer_rows import (
    PITCH,
    OUTER,
    HEIGHT,
    WIDTH,
    RAW_X,
    VIEW_X,
    RAW_WIDTH,
    ALIGNED_WIDTH,
    allocation,
    tagged,
    compare_view,
    project,
)
from replay_encoder_surfaces import PRIVATE
from replay_isp_card import Card, SLOTS, REQUEST, JOB, WAIT, CTX
from replay_isp_workspace_reuse import FIELDS
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import inputs, send, TARGET, POOL_PITCH
from replay_outer_offsets import build_source, G4
from replay_outer_slots import case as slot_case
from replay_recorder_slots import slot_cpu

WINDOW = (2 * (VIEW_X - RAW_X), 0, WIDTH, HEIGHT)


class Rejected(Exception):
    """Stop at the checked return to 0x022B7C8C."""


def prepare(segments, profile, rows, left, top, *, event=None):
    if event is None:
        # Reuse the stock-address slot probe only for its geometry fields.
        # There is no implied link between the separate diagnostic and movie paths.
        first = (0, 16, 28, 3968) if rows == HEIGHT else (0, 0, 16, 3968)
        slot = slot_case(segments, profile, 0xA1, first + (0, OUTER - rows, rows, 3968))
        e = slot["event"]
        assert slot["setter_results"] == ["0x0", "0x0"]
        pitch = PITCH
    else:
        e = event
        pitch = e["pitch"]
    assert (e["pitch"], e["span"]) == (pitch, rows * pitch)
    assert e["split"][:2] == (1456, 1456)
    cpu = slot_cpu(segments)
    table = 0x0275BCD8
    assert struct.unpack("<8H", cpu.mem_read(table + 0x14, 16)) == (
        RAW_X,
        44,
        RAW_WIDTH,
        HEIGHT,
        VIEW_X,
        44,
        WIDTH,
        HEIGHT,
    )
    plan = allocation(rows, REQUEST, pitch=pitch)
    geometry = cpu.mem_read(G4, 0x120)

    def stage(i, w, h, x, y):
        struct.pack_into(
            "<6I", geometry, 0x10 + 24 * i, w, h, x, w - WIDTH - x, y, h - HEIGHT - y
        )

    # Project static left/right margins, deliberately vary the stage-4
    # origins below without changing stage 1 or the input descriptor.
    stage(0, WIDTH, HEIGHT, 0, 0)
    for i in (1, 2, 4):
        stage(i, RAW_WIDTH, HEIGHT, VIEW_X - RAW_X, 0)
    stage(3, 3968, rows, VIEW_X, rows - HEIGHT)
    # Stage 5 covers storage columns, including padding beyond the frame.
    stage(5, pitch // 2, plan["scratch_row"], VIEW_X, rows - HEIGHT)
    struct.pack_into("<I", geometry, 0x78, left)
    struct.pack_into("<I", geometry, 0x80, top)
    pair = [
        build_source(
            segments,
            profile,
            address=addr,
            allocation=addr,
            capacity=plan["capacity"],
            pitch=e["pitch"],
            span=e["span"],
            geometry=geometry,
            slot=index,
        )
        for index, addr in enumerate(SLOTS)
    ]
    for addr, (desc, _, kind) in zip(SLOTS, pair):
        assert kind == 0
        assert struct.unpack_from("<2Q4I", desc, 8) == (
            addr + plan["source_offset"],
            addr,
            HEIGHT * pitch,
            pitch,
            RAW_WIDTH * 2,
            HEIGHT,
        )
    return e, plan, pair


class OuterCard(Card):
    def __init__(self, segments, profile, sample, plan, split, *, pitch=PITCH):
        self.pitch = pitch
        super().__init__(
            segments,
            profile,
            sample,
            False,
            split,
            window=WINDOW,
            slot_bytes=plan["capacity"],
        )
        self.plan = plan
        self.rows = plan["image_bytes"] // self.pitch
        self.refill = None
        self.cpu.hook_add(
            unicorn.UC_HOOK_CODE, self.check, begin=0x021E9EE4, end=0x021E9EE4
        )
        self.cpu.hook_add(
            unicorn.UC_HOOK_CODE, self.check, begin=0x021EA258, end=0x021EA258
        )

    def check(self, cpu, pc, size, data):
        if pc == 0x021EA258:
            self.rejection = hex(pc)
            return
        w, unit, rem = (self.read(r) for r in ("r12", "r1", "r2"))
        assert w == self.get(JOB + 0x2C14, "H")[0]
        assert unit == 8 and rem == w % unit
        self.width_test = (w, unit, rem)

    def changed(self):
        raw = self.cpu.mem_read(self.base, self.plan["image_bytes"])
        assert sha256(raw).digest() == self.expected
        return compare_view(
            raw, self.number, self.plan["source_offset"], self.window, pitch=self.pitch
        )

    def start_write(self, cpu, op, addr, size, value, data):
        n = len(self.starts)
        super().start_write(cpu, op, addr, size, value, data)
        if len(self.starts) != n:
            self.starts[-1]["x"] = self.get(0xFFF8201C, "I")[0] & 0x3FFF
            self.pointers.extend(self.get(reg, "I")[0] for reg in FIELDS)

    def refill_a(self):
        assert self.number == 2 and len(self.starts) == 1 and self.fired == 0
        ptrs = [
            self.get(JOB + pair[n], "I")[0]
            for n in range(2)
            for pair in FIELDS.values()
        ]
        assert ptrs[:4] == self.pointers
        start = SLOTS[0]
        scratch = start + self.plan["scratch_row"] * self.pitch

        def inspect():
            return (
                sha256(self.cpu.mem_read(scratch, REQUEST)).digest(),
                [bytes(self.cpu.mem_read(p, 32)) for p in ptrs],
            )

        before = inspect()
        self.cpu.mem_write(start, tagged(3, self.rows, pitch=self.pitch))
        assert before == inspect()
        assert (
            compare_view(
                self.cpu.mem_read(start, self.plan["image_bytes"]),
                3,
                self.plan["source_offset"],
                WINDOW,
                pitch=self.pitch,
            )
            == []
        )
        self.refill = dict(
            start=hex(start),
            end_exclusive=hex(start + self.rows * self.pitch),
            first_workspace_intact=True,
            unchanged_samples=len(ptrs),
        )
        self.predicted = ptrs

    def device(self, cpu, pc, size, data):
        if pc == 0x022B7C8C and self.read("r0"):
            assert self.rejection == "0x21ea258" and self.read("r0") == 0xFFFFFFE2
            assert not self.starts and self.width_test[2]
            raise Rejected
        if pc == 0x021EA2C0:
            self.source = self.get(self.read("r0"), "Q")[0]
        if pc == WAIT and self.number == 2:
            self.refill_a()
        super().device(cpu, pc, size, data)

    def run_frame(self, desc, index):
        self.number = index + 1
        rec, self.base = struct.unpack_from("<2Q", desc, 8)
        self.writes = self.fired = self.adjustments = 0
        self.low, self.high = self.base + self.capacity, 0
        self.before = self.late = self.request = self.rejection = None
        self.advance_done = self.returned = False
        self.cfg, self.preparation, self.locators, self.starts, self.height_calls = (
            {},
            [],
            [],
            [],
            [],
        )
        self.pointers = []
        self.checks.clear()
        raw = tagged(self.number, self.rows, pitch=self.pitch)
        self.expected = sha256(raw).digest()
        self.cpu.mem_write(self.base, raw)
        self.metadata()
        left, top = (self.get(PRIVATE + i, "I")[0] for i in (0x78, 0x80))
        try:
            frame = self.frame(desc, index)
        except Rejected:
            assert self.width_test[0] == ALIGNED_WIDTH + left - 3
            return None, dict(
                width_unit_remainder=self.width_test,
                rejected_at=self.rejection,
                return_code=-30,
                starts=self.starts,
            )
        assert self.width_test == (ALIGNED_WIDTH + left - 3, 8, 0)
        assert self.before == self.late == [] and self.rejection is None
        assert self.source == rec - (left - 3) * 2 - top * self.pitch
        assert self.fired == 1 and self.returned and frame["returned"] == index
        assert self.get(CTX + 0x5760, "I") == (JOB,)
        assert self.preparation == ["0x22abb88" if index else "0x22b41d0"]
        assert (self.request is None) == bool(index)
        scratch = self.plan["scratch_row"] * self.pitch
        origin = self.base + scratch
        assert self.locators == [origin, origin] and self.writes
        assert (
            origin
            <= self.low
            < self.high
            <= origin + REQUEST
            <= self.base + self.capacity
        )
        assert len(self.pointers) == 8
        for i, p in enumerate(self.pointers):
            work = (SLOTS[0] if i % 4 < 2 else self.base) + scratch
            assert work <= p <= work + REQUEST - 32
        if index:
            assert self.pointers == self.predicted
        expected = self.split or (0, 0)
        assert [(s["y"], s["height"]) for s in self.starts] == [
            (top, expected[0]),
            (top + expected[0], expected[1]),
        ]
        effective = []
        scale = frame["devices"][2]
        for s in self.starts:
            assert s["x"] == left - 3 and int(s["source"], 16) == self.source
            assert (s["width"], s["pitch"]) == (ALIGNED_WIDTH, self.pitch)
            assert s["dst"] == scale["src"]["address"]
            effective.append(self.source - self.base + 2 * s["x"] + self.pitch * s["y"])
        assert effective == [
            rec - self.base,
            rec - self.base + self.pitch * expected[0],
        ]
        assert self.checks == [(3885, 3888), (2912, 2912)]
        assert scale["src_window"] == list(WINDOW)
        spans = (
            project(
                self.rows,
                self.source - self.base + 2 * (left - 3),
                [(s["y"], s["height"]) for s in self.starts],
                WINDOW,
                pitch=self.pitch,
            )
            if self.split
            else []
        )
        return frame, dict(
            slot=index,
            descriptor=hex(rec),
            scratch=hex(origin),
            width_unit_remainder=self.width_test,
            starts=self.starts,
            apparent_outer_rows=spans,
            source_view_matches=HEIGHT,
            entire_raw_preserved=True,
            scaler_window=scale["src_window"],
            returned=frame["returned"],
            diagnostics=frame["diagnostics"],
        )


def stock_reference(segments, profile):
    """Measure the consequence of copying the event halves on a known mode."""
    event = slot_case(segments, profile, 0x5E)["event"]
    pair = inputs(segments, profile, True)
    rows, rem = divmod(event["span"], event["pitch"])
    assert not rem and rows == 2204
    out = {}
    for label, split in (("native", None), ("copy_event", event["split"][:2])):
        m = Card(segments, profile, pair[0], False, split)
        frames = []
        for index, sample in enumerate(pair):
            _, report = m.audit(sample, index)
            starts = report["starts"]
            heights = tuple(x["height"] for x in starts)
            assert heights == (split or (1112, 1092))
            end = starts[-1]["y"] + starts[-1]["height"]
            assert end - rows == (4 if split else 0)
            frames.append(
                dict(
                    slot=report["slot"],
                    starts=starts,
                    nominal_rows_past_event=end - rows,
                    descriptor_rows=report["compare_y"][1],
                )
            )
        assert frames[0]["starts"][0]["source"] == event["address"]
        out[label] = frames
        del m
    return dict(event=event, controls=out)


def replay(segments, profile):
    cases = {}
    for name, rows, left, top, use_split in (
        ("inherited_left", 2956, 10, 0, True),
        ("one_less", 2956, 2, 0, True),
        ("one_more", 2956, 4, 0, True),
        ("unclassified", 2956, 3, 0, False),
        ("outer", 2956, 3, 0, True),
        ("outer_top16", 2956, 3, 16, True),
        ("outer_left11", 2956, 11, 0, True),
        ("inner", 2940, 3, 0, True),
        ("compact", 2912, 3, 0, True),
    ):
        e, plan, pair = prepare(segments, profile, rows, left, top)
        split = e["split"][:2] if use_split else None
        m = OuterCard(segments, profile, pair[0], plan, split)
        entry = cases[name] = dict(
            stored_rows=rows,
            event_fields=e,
            rebased_to=[hex(v) for v in SLOTS],
            stage4_left_top=[left, top],
            layout=plan,
            split_override=split,
            frames=[],
        )
        frames = []
        for i, (desc, _, _) in enumerate(pair):
            frame, result = m.run_frame(desc, i)
            entry["frames"].append(result)
            if frame is None:
                break
            frames.append(frame)
        assert len(frames) == (2 if left in (3, 11) else 0)
        entry["A_prime"] = m.refill
        if frames and use_split and top == 0 and left == 3:
            packets = [
                send(segments, profile, frames, c, TARGET, POOL_PITCH)
                for c in ("AVC", "HEVC")
            ]
            assert packets[0] == packets[1]
            entry["both_codecs"] = packets[0]
        del m
        gc.collect()
    return dict(scope=__doc__, stock_5e=stock_reference(segments, profile), cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
