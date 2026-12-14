"""Trace which GFX100S 2.13 movie fields actually change the source crop.

Run the first 0x126E event for stock 0x5E or the existing simulated 0xA1
class-3, six-slot control. Run through 0x129A..0x129D. Settings, two optional
job bytes, task scheduling and successful ISP interrupts are controls. The
0xA1 case requires the modeled mode, window, ISP split and pool changes.
No real pixels, sensor cadence, card recording or hardware timing.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from outer_rows import OUTER
from ready_pool import PREFIX, layout
from replay_class_card import Bridge, MovieCard
from replay_class_map import G3, G4, watch_window
from replay_isp_card import Card, CTX
from replay_job_contexts import Jobs, JOBS, CONTROL
from replay_worker_returns import EVENTS, STACK
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import TABLES, STOCK, UHD, TARGET
from replay_outer_card import WINDOW
from replay_outer_slots import setup
from replay_ready_movie import CTX as RX, FP, trial


DCI = (4096, 2160)
S2 = 0x0229A5F0
OFFSETS = (0x108, 0x110, 0x100, 0x104)


SETTINGS = (0x8CC, 0x8D9, 0x8DA, 0x917, 0x5E18)


def copy_settings(segments, event, aspect, selector, flag):
    """Replay the state-2 new-job branch up to the first descriptor instruction."""
    m = Jobs(segments, 1)
    m.put(0x01B1DADC + 0x416, "B", 0)
    m.call(0x0232CB30, r0=1)
    assert m.read("r0") == 1
    m.put(CONTROL + 0xF49, "B", 1)
    m.put(CTX + 0xCDA, "B", 1)
    # The two-instruction setter is an isolated input control. It is
    # not necessarily the source of the live movie template.
    m.put(EVENTS + 2, "B", aspect)
    m.call(0x02324138, 0x02324140, r4=CTX, r5=EVENTS)
    for off, val in ((0x8CC, 0x2C), (0x8D9, 8), (0x917, selector), (0x5E18, flag)):
        m.put(CTX + off, "B", val)
    seen = []

    def before_copy(cpu, pc, size, data):
        seen.append(tuple(m.read(reg) for reg in ("r0", "r1", "r2")))

    m.cpu.hook_add(unicorn.UC_HOOK_CODE, before_copy, begin=0x02332768, end=0x02332768)
    m.cpu.mem_write(EVENTS + 0x1000, event)
    m.put(STACK, "I", EVENTS + 0x1000)
    m.task = 0x20
    m.call(0x02343380, 0x0232DFFC, r0=0x126E, r1=0, r2=0, r3=0)
    assert seen == [(JOBS[0], CTX, 0xC960)]
    assert m.read("r4") == JOBS[0] and m.read("r5") == EVENTS + 0x1000
    assert m.get(JOBS[0] + 0x7A04, "I") == (0,)
    values = tuple(m.get(JOBS[0] + k, "B")[0] for k in SETTINGS)
    assert values == (0x2C, 8, aspect, selector, flag)
    return values


class _Observed(Exception):
    """Stop the single-event test before the multi-frame assertions."""


class First:
    def frame(self, desc, slot):
        self.input_descriptor = desc
        self.result = super().frame(desc, slot)
        raise _Observed


class FirstStock(First, Card):
    pass


class FirstA1(First, MovieCard):
    pass


class Inspect(Bridge):
    worker_type = FirstA1

    def __init__(self, segments, profile, mode, crop, target, aspect, flag, selector):
        self.mode = mode
        self.crop, self.target = crop, target
        self.aspect, self.flag, self.selector = aspect, flag, selector
        self.windows = []
        self.side_calls = []
        self.profile_keys = []
        self.profile_values = []
        self.receiver_calls = []
        self.reads = []
        self.branches = []
        self.recorded = []
        self.prepared = []
        self.base = G4 if mode == 0x5E else G3
        super().__init__(segments, profile, layout(OUTER, PREFIX), True, True)

    def install(self, cpu):
        if self.mode == 0x5E:
            cpu.mem_map(0x0399B000, 4096)
            geom = bytes(cpu.mem_read(G4, 0x120))
            self.worker = FirstStock(
                self.segments, self.profile, (None, geom, 4), False, None
            )
        else:
            super().install(cpu)
        m = self.worker
        for off, value in zip(OFFSETS, self.crop):
            if m.get(self.base + off, "I") != (value,):
                assert self.mode == 0xA1
                m.put(self.base + off, "I", value)
        assert m.cpu.mem_read(G4, 0x120) == cpu.mem_read(G4, 0x120)
        if self.mode == 0xA1:
            cpu.mem_write(G3, bytes(m.cpu.mem_read(G3, 0x120)))

        # Restore the original size table first. The inherited A1 test
        # changes UHD entry 66, even when we want to test a different key.
        self.index = 8 * 8 + self.aspect
        for table in TABLES:
            m.cpu.mem_write(table + 4 * 66, bytes(cpu.mem_read(table + 4 * 66, 4)))

        def dimensions():
            values = []
            for table, fn in zip(TABLES, (0x012DAED4, 0x012DB044)):
                m.call(fn, r0=8, r1=self.aspect)
                values.append(m.read("r0"))
                assert m.get(table + 4 * self.index, "I") == (values[-1],)
            return tuple(values)

        self.original = dimensions()
        assert self.original == {0: (0, 0), 2: UHD, 7: DCI}[self.aspect]
        if self.target != self.original:
            assert self.mode == 0xA1 and self.target == TARGET
            for table, value in zip(TABLES, self.target):
                m.put(table + 4 * self.index, "I", value)
        assert dimensions() == self.target
        for addr in (
            S2,
            0x022B1A80,
            0x0229D654,
            0x0229F640,
            0x0229F904,
            0x0229F52C,
            0x0229FA44,
            0x0229F58C,
            0x0229F9CC,
            0x0229F6EC,
            0x0229FEAC,
            0x0129D578,
            0x0229F5AC,
            0x0229F9EC,
        ):
            m.cpu.hook_add(unicorn.UC_HOOK_CODE, self.observe, begin=addr, end=addr)
        m.cpu.hook_add(
            unicorn.UC_HOOK_MEM_READ,
            self.geometry,
            begin=self.base + 0x100,
            end=self.base + 0x113,
        )
        for pc in (S2, 0x022967D0, 0x02296F90):
            cpu.hook_add(unicorn.UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def geometry(self, cpu, op, addr, size, value, user):
        m = self.worker
        self.reads.append(
            (hex(m.current_message), hex(m.read("pc")), hex(addr - self.base))
        )

    def observe(self, cpu, pc, size, user):
        m = self.worker
        if pc == S2:
            self.side_calls.append(hex(cpu.reg_read(arm.UC_ARM_REG_LR) - 4))
        elif pc in (0x022967D0, 0x02296F90):
            self.receiver_calls.append(
                (hex(cpu.reg_read(arm.UC_ARM_REG_LR) - 4), hex(pc))
            )
        elif pc in (0x0229F5AC, 0x0229F9EC):
            self.profile_values.append(m.read("r0"))
        elif pc == 0x0129D578:
            if m.read("lr") in (0x0229F5AC, 0x0229F9EC):
                self.profile_keys.append(m.read("r0"))
        elif pc == 0x022B1A80:
            assert m.current_message == 0x129A
            self.prepared.append(m.get(m.read("r4") + 0x7E, "2H"))
        elif pc == 0x0229D654:
            assert m.current_message == 0x129C
            self.recorded.append(m.get(m.read("r4") + 0x2C, "2I"))
        elif pc in (0x0229F640, 0x0229F904):
            self.windows.append(
                (hex(m.current_message), hex(pc), m.get(m.read("r11") - 0x34, "4I"))
            )
        else:
            self.branches.append(hex(pc))

    def process(self, u, run, put, get, ev, fp, result):
        put(FP + 8, "I", ev + 0xBC)
        put(FP - 0x88, "I", 1)
        run(0x02314674, 0x023146F4, R4=RX, R11=FP)
        run(0x02314D54, 0x02314D70, R4=RX, R11=FP)
        run(0x02314F24, 0x02314F64, R4=RX, R6=RX + 0x4000, R11=FP)
        self.inherited = copy_settings(
            self.segments,
            bytes(u.mem_read(ev, 48)),
            self.aspect,
            self.selector,
            self.flag,
        )
        # The event converter and the worker are separate ARM instances.
        # Bridge only the measured bytes from job 0 and the observed metadata.
        for off, value in zip(SETTINGS, self.inherited):
            put(RX + off, "B", value)
        run(0x0232E104, 0x0232E1AC, R4=RX, R6=0, R8=1, R11=fp, SP=fp - 0x100)
        assert get(RX + 0x8DA, "B") == (self.aspect,) and get(RX + 0xD46, "B") == (8,)
        self.sizes = get(RX + 0x830, "4I")
        self.split = result["isp"]
        self.capture = result["address"]
        desc = bytes(u.mem_read(RX + 0x38, 48))
        sm = bytes(u.mem_read(RX + 0x81C, 0x8B0 - 0x81C))
        meta = get(RX + 0xE8C, "3I")
        m = self.worker
        assert meta == ((4, 0x5E, 12) if self.mode == 0x5E else (3, 0xA1, 5))
        assert result["slot"] == 0
        for off, value in zip(SETTINGS, self.inherited):
            assert get(RX + off, "B") == (value,)
            m.put(CTX + off, "B", value)
        m.put(CTX + 0xD46, "B", get(RX + 0xD46, "B")[0])
        if self.mode == 0xA1:
            m.step(desc, meta, get(RX + 0x1B60, "2H"), sm, 0, self.split)
        else:
            m.cpu.mem_write(CTX + 0x81C, sm)
            base = int(result["region"], 16)
            m.audit_slot(desc, 1, 0, base, base)
        raise AssertionError("Expected to stop after first frame")

    def run(self, expected):
        opts = {}
        if self.mode == 0xA1:
            opts = dict(
                kind=3,
                nibble=6,
                plane=(0, 16, 28, 3968, 0, 0, OUTER, 3882),
                proposal=self.plan,
                limit_events=True,
            )
        try:
            trial(
                self.segments,
                self.profile,
                self.mode,
                cycle=True,
                consumer=self,
                **opts,
            )
        except _Observed:
            pass
        else:
            raise AssertionError("No recorder event")
        m = self.worker
        frame = m.result
        assert tuple(m.get(CTX + off, "B")[0] for off in SETTINGS) == self.inherited
        assert frame["returned"] == 0 and not frame["diagnostics"]
        assert not self.side_calls
        assert self.receiver_calls == [
            ("0x232e110", "0x22967d0"),
            ("0x232e19c", "0x2296f90"),
        ]
        assert self.split == ([1112, 1092] if self.mode == 0x5E else [1456, 1456])
        assert [s["height"] for s in m.starts] == self.split
        x, y, w, h = self.crop
        assert self.prepared == [(x + w, y + h)]
        width, height = self.sizes[:2]
        assert (width, height) == ((3868, 2176) if self.mode == 0x5E else (3882, 2912))
        expected_height = width * 9 // 16 if self.aspect == 2 else width * 3 // 4
        assert self.recorded == [self.sizes[2:]] == [(width, expected_height)]
        assert self.windows == [
            ("0x129c", "0x229f640", expected),
            ("0x129d", "0x229f904", expected),
        ]
        assert len(self.reads) == 12
        assert [pc for _, pc, _ in self.reads] == [
            hex(base + offset)
            for base, offsets in (
                (0x022B1A60, (0, 4, 12, 16)),
                (0x0229F4D8, (0, 8, 16, 24)),
                (0x0229F8A4, (0, 8, 16, 24)),
            )
            for offset in offsets
        ]
        assert self.branches == (
            ["0x229f58c", "0x229f9cc"]
            if self.selector == 6
            else ["0x229f52c", "0x229fa44"]
            if self.flag
            else ["0x229f6ec", "0x229feac"]
            if self.aspect == 7
            else []
        )
        if self.selector == 6:
            key = 0x22D78 if self.flag else 0x22D72
            assert self.profile_keys == [key, key] and self.profile_values == [
                18022,
                18022,
            ]
            assert struct.unpack_from("<H", self.profile, key) == (18022,)
        else:
            assert not self.profile_keys and not self.profile_values
        scaler = frame["devices"][2]
        assert tuple(scaler["src_window"]) == expected
        assert scaler["register_config_result"] == 0
        output = frame["encoder_surface"]
        assert (output["row_bytes"] // 2, output["rows"]) == self.target
        return dict(
            mode=hex(self.mode),
            aspect_8da=self.aspect,
            flag_5e18=self.flag,
            selector_917=self.selector,
            inherited_settings={
                hex(off): v for off, v in zip(SETTINGS, self.inherited)
            },
            mode_class=m.mode_class,
            capture=self.capture,
            raw_start=frame["source"]["address"],
            stage0_830=self.sizes[:2],
            ratio_838=self.sizes[2:],
            tuning_pair_229d654=self.recorded[0],
            isp_heights=self.split,
            geometry=self.crop,
            geometry_reads=self.reads,
            isp_pair_22b1a80=self.prepared[0],
            stock_output_key=self.index,
            stock_target=self.original,
            output=self.target,
            branch_sites=self.branches,
            profile_keys=list(map(hex, self.profile_keys)),
            profile_values=self.profile_values,
            receiver_calls=self.receiver_calls,
            s2_calls=self.side_calls,
            crop_stages=self.windows,
            device_window=scaler["src_window"],
            q12=scaler["scale_step_q12_xy"],
            scaler_mmio=scaler["mmio"],
        )


def side_path(segments, profile, desc):
    u, put, get, _, run = setup(segments, profile, 0xA1)
    u.mem_map(0x038E0000, 0x20000)
    visits = watch_window(u)
    labels = []
    for address, name in (
        (0x0273997C, b"reccfStartS2"),
        (0x027399E4, b"reccfCreateS2Param"),
    ):
        assert bytes(u.mem_read(address, len(name) + 1)) == name + bytes(1)
        labels.append(name.decode())
    calls = []

    def enter(cpu, pc, n, data):
        calls.append(hex(cpu.reg_read(arm.UC_ARM_REG_LR) - 4))

    u.hook_add(unicorn.UC_HOOK_CODE, enter, begin=S2, end=S2)
    cases = []
    for mode, key in ((0x2C, 8), (0x2C, 9), (0x2C, 7), (0, 8)):
        put(RX + 0x8CC, "B", mode)
        put(RX + 0x8D9, "BB", key, 2)
        put(RX + 0xE8C, "3I", 3, 0xA1, 5)
        u.mem_write(RX + 0x38, desc)
        # Enter after the four S2 callers' own eligibility checks. Give
        # each site index zero and the same proposed full-height input.
        for start, site, regs in (
            (0x022D7360, 0x022D73A8, dict(R5=RX + 0x38, R6=RX, R7=0)),
            (0x022DAF1C, 0x022DAF4C, dict(R8=0, R9=RX + 0x38, R10=RX)),
            (0x022DB16C, 0x022DB1A0, dict(R8=0, R9=RX + 0x38, R10=RX)),
            (0x022DB1FC, 0x022DB22C, dict(R8=0, R9=RX + 0x38, R10=RX)),
        ):
            put(RX + 0x830, "2I", 3882, 2912)
            u.mem_write(0x038F1010, bytes(0x158))
            visits.clear()
            run(start, site + 4, R11=FP, **regs)
            assert calls[-1] == hex(site)
            delta = get(0x038F1010, "Q")[0] - get(RX + 0x40, "Q")[0]
            sizes = get(RX + 0x830, "2I")
            assert get(RX + 0xE8C, "3I") == (3, 0xA1, 5)
            high = mode == 0x2C and key in (8, 9)
            assert visits == [(0x15, 0), (0x5B, 4) if high else (0x15, 0)]
            assert delta == (540800 if high else 0)
            assert sizes == ((3868, 2176) if high else (11648, 8736))
        cases.append(
            dict(
                byte_8cc=hex(mode),
                byte_8d9=key,
                selected=hex(visits[-1][0]),
                stage0=sizes,
                added=delta,
            )
        )
    assert len(calls) == 4 * len(cases)
    return dict(labels=labels, calls_per_case=calls[:4], cases=cases)


def replay(segments, profile):
    stock_a1 = trial(segments, profile, 0xA1)
    assert not stock_a1["gate"] and not stock_a1["events"]
    cases = {}
    for name, mode, crop, target, aspect, flag, selector, expected in (
        ("stock", 0x5E, STOCK, UHD, 2, 0, 0, STOCK),
        ("stock_flag", 0x5E, STOCK, UHD, 2, 1, 0, (384, 237, 3504, 1971)),
        ("stock_profile", 0x5E, STOCK, UHD, 2, 0, 6, (372, 230, 3516, 1978)),
        ("a1_stock_crop", 0xA1, STOCK, UHD, 2, 0, 0, STOCK),
        ("a1_only_target", 0xA1, STOCK, TARGET, 2, 0, 0, STOCK),
        ("a1_only_window", 0xA1, WINDOW, UHD, 2, 0, 0, WINDOW),
        ("a1_full", 0xA1, WINDOW, TARGET, 2, 0, 0, WINDOW),
        ("a1_aspect0_with_target", 0xA1, WINDOW, TARGET, 0, 0, 0, WINDOW),
        ("a1_flag", 0xA1, WINDOW, TARGET, 2, 1, 0, (384, 941, 3504, 1971)),
        ("a1_profile", 0xA1, WINDOW, TARGET, 2, 0, 6, (359, 265, 3529, 2647)),
        ("a1_both", 0xA1, WINDOW, TARGET, 2, 1, 6, (359, 265, 3529, 2647)),
        ("a1_dci", 0xA1, WINDOW, DCI, 7, 0, 0, (6, 864, 3882, 2048)),
    ):
        probe = Inspect(segments, profile, mode, crop, target, aspect, flag, selector)
        cases[name] = probe.run(expected)
        if name == "a1_full":
            side = side_path(segments, profile, probe.worker.input_descriptor)
        del probe
        gc.collect()
    for field in ("device_window", "scaler_mmio", "q12", "isp_heights"):
        assert cases["a1_full"][field] == cases["a1_aspect0_with_target"][field]
    return dict(
        scope=__doc__,
        units="Window x and y are in half-pixels. Width and height are in pixels.",
        copy_site="0x02332768, 0xC960 bytes. Template fields are supplied. Job settings bridged between ARM instances.",
        unmodified_a1=stock_a1,
        cases=cases,
        independent_s2=side,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
