"""Trace SYSCTRL +34/+3c, per-core boot, notification masks and departure.

Execute selected GFX100S 2.13 RASC paths in a serialized order. Success of
MMIO readback, counters, watchdog time, first session setup, IRQ state, task
completion, FIFO transport and the schedule are controls. SYSCTRL is ordinary
memory. No interrupt delivery, register side effects or bus timing is modeled.
"""

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from rasc_level_selection import LevelMachine
from replay_avc_counter_config import AVC, HEVC, LOCAL, SYS, Probe, Sites
from replay_avc_src_reissue import arm_job
from replay_avc_yc_group import CORE, SHARED
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import (
    build_decoder,
    program_decoder,
    read_program_region,
)


@dataclass(frozen=True)
class Boot:
    sites: Sites
    vector: int
    handler: int
    watchdog: int
    cold: int
    first_message: int
    send: int
    common: int
    joined: int
    elected: int
    broadcast: int
    leave: int
    last_send: int
    stop: int
    diagnostic: int


H264 = Boot(
    AVC,
    0xF998,
    0x11C26,
    0xAE4,
    0x7B18,
    0x7DC9,
    0x7DE3,
    0x7DE7,
    0x7E16,
    0x3E2A6,
    0x7334,
    0x7937,
    0x79B7,
    0x7A31,
    0xB931,
)
H265 = Boot(
    HEVC,
    0x113D4,
    0x12592,
    0xB6C,
    0x969F,
    0x96CB,
    0x96E5,
    0x94E3,
    0x9512,
    0x3EAD2,
    0x8F2B,
    0x9225,
    0x92AB,
    0x92E8,
    0xD261,
)
MASTER = 0xFF026000
WATCH = 0xFF025000
ACTIVE = SHARED + 0xC


class BootMachine(Probe):
    def __init__(self, raw, d, core):
        super().__init__(raw, d)
        self.cr = {0x12: 0}
        self.interrupts = 0
        LevelMachine.put(self, SYS, 4, core)
        self.put(WATCH + 0x10, 4, 0xFFFFFFFC)
        self.put(WATCH, 4, 0x12345678)

    def reach(self, start, stop):
        # Only emulate the CPU operations missing in the scalar interpreter.
        pc = start
        for _ in range(100):
            try:
                self.run(pc, stop, budget=35000)
                return self.exit_pc
            except ValueError as err:
                if not str(err).startswith("Unsupported instruction "):
                    raise
                pc = int(str(err).split()[2], 0)
                size, s = self.decode(pc)
                op, arg = s.split()
                reg, *rest = arg.split(",")
                if op == "mtcr":
                    self.cr[int(rest[0], 0)] = self.regs[reg]
                elif op == "mfcr":
                    self.regs[reg] = self.cr[int(rest[0], 0)]
                elif op == "clri":
                    self.regs[reg], self.interrupts = self.interrupts, 0
                elif op == "seti":
                    self.interrupts = self.regs[reg]
                elif op == "sextb":
                    v = self.regs[reg] & 255
                    self.regs[reg] = ((v ^ 128) - 128) & 0xFFFFFFFF
                else:
                    raise
                pc += size
        raise RuntimeError("Unexpected boot loop")

    def load_session(self, prior):
        for a in range(SHARED, SHARED + 0x1000):
            self.memory[a] = prior.memory[a]

    def notices(self):
        return [
            (int(a, 16) - SYS - 0x40) // 4
            for op, a, n, v in self.events
            if op == "write" and SYS + 0x40 <= int(a, 16) < SYS + 0x60 and v == 1
        ]


def labels(m, t):
    observed = {}
    for delta, off, name in (
        (0, 0x1E, "active_cores"),
        (0x5E, 0x1C, "master_core"),
        (0x6A, 0x1D, "master_allocated"),
        (0x13E, 0x14, "next_boot_token"),
        (0x156, 0x1F, "job_active"),
    ):
        m.regs.update(r12=SHARED)
        pc = t.diagnostic + delta
        m.run(pc, pc + 8)
        assert m.regs["r1"] == m.get(SHARED + off, 1)
        assert m.decode(pc)[1].split() == ["ldb", f"r1,[r12,{off:#x}]"]
        assert m.program.startswith(
            ("SESSION_RAM." + name).encode(), m.regs["r0"] - LOAD_BASE
        )
        observed[name] = hex(off)
    return observed


def run_boot(m, t, core, wd, read, write):
    old = m.get(ACTIVE, 1)
    next_token = m.get(SHARED + 0x14, 1)
    count = m.get(SHARED + 0x1E, 1)
    job = m.get(SHARED + 0x1F, 1)
    elect = not m.get(SHARED + 0x1D, 1)
    m.put(SHARED + t.watchdog, 4, wd)
    m.inject(read, write)
    m.events.clear()
    pc = m.reach(0xF1, {t.cold, t.common})
    slot = m.get(CORE + 4, 4)
    assert (
        m.get(CORE + 8, 1) == next_token and m.get(SHARED + 0x14, 1) == next_token + 1
    )
    assert m.get(SHARED + 4 + slot, 1) == 1
    assert m.get(CORE, 4) == ((slot + 7) << 28 if slot else 0)
    assert m.cr[0] == t.vector and m.get(t.vector, 4) == t.handler + LOAD_BASE
    assert m.decode(t.handler)[1].split() == ["push", "r0-r14"]
    assert m.events == [
        ("read", hex(SYS), 4, core),
        ("write", hex(SYS + 0x38), 4, (core + 1) << 4),
        ("read", hex(SYS + 0x38), 4, (core + 1) << 4),
        ("write", hex(SYS + 0x34), 4, 0x5F),
        ("read", hex(SYS), 4, core),
        ("write", hex(SYS + 0x3C), 4, 1 << core),
        ("read", hex(SYS + 0x20), 4, read),
        ("read", hex(SYS + 0x24), 4, write),
    ], m.events
    mask = old | (1 << core)
    assert m.get(ACTIVE, 1) == mask
    assert m.state(LOCAL) == [read * 8, read * 8, write * 8, write * 8]
    assert m.get(MASTER + 4, 4) == (0x80040A | (0x10 if wd else 0))
    assert m.get(MASTER + 8, 4) == (0xFF7BFFF7 & ~(0x10 if wd else 0))
    assert all(
        m.get(MASTER + 0x1000 * i + o, 4) == 2 for i in range(1, 5) for o in (4, 8)
    )
    assert m.get(WATCH, 4) == ((0xFFFFFFFC + wd) & 0xFFFFFFFF if wd else 0x12345678)
    assert (pc == t.cold) == (not (count or job))
    if pc == t.cold:
        # Skip session initialization. Verify the first-core message construction
        # separately, do not execute FIFO or infer that this message was sent.
        m.run(t.first_message, t.send)
        assert m.state(m.regs["r0"])[:3] == [0x7D1, 4, core]
    m.reach(t.common, t.joined)
    assert m.get(SHARED + 0x1E, 1) == count + 1
    assert m.get(SHARED + 0x1D, 1) == 1
    assert m.get(MASTER + 4, 4) & 0x40000 == 0x40000 * int(elect)
    assert m.notices() == ([core] if elect else [])
    assert not any(
        int(a, 16) in (SYS + 0x34, SYS + 0x3C) for _, a, _, _ in m.events[8:]
    )
    if elect:
        assert m.get(SHARED + 0x1C, 1) == core and m.get(t.elected, 1) == 1
    # Reuse a consumer of SHARED+0xc without running a picture. Alter the
    # stored MMIO backing words. The broadcast path reads only shared RAM.
    LevelMachine.put(m, SYS + 0x34, 4, 0)
    LevelMachine.put(m, SYS + 0x3C, 4, 0)
    m.events.clear()
    m.regs["r8" if t == H264 else "r7"] = SHARED
    m.run(t.broadcast, t.broadcast + 0x1B)
    assert m.notices() == [j for j in range(8) if mask & (1 << j)]
    assert len(m.events) == len(m.notices())
    return dict(
        hardware_id=core,
        boot_token=next_token,
        firmware_slot=slot,
        sys34=0x5F,
        sys3c=1 << core,
        shared_mask=mask,
        active_cores=count + 1,
        first_path=pc == t.cold,
        master=m.get(SHARED + 0x1C, 1),
        master_self_notice=elect,
        broadcast=m.notices(),
        job_active_before=job,
        watchdog_delta=wd,
        watchdog_target=hex(m.get(WATCH, 4)) if wd else None,
        master_plus4=hex(m.get(MASTER + 4, 4)),
        master_plus8=hex(m.get(MASTER + 8, 4)),
        counter_delta=m.state(LOCAL)[::2],
    )


def admission(m, t, words):
    # First ARM job consumed on the elected master. Later boots see the same
    # shared job with the preceding tokens already admitted.
    if not m.get(CORE + 8, 1):
        assert m.get(SHARED, 4) == 0x80
        m.regs["r13"] = 0x640000
        m.put(0x640008, 4, words[1])
        m.put(0x64000C, 4, words[2])
        m.reach(*((0x39BE, 0x3A8B) if t == H264 else (0x5BAD, 0x5C50)))
        assert m.get(SHARED + 0x2C, 4) == words[1]
    m.reach(*((0x4811, 0x49BA) if t == H264 else (0x8583, 0x86A0)))
    assert m.get(SHARED, 4) == words[1]
    assert m.get(SHARED + 0x4C, 1) == m.get(CORE + 8, 1) + 1
    assert m.get(SHARED + 0x4F, 1) == words[1]


def departure(m, t, core):
    # Model completion of unrelated work. Start at the branch with the
    # common lock acquired and no pending operations. Only the selected
    # release branch and its signals are under test.
    mask = m.get(ACTIVE, 1)
    remaining = m.get(SHARED + 0x1E, 1) - 1
    m.regs["r12"] = SHARED
    LevelMachine.put(m, SYS + 0x38, 4, (core + 1) << 4)
    m.events.clear()
    stop = m.reach(t.leave, {t.last_send, t.stop})
    assert (stop == t.last_send) == (remaining == 0)
    if remaining == 0:
        assert m.state(m.regs["r0"]) == [0x7D2, 12, core, 0]
        assert m.get(m.regs["r0"] + 16, 4) == 0
        # Omit FIFO transport and state save. Resume at the common release.
        m.reach(0x7A06 if t == H264 else 0x92BD, t.stop)
    assert m.get(ACTIVE, 1) == mask & ~(1 << core)
    assert m.get(SHARED + 0x1E, 1) == m.get(SHARED + 0x4F, 1) == remaining
    assert m.get(SHARED + 4 + m.get(CORE + 4, 4), 1) == 0
    assert m.notices() == [i for i in range(8) if m.get(ACTIVE, 1) & (1 << i)]
    assert m.events[-1] == ("write", hex(SYS + 0x30), 4, 1)
    assert m.decode(t.stop)[1].split() == ["br", hex(t.stop)]
    assert all(
        int(a, 16) not in (SYS + 0x20, SYS + 0x24, SYS + 0x34, SYS + 0x3C)
        for _, a, _, _ in m.events
    )
    return dict(
        hardware_id=core,
        remaining=remaining,
        shared_mask=m.get(ACTIVE, 1),
        notices=m.notices(),
        built_7d2=not remaining,
        sys30=1,
    )


def cohort(program, d, t, words, order):
    m = None
    machines = {}
    joins = []
    for core in order:
        prior = m
        m = BootMachine(program, d, core)
        if prior:
            m.load_session(prior)
        joins.append(run_boot(m, t, core, 0, 19, 29))
        assert (
            joins[-1]["master"] == order[0]
            and joins[-1]["boot_token"] == len(joins) - 1
        )
        admission(m, t, words)
        machines[core] = m
    assert m.get(SHARED + 0x45, 1) == 1
    blocked = BootMachine(program, d, 7)
    blocked.load_session(m)
    # All firmware slots are held. No new SYSCTRL +34 or +3c setup.
    blocked.reach(0xF1, 0x160)
    assert blocked.notices() == [order[0]]
    assert [int(a, 16) - SYS for op, a, _, _ in blocked.events if op == "write"] == [
        0x38,
        0x40 + 4 * order[0],
        0x38,
    ]
    drops = []
    for core in reversed(order):
        prior = m
        m = machines[core]
        if prior is not m:
            m.load_session(prior)
        drops.append(departure(m, t, core))
    return dict(start=joins, overflow_notice=blocked.notices(), end=drops)


def trace(raw, d, t, words):
    histories = [
        cohort(raw, d, t, words, order) for order in ((0, 1, 2, 3), (3, 0, 2, 1))
    ]
    controls = []
    for wd, rd, wr, job in (
        (0, 19, 29, 0),
        (8, 19, 29, 0),
        (8, 151, 301, 0),
        (8, 151, 301, 1),
    ):
        m = BootMachine(raw, d, 2)
        m.put(SHARED + 0x1F, 1, job)
        controls.append(run_boot(m, t, 2, wd, rd, wr))
    # Logical ID controls only. SYS+34 does not gate registration of
    # IDs with a clear bit in the value 0x5f in the software path.
    extra = [run_boot(BootMachine(raw, d, core), t, core, 0, 19, 29) for core in (5, 7)]
    assert [v["sys3c"] for v in extra] == [32, 128]
    return dict(
        roles=labels(m, t),
        cr0=hex(t.vector),
        entry=hex(t.sites.entry),
        synthetic_id_only=extra,
        first_irq=hex(t.handler),
        orders=histories,
        isolated=controls,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    parser.add_argument(
        "--rasc-src",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "third_party/rasc-devkit",
    )
    args = parser.parse_args()
    if not __debug__:
        parser.error("Run with assertions enabled.")
    segments, profile = read_segments_and_profile(args.dat)
    words = arm_job(segments, profile)
    assert words == (0x803F1, 4, 0)
    region = read_program_region(args.dat)
    out = dict(scope=__doc__, arm_job=words)
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        for codec, t, offset in (("avc", H264, 0x68000), ("hevc", H265, 0)):
            size = int.from_bytes(region[offset + 0x60 : offset + 0x64], "little")
            raw = region[offset : offset + size]
            d = program_decoder(lib, raw)
            out[codec] = trace(raw, d, t, words)
            d.cache_clear()
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
