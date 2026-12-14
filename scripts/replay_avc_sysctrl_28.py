"""GFX100S 2.13: exercise all three direct stores to SOC_SYSCTRL + 0x28.

RASC senders use controlled locks, thread IDs, clocks, FIFO space and RPC
arguments. A separate ARM replay receives the resulting packets. Transferring
shared bytes and scheduling either processor are test inputs. The MMIO store
itself has no modeled effect. No physical IRQ, counter reset or bus latency
is measured. The 3882 x 2912 A1 geometry is a control.
"""

import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import unicorn

from rasc_frame_validation import LOAD_BASE
from rasc_level_selection import LevelMachine
from replay_avc_clock_probe import RPC
from replay_avc_counter_config import SYS
from replay_avc_input_release import INPUT_REPLY, NOTICE, SHARED
from replay_avc_yc_group import CORE, ENGINE
from replay_encoder_completion import Completion, INPUT_FIFO, JOB, STATUS_FIFO
from replay_encoder_surfaces import exercise as read_surfaces
from replay_movie_events import read_segments_and_profile
from replay_rasc_encoder_height import (
    build_decoder,
    program_decoder,
    read_program_region,
)

DATA = 0x620000
END = 0xF000
TAG = SYS + 0x28
OUTPUT = 0x1007E000


class Sender(LevelMachine):
    def __init__(self, raw, decode, shift):
        self.pc = None
        self.events = []
        self.shift = shift

        def trace(pc):
            self.pc = pc
            return decode(pc)

        super().__init__(raw, trace)
        self.regs = {f"r{i}": 0 for i in range(14)}
        self.regs.update(sp=0x640000, lr=LOAD_BASE + END)
        for a, n in [
            (SYS, 128),
            (SHARED, 0x1000),
            (CORE, 256),
            (RPC, 256),
            (LOAD_BASE + 0x39000, 0x1000),
            (0x46000, 0x2000),
        ]:
            self.memory.update(dict.fromkeys(range(a, a + n), 0))
        # Let current context take the local uncontended lock path.
        self.put(SYS + 0x38, 4, 16)

    def access(self, op, addr, v):
        if self.pc is not None and (
            SYS <= addr < SYS + 0x100
            or ENGINE <= addr < ENGINE + 0x400
            or addr in (INPUT_REPLY, NOTICE, OUTPUT, RPC, RPC + 12)
            or CORE + 0x124 <= addr < CORE + 0x134
        ):
            self.events.append((self.pc, op, addr, v))

    def get(self, a, w):
        v = super().get(a, w)
        self.access("r", a, v)
        return v

    def put(self, a, w, v):
        self.access("w", a, v)
        super().put(a, w, v)

    def advance(self, begin, end):
        # Stop before the exact instruction at end. Supply task number zero
        # and skip mtcr 0xe writes, with no inference about their ordering.
        controls = {
            self.shift + x
            for x in (0xAC0F, 0xACA6, 0xAEE6, 0xAEF5, 0xAF0B, 0xAF1A, 0xB478, 0xB49A)
        }
        for _ in range(16):
            self.run(begin, controls | {end}, budget=10000)
            pc = self.exit_pc
            if pc == end:
                self.pc = None
                return
            n, s = self.decode(pc)
            op, arg = s.split()
            if op == "mfcr":
                r, id_ = arg.split(",")
                assert id_ == "0x12"
                self.regs[r] = 0
            else:
                assert op == "mtcr" and arg.endswith(",0xe")
            begin = pc + n
        raise AssertionError("unexpected control flow")

    def check(self):
        assert not any(
            a in (SYS + 0x20, SYS + 0x24)
            or ENGINE <= a < ENGINE + 0x400
            or CORE + 0x124 <= a < CORE + 0x134
            for _, _, a, _ in self.events
        )
        return [pc for pc, op, a, v in self.events if (op, a, v) == ("w", TAG, 1)]


def fifo(raw, decode, shift, host):
    m = Sender(raw, decode, shift)
    host.register(0, serial=42)
    host.start_vpu_jobs(0)
    words = host.submit_records[JOB[0]]
    for i, v in enumerate(words):
        m.put(DATA + 4 * i, 4, v)
    for a in (INPUT_REPLY, NOTICE):
        m.put(a, 2, 0)
        m.put(a - 4096, 2, 0)
    m.put(0x46544 if shift else 0x47144, 4, 1)
    m.regs["r0"] = DATA
    m.put(INPUT_REPLY - 4096, 2, 18)
    start = 0x67C9 if shift else 0x4086
    free = 0xAC4C + shift
    bell = 0xACB2 + shift
    m.advance(start, 0xAC5E + shift)
    assert (m.regs["r3"], m.regs["r0"]) == (18, 19)
    m.advance(0xAC5E + shift, free)
    assert not m.check() and m.get(INPUT_REPLY, 2) == 0
    m.put(INPUT_REPLY - 4096, 2, 19)
    m.advance(free, bell)
    assert not m.check() and m.get(INPUT_REPLY, 2) == 19
    payload = [m.get(INPUT_REPLY + 16 + 4 * i, 4) for i in range(19)]
    assert payload == [0x480BB9, *words]
    m.advance(bell, 0xAC95 + shift)
    assert m.check() == [bell] and m.get(NOTICE, 2) == 0
    copied = []

    def after(cpu, pc, size, opaque):
        assert host.get(0x01C4DC18, "18I") == tuple(words)
        assert host.get(words[0] + 0x7A0C, "I") == (42,)
        copied.append(pc)

    h = host.cpu.hook_add(unicorn.UC_HOOK_CODE, after, begin=0x012083C0, end=0x012083C0)
    host.fifo(INPUT_FIFO, 8, payload[0] & 0xFFFF, payload[1:])
    host.call(0x012078AC)
    assert not copied
    m.advance(0xAC95 + shift, END)
    notices = m.get(NOTICE + 16, 4)
    assert notices == 0x7D5 and m.get(NOTICE, 2) == 1
    host.fifo(STATUS_FIFO, 0, notices, ())
    host.call(0x012078AC)
    host.cpu.hook_del(h)
    assert copied == [0x012083C0] and not host.free_requests
    assert m.check() == [bell, bell]
    order = [(pc, a, v) for pc, op, a, v in m.events if op == "w"]
    assert order == [
        (0xAC95 + shift, INPUT_REPLY, 19),
        (bell, TAG, 1),
        (0xAC95 + shift, NOTICE, 1),
        (bell, TAG, 1),
    ], order
    return dict(
        size=[host.width, host.height],
        input_entry=hex(start),
        serial=42,
        job=hex(words[0]),
        yc=hex(host.translate(words[7])),
        blocked_at_free_words=18,
        writes=[[hex(pc), hex(a), v] for pc, a, v in order],
        arm_before_status=0,
        notice=hex(notices),
        arm_after_copy=hex(copied[0]),
        released_yc=False,
    )


def extra_fifo(raw, decode, shift, base):
    # Controlled payloads in the other two wrappers. Start at the last slot
    # so the header wraps, with the host consumer at an unrelated index.
    m = Sender(raw, decode, shift)
    m.put(base, 2, 0x3FB)
    m.put(base - 4096, 2, 32)
    if base == OUTPUT:
        begin = 0xACB6 + shift
        header = (40 << 16) | 0xBBA
        payload = list(range(10))
        m.regs.update(r0=header, r1=DATA)
        src = DATA
    else:
        begin = 0xACE8 + shift
        header = (76 << 16) | 0x7E0
        payload = [3, *range(18)]
        m.regs.update(r0=DATA)
        m.put(DATA, 4, 0x7E0)
        m.put(DATA + 4, 4, 76)
        src = DATA + 8
    for i, v in enumerate(payload):
        m.put(src + 4 * i, 4, v)
    m.advance(begin, END)
    assert m.get(base + 16 + 0x3FB * 4, 4) == header and m.get(base, 2) == len(payload)
    assert [m.get(base + 16 + 4 * i, 4) for i in range(len(payload))] == payload
    assert m.check() == [0xACB2 + shift]
    assert [(a, v) for pc, op, a, v in m.events if op == "w"] == [
        (base, len(payload)),
        (TAG, 1),
    ]
    return dict(
        base=hex(base),
        sender=hex(begin),
        header=hex(header),
        words=1 + len(payload),
        writes_28=1,
    )


def arm_rpc(host, m, kind):
    address = host.get(0x01B08FBC, "I")[0]
    bell = host.get(0x01B08FD0, "I")[0] + 0x220
    host.cpu.mem_write(address, bytes(m.get(RPC + i, 1) for i in range(24)))
    events = []

    def record(cpu, op, a, size, v, opaque):
        if a in (address, bell):
            events.append((host.read("pc"), a, v))

    hook = host.cpu.hook_add(unicorn.UC_HOOK_MEM_WRITE, record)
    try:
        host.call(0x012078AC)
    finally:
        host.cpu.hook_del(hook)
    state, returned, size, value = host.get(address, "4I")
    assert state == 2 and returned == kind and size == (4 if kind in (2, 3) else 0)
    ack = {1: 0x12079A8, 2: 0x12063B4, 3: 0x12063B4, 4: 0x1207C04}[kind]
    door = {1: 0x12079D0, 2: 0x12063DC, 3: 0x12063DC, 4: None}[kind]
    assert events == [(ack, address, 2)] + ([(door, bell, 1)] if door else []), events
    m.put(RPC, 24, int.from_bytes(host.cpu.mem_read(address, 24), "little"))
    return hex(ack), hex(door) if door else None, value


def rpc(raw, decode, shift, host, kind):
    m = Sender(raw, decode, shift)
    # Resume at the actual request packer after acquiring the RPC lock.
    # The short text and the three non-text requests are test inputs.
    if kind == 1:
        m.put(RPC + 12, 7, int.from_bytes(b"0 0 X\n\0", "little"))
    m.regs.update(r12=RPC, r11=0x1000, r13=0x4000000, r10=0, r9=0x16)
    if kind in (3, 4):
        m.regs.update(r12=0x1000, r11=0x4000000, r13=0x1000)
    entry, call, returned, size = {
        1: (0xB051, 0xB063, False, 8),
        2: (0xB160, 0xB178, True, 12),
        3: (0xB1CD, 0xB1DF, True, 8),
        4: (0xAF5D, 0xAF6B, False, 4),
    }[kind]
    after = call + shift + decode(call + shift)[0]
    bell = (0xAEFD if returned else 0xAF22) + shift
    m.advance(entry + shift, bell)
    assert not m.check() and [m.get(RPC + i, 4) for i in (0, 4, 8)] == [1, kind, size]
    m.put(SYS + 4, 4, 0xFFFFFFF0)
    m.put(CORE + 0x24, 4, 200)
    poll = 0xAED7 + shift
    m.advance(bell, poll)
    assert m.check() == [bell]
    assert m.get(CORE + 0x24, 4) == 216
    # No new write when the host has not acknowledged, including a delayed retry.
    for state in (1, 0):
        m.put(RPC, 4, state)
        m.advance(poll, 0xAED3 + shift)
        m.advance(0xAED3 + shift, poll)
        assert m.check() == [bell] and m.get(RPC, 4) == state
    m.put(RPC, 4, 1)
    ack, notify, value = arm_rpc(host, m, kind)
    m.put(SYS + 4, 4, 0x20)
    m.advance(poll, after)
    assert m.get(RPC, 4) == 0 and m.check() == [bell]
    assert m.get(CORE + 0x24, 4) == 248
    assert [pc for pc, op, a, v in m.events if a == SYS + 4] == [
        0xB488 + shift,
        0xB4AA + shift,
    ]
    assert [v for pc, op, a, v in m.events if a == RPC] == [1, 1, 0, 2, 0]
    loads = [
        v
        for pc, op, a, v in m.events
        if a == RPC + 12
        and op == "r"
        and pc >= (0xAEC1 + shift)
        and pc < (0xAF2A + shift)
    ]
    assert loads == ([value] if returned else [])
    if returned:
        assert m.regs["r0"] == value
    return dict(
        kind=kind,
        request_bytes=size,
        call=hex(call + shift),
        store=hex(bell),
        arm_ack=ack,
        arm_session_write=notify,
        poll=hex(poll),
        test_states=[1, 0, 2],
        after_ack_state=0,
        rpc_return_word=hex(value) if returned else None,
        controlled_wait_ticks=48,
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
    region = read_program_region(args.dat)
    results = {}
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        for codec, off, shift in (("AVC", 0x68000, 0), ("HEVC", 0, 0x1930)):
            length = int.from_bytes(region[off + 0x60 : off + 0x64], "little")
            raw = region[off : off + length]
            decode = program_decoder(lib, raw)
            outputs = {}
            for mode in ("stock_5E", "A1_custom_crop_and_target_3882x2912"):
                frames = read_surfaces(segments, profile, mode, 2)["result"]
                host = Completion(segments, frames, codec)
                outputs[mode] = fifo(raw, decode, shift, host)
                if mode == "stock_5E":
                    calls = [rpc(raw, decode, shift, host, k) for k in range(1, 5)]
            results[codec] = dict(
                fifo=outputs,
                rpc=calls,
                wrap=[extra_fifo(raw, decode, shift, v) for v in (OUTPUT, NOTICE)],
            )
    print(
        json.dumps(dict(scope=__doc__, sysctrl_write=hex(TAG), cases=results), indent=2)
    )


if __name__ == "__main__":
    main()
