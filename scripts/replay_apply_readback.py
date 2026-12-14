"""Replay GFX100S 2.13 device reads with host-supplied MMIO responses.

Keep the reader, the register selection and the comparisons in the ARM program.
The injected values test software dependencies only. They do not establish what
a sensor would return or when any setting would affect pixels.
"""

import argparse
from collections import deque
import json
from pathlib import Path

import unicorn as uc

from replay_movie_events import read_segments_and_profile
from replay_order_raw import ExitRaw, RawSwitch, TARGETS
from replay_transition_start import DISPLAY, LR, PC, R0, Switch
from transition_checks import window

READ = 0x024F718C
RX = 0xFFF6C240
CHECK = {0x5E: 0x91, 0xA1: 0xAA}


class Readback:
    """Mix in before Switch or its derivatives to execute the native reader."""

    def __init__(self, *args):
        super().__init__(*args)
        self.read_key = None
        self.reads = []
        self.replies = {0x40: 0xFF, 0x41: 0x0F}
        self.cpu.hook_add(uc.UC_HOOK_MEM_READ, self.receive_word, begin=RX - 28, end=RX)
        for pc in (
            0x023937C0,
            0x02393870,
            0x023938B0,
            0x024F71C4,
            0x024F71EC,
            0x02504468,
        ):
            self.cpu.hook_add(uc.UC_HOOK_CODE, self.observe_read, begin=pc, end=pc)

    def hook(self, cpu, pc, size, data):
        if pc != READ:
            return super().hook(cpu, pc, size, data)
        # Bypass Switch's return-value stub; do not change any ARM register.
        assert self.read_key is None
        self.read_key = cpu.reg_read(R0)
        self.rx = []
        self.idles = 0
        self.packet_seen = False

    def receive_word(self, cpu, access, addr, size, value, data):
        assert self.read_key is not None and self.packet_seen
        assert size == 4 and cpu.reg_read(PC) == 0x0005AFE0
        assert self.idles == 5 and addr == RX - 4 * len(self.rx)
        if addr == RX:
            answer = self.replies[self.read_key]
            v = answer.popleft() if isinstance(answer, deque) else answer
        else:
            v = 0xC0 + len(self.rx)
        assert 0 <= v <= 255
        self.rx.append(v)
        # Distinct bytes on other lanes and in the other seven registers.
        self.put(addr, "I", 0xA5005A3C | v << 16)

    def observe_read(self, cpu, pc, size, data):
        r0 = cpu.reg_read(R0)
        if pc == 0x02504468:
            (lo, a), (hi, b) = self.reads[-2:]
            assert (lo, hi) == (0x40, 0x41)
            assert self.get(cpu.reg_read(R0 + 4) + 0x20, "H") == (a | b << 8,)
            return
        key = self.read_key
        assert key is not None
        if pc == 0x023937C0:
            assert cpu.reg_read(LR) == 0x024F71C4
            assert self.batches[-1] == [(0x4F, 8)]
            assert self.get(r0) == (key,)
            self.buffer = r0 + 4
        elif pc == 0x02393870:
            assert r0 == 0x028F2000
            assert cpu.mem_read(r0, 3) == b"\x82" + key.to_bytes(2, "big")
            self.packet_seen = True
        elif pc == 0x023938B0:
            busy = self.get(cpu.reg_read(R0 + 11) - 0x20, "B")[0]
            self.idles = 0 if busy else self.idles + 1
        elif pc == 0x024F71C4:
            assert r0 == 0 and len(self.rx) == 8
            assert cpu.mem_read(self.buffer, 8) == bytes(self.rx)
        else:
            assert self.batches[-1] == [(0x4F, 0)]
            assert r0 == self.rx[0]
            self.reads.append((key, r0))
            self.read_key = None


class LogReads(Readback):
    def transition(self, direct):
        result = super().transition(direct)
        old = [b for b in self.batches if len(b) == 255]
        assert len(old) == 2 and all(window([b]) == (83, 972) for b in old)
        self.previous = dict(old[-1])
        assert self.previous[1] == 0xB1
        return result

    def observe_read(self, cpu, pc, size, data):
        super().observe_read(cpu, pc, size, data)
        if pc == 0x024F71EC and hasattr(self, "events"):
            self.events.append("read_%02x_%02x" % self.reads[-1])


class Immediate(LogReads, ExitRaw):
    pass


class Deferred(LogReads, RawSwitch):
    pass


def case(firmware, mode, scenario):
    immediate = scenario in ("match", "retry")
    retry = scenario == "retry"
    m = (Immediate if immediate else Deferred)(*firmware)
    m.replies[1] = CHECK[mode]
    if immediate:
        m.states = []
        m.mode, m.model = mode, mode == 0xA1
        m.start(False, m.model)
        m.put(DISPLAY, "B", 4)
        m.transition(False)
        assert m.states[-1] == ("0x15e4", 2)
        m.monitor()
        m.clear()
    else:
        m.prepare(mode, mode == 0xA1, scenario == "162e")
    assert m.reads == [(1, CHECK[mode])] + [(64, 255), (65, 15)] * 3
    cut = len(m.reads)
    # Supply a pair different from the staged 0x0FFF, and a stale key 1
    # for the first attempt only in the retry case.
    m.replies.update({0x40: 0x34, 0x41: 0x12})
    answers = ([m.previous[1]] if retry else []) + ([CHECK[mode]] if immediate else [])
    m.replies[1] = deque(answers)
    if immediate:
        # Drive the same events as Switch.start. A retry intentionally emits
        # two presets, whereas Switch.start requires exactly one.
        m.select(True, m.model)
        assert m.deliver(0x156E, m.packet(0x156E), 0x4A) == 1
        assert m.deliver(0x154F, src=0x52) == 3
        assert m.tick() == 3 and not m.writes
        assert m.tick() == 5
    else:
        if scenario == "1630":
            m.prior_completion()
        for state in (2, 3, 5):
            assert m.tick() == state
            m.drain()
    raw = m.finish()
    assert not m.replies[1] and m.read_key is None
    presets = [b for b in m.batches if len(b) == 255]
    assert len(presets) == 1 + retry
    for b in presets:
        assert window([b]) == TARGETS[mode]
        assert [dict(b)[k] for k in (1, 64, 65)] == [CHECK[mode], 255, 15]
    order = list(m.events)
    pair = ["read_40_34", "read_41_12"]
    preset_event = "preset_%d_%d" % TARGETS[mode]
    relevant = [
        e for e in order if e.startswith(("read_", "preset_")) or e == "ccd_request"
    ]
    if immediate:
        prefix = [e for v in answers for e in (preset_event, f"read_01_{v:02x}")]
        prefix += pair
    else:
        assert order.index("receive_" + scenario) < order.index(preset_event)
        prefix = pair + [preset_event] + pair * 2
    assert relevant == prefix + ["ccd_request"] + pair * 2
    assert order[-1] == "1549_ready"
    observed = m.reads[cut:]
    assert observed == [(1, v) for v in answers] + [(64, 52), (65, 18)] * (
        3 if immediate else 5
    )
    assert not m.stubs[hex(READ)]
    return dict(
        mode=hex(mode),
        synthetic_movie_row=m.model,
        scenario=scenario,
        key_01_in_preset=hex(CHECK[mode]),
        window_06_09=TARGETS[mode],
        reads=observed,
        order=order,
        raw=raw,
    )


def manual_reads(firmware):
    """Request four keys separately in an isolated emulation, with no movie."""
    m = ReadbackProbe(*firmware)
    examples = []
    for start, rows in [(83, 972), (1143, 2208), (83, 2912)]:
        supplied = start.to_bytes(2, "little") + rows.to_bytes(2, "little")
        m.replies.update(enumerate(supplied, 6))
        got = bytes(m.call(READ, k) for k in range(6, 10))
        assert got == supplied
        assert m.reads[-4:] == list(enumerate(supplied, 6))
        examples.append(dict(host_fields=[start, rows], returned_bytes=got.hex()))
    return examples


class ReadbackProbe(Readback, Switch):
    """Assert the status check only inside the isolated negative control."""

    busy = False
    checking = False

    def ready(self, cpu, access, addr, size, value, data):
        if self.checking and addr == 0xFFF6C204:
            self.put(addr, "I", 1)
            return
        super().ready(cpu, access, addr, size, value, data)

    def observe_read(self, cpu, pc, size, data):
        if self.busy:
            if pc == 0x023937C0:
                assert cpu.reg_read(R0) + 4 == self.buffer
                self.checking = True
            elif pc == 0x024F71C4:
                self.checking = False
                assert cpu.reg_read(R0) == 0x81 and not self.packet_seen and not self.rx
                return
            elif pc == 0x024F71EC:
                assert self.batches[-1] == [(0x4F, 0)]
                assert cpu.reg_read(R0) == self.get(self.buffer, "B")[0]
                self.read_key = None
                return
        super().observe_read(cpu, pc, size, data)


def busy_reads(firmware):
    """Two manual calls with the same SP. No claim about stack reuse in a movie."""
    m = ReadbackProbe(*firmware)
    results = []
    for value in (0x91, 0xAA, 0xB1):
        m.busy = False
        m.replies[1] = value
        assert m.call(READ, 1) == value
        m.busy = True
        stale = m.call(READ, 6)
        assert stale == value and not m.rx and not m.packet_seen
        results.append(
            dict(prior_key_1=value, busy_key_6_result=stale, driver_rc="0x81")
        )
    return results


def replay(firmware):
    return dict(
        scope=__doc__,
        assumptions="Host provides idle status, task scheduling, read values and successful RAW callbacks. A1 uses the modeled movie row and pool. Manual reads are separate host calls, never part of movie startup.",
        cases=[
            case(firmware, mode, scenario)
            for mode in CHECK
            for scenario in ("match", "retry", "162e", "1630")
        ],
        manual_reads=manual_reads(firmware),
        busy_manual_same_stack=busy_reads(firmware),
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
