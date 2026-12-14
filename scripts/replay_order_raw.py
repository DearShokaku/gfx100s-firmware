"""Order the movie preset, first CCDIF request and RAW notification in 2.13.

The host schedules two task queues, callback inputs and successful device status.
A1 is a temporary lookup override. Its positive control also supplies the movie
flags, dual-plane row and a six-slot pool. No sensor pixels or time are modeled.
"""

import argparse
from collections import deque
import json
from pathlib import Path
import struct

import unicorn

from order_checks import TARGETS, first_slot
from replay_order_display import POST, joined, observe, register
from ready_pool import layout, PREFIX, PITCH
from replay_movie_events import read_segments_and_profile
from replay_order_sender import DisplayHandoff, display
from replay_ready_single import DIRECTORY, TYPE
from replay_slot_geometry import MODE_ROWS, GEOMETRY
from replay_transition_start import Switch, DISPLAY, PACKET, PC, LR, RAM
from transition_checks import timing, window

D = 0x032BD278
DEV = 0x02D91F80
B = 0x035179B8
SLOT = 0x03440E90
EVENT = 0x02F3CDC8
CACHE = 0x02C450FC
PORT = 0xFFF6C000
BANK = RAM + 0x4000
# Synthetic device responses for the startup path after CCDIF was requested.
POLLS = {
    0xFFF50000: (0x011C0F88, 1),
    0xFFF70000: (0x011B8170, 1),
    0xFFF702E8: (0x011B8188, 0x10000),
}


class RawSwitch(Switch):
    def prepare(self, mode, model=False, fast=False):
        self.mode = mode
        self.model = model
        assert not model or mode == 0xA1
        self.start(False, mode == 0xA1)
        assert self.transition(False)["preset_fields"] == [(83, 972)] * 2
        self.put(DISPLAY, "B", 4)
        self.put(D + 0x29, "B", int(fast))
        # State 4 needs both display callback handles before registering
        # the acquisition pair. With an empty registry the display cleanup
        # can otherwise drop the only registered acquisition callback.
        for i, fn in enumerate((0x0251B244, 0x0251B428)):
            assert self.call(0x01327850, i, fn, 1, D + 4 * i) == 0
        record = self.start(True, mode == 0xA1)
        assert record["packet_fb"] == 0 and record["state"] == 2
        assert self.get(CACHE, "B") == (0x7E,)
        assert self.get(0x02DA5730, "2I") == (self.count, SLOT)
        assert self.get(B + 0x5C8, "I") == (self.count,)
        self.clear()
        self.monitor()

    def monitor(self):
        self.writes = []
        self.events = []
        self.pending = deque()
        self.cpu.hook_add(
            unicorn.UC_HOOK_MEM_WRITE, self.ccd, begin=PORT + 0x40, end=PORT + 0x90
        )
        self.cpu.hook_add(unicorn.UC_HOOK_MEM_WRITE, self.cache, begin=CACHE, end=CACHE)
        for addr in POLLS:
            self.cpu.hook_add(unicorn.UC_HOOK_MEM_READ, self.poll, begin=addr, end=addr)
        self.cpu.ctl_flush_tb()

    def cache(self, cpu, access, addr, size, value, data):
        assert cpu.reg_read(PC) == 0x02508D2C and size == 1 and value == self.mode
        self.events.append(f"cache_{value:#x}")

    # Optional service selector for replays that provide the kernel objects.
    native_service = None

    def hook(self, cpu, pc, size, data):
        if self.native_service is not None and self.native_service(pc):
            return
        super().hook(cpu, pc, size, data)
        if not hasattr(self, "events"):
            return
        if pc == 0x012B6C9C and self.out[-1][0] in (0x1630, 0x162E):
            self.events.append(f"post_{self.out[-1][0]:04x}")
        if pc in (0x023939D8, 0x023936B0):
            batch = self.batches[-1]
            if len(batch) == 255:
                self.events.append("preset_%d_%d" % window([batch]))
            else:
                assert all(not 6 <= key <= 9 for key, _ in batch)

    def select(self, record, replace):
        selected = super().select(record, replace)
        if not record:
            return selected
        # Supply the route and the address/event tables to the 0x156E
        # producer. The receiver imports them and calls 0x024D0564 itself.
        self.put(0x02FECD64, "B", 3)
        self.put(DEV, "B", 3)
        self.task = 0x20
        self.call(0x0232CF20, BANK - 16)
        self.task = 0x4A
        assert self.get(BANK + 0x400) == (10,)
        self.count = 10
        if self.model:
            row = MODE_ROWS + 12 * 0xA1
            assert self.get(row + 1, "BBxH") == (30, 2, 0xA040)
            self.put(row + 2, "B", 3)
            self.put(row + 4, "H", 0xA046)
            self.put(GEOMETRY + 30 * 32, "8I", 0, 16, 28, 3968, 0, 44, 2912, 3882)
            pool = layout(2912, PREFIX)
            self.count = pool["count"]
            assert self.count == 6
            self.put(BANK + 0x400, "I", self.count)
            self.put(DIRECTORY + 8 * (3 * 33 + TYPE), "H2xI", self.count, RAM + 0x6000)
            for k, (base, size) in enumerate(pool["regions"]):
                self.put(BANK + 16 * k, "QI", base + PREFIX, size - PREFIX)
                self.put(RAM + 0x6000 + 48 * k + 16, "QI", base, size)
        self.cpu.mem_write(PACKET + 0x178, bytes(self.cpu.mem_read(BANK, 0x408)))
        self.put(
            PACKET + 0x11C, "11I", self.count, *[EVENT + 0x7FE0 * k for k in range(10)]
        )
        return selected

    def poll(self, cpu, access, addr, size, value, data):
        lr, response = POLLS[addr]
        if cpu.reg_read(LR) == lr:
            self.put(addr, "I", response)

    def ccd(self, cpu, access, addr, size, value, data):
        assert cpu.reg_read(PC) == 0x0005AF98 and size == 4
        self.writes.append((addr - PORT, value))
        if addr == PORT + 0x40 and value == 1:
            self.events.append("ccd_request")

    def tick(self):
        # Use the live callback list; do not inject an independent 0x1540.
        self.task = 0x4F
        assert self.get(0x01B0992C) == (0x024D0B44,)
        n = len(self.out)
        self.call(0x01327520)
        assert self.out[n] == (0x1540, 0x4F, 0x4F, b"")
        state = self.deliver(0x1540)
        self.events.append("1540_state_" + str(state))
        self.pending.extend(x for x in self.out[n:] if x[2] == 0x50)
        return state

    def drain(self):
        while self.pending:
            packet = self.pending.popleft()
            n = len(self.out)
            self.events.append(f"receive_{packet[0]:04x}")
            display(self, packet)
            self.pending.extend(x for x in self.out[n:] if x[2] == 0x50)

    def prior_completion(self):
        # Same host-supplied clients and completion mask as the display replay.
        self.task = 0x50
        self.put(D + 0xF8E, "B", 1)
        self.put(D + 0xC, "I", 1)
        sites, _ = observe(self)
        register(self)
        joined(self, sites, False)
        assert self.out == [POST] and 0x0251B608 in sites
        self.pending.append(self.out[-1])

    def clock(self, count):
        """Exercise the registered display callback with a synthetic clock."""
        self.task = 0x50
        self.put(0x0005C104, "I", count)
        self.events.append(f"clock_{count}")
        n = len(self.out)
        self.call(0x0126FB6C)
        sent = [x for x in self.out[n:] if x[2] == 0x50]
        assert [x[0] for x in sent] == (
            [0x1630, 0x15E5] if count in (103, 111) else [0x15E5]
        )
        self.pending.extend(sent)
        self.drain()

    def finish(self, between=False):
        """Drive the registered success handler twice, stopping at RAW ready bit 1."""
        self.task = 0x4F
        assert self.get(DEV + 8, "B3xI") == (1, 0x024D4A20)
        assert self.get(DEV + 0x1C0, "B") == (1,)
        assert self.get(SLOT + 0x30, "B3xI") == (2, 0)
        handler = self.get(DEV + 0x58)[0]
        assert handler == 0x0235D498
        n = len(self.out)
        self.call(handler)
        self.events.append("success_1")
        assert self.get(DEV + 0x232, "B") == (1,)
        assert len(self.out) == n and self.get(SLOT + 0x30, "B") == (2,)
        if between:
            self.clock(111)
            self.task = 0x4F
            n = len(self.out)
        self.call(handler)
        self.events.append("success_2")
        assert self.get(DEV + 0x232, "B") == (0,)
        assert self.get(SLOT + 0x30, "B3xI") == (3, 0)
        (packet,) = self.out[n:]
        assert packet[:3] == (0x1549, 0x4F, 0x4F)
        payload = packet[3]
        primary = struct.unpack_from("<Q", payload)[0]
        assert primary == self.get(SLOT, "Q")[0] == 0xC0DF2000
        assert self.deliver(0x1549, payload) == 5
        self.events.append("1549_ready")
        assert self.get(SLOT + 0x30, "B3xI") == (3, 0x10)
        assert self.get(B + 0x5F4, "B") == (1,)
        assert self.get(EVENT) == (0,)
        secondary = self.get(EVENT + 8, "Q")[0]
        assert secondary == self.get(SLOT + 0x18, "Q")[0] == 0xBB020080
        rows = 2912 if self.model else 2204
        assert self.get(EVENT + 0x18, "2I") == (PITCH, PITCH * rows)
        port = dict(self.writes)
        assert (port[0x50], port[0x84], port[0x8C]) == (primary, secondary, PITCH)
        assert port[0x7C] == rows
        return dict(
            primary=hex(primary),
            secondary=hex(secondary),
            pitch=PITCH,
            rows=rows,
            ready_mask=self.get(B + 0x5F4, "B")[0],
        )


def case(firmware, mode, model, scenario):
    m = RawSwitch(*firmware)
    direct = scenario in ("direct", "late", "recover")
    early = scenario in ("early", "recover")
    short = scenario == "clock_short"
    timed = scenario.startswith("clock_")
    m.prepare(mode, model, direct)
    active = mode == 0x5E or model
    assert m.get(B + 0x5BC, "B") == (int(active),)
    if early or scenario == "queued":
        m.prior_completion()
        if early:
            m.drain()
    if timed:
        m.task = 0x50
        assert m.call(0x02389390, 0, 0x02519A9C) == 0
    for k, expected in enumerate((2, 3 if active else 4, 5)):
        count = 100 + (k * 1001) // 240
        if timed:
            m.put(0x0005C104, "I", count)
        assert m.tick() == expected
        if k == 0:
            assert m.get(CACHE, "B") == (mode,)
            assert [x[0] for x in m.pending] == (
                [0x1630] * int(scenario == "queued")
                + [0x15E3] * (1 + int(early))
                + [0x162E]
            )
            assert len(m.bus) == 20 and timing(m.bus[:10]) == timing(m.bus[10:])
            assert timing(m.bus[:10])[1] == 3003000
        if k < 2:
            assert not m.writes
        if k == 0 and short:
            m.put(0x01A46189, "B", 1)
            m.put(0x01A46193, "B", 2)
            m.put(D + 0xF95, "B", 1)
        if scenario != "late":
            m.drain()
        if timed:
            applied = short and k > 0
            assert m.get(D + 0xF80, "II") == (
                103 if applied else 100,
                20 if short else 100,
            )
            assert m.get(D + 0xF91, "BB") == (int(applied), int(applied))
            m.clock(count)
            if short and k == 0:
                m.clock(102)
                m.clock(103)
    if timed and not short:
        m.clock(110)
        if scenario == "clock_before":
            m.clock(111)
    if active:
        assert "ccd_request" in m.events
        raw = m.finish(scenario == "clock_between")
    else:
        assert not m.writes
        raw = None
    if scenario == "late":
        m.drain()
    if scenario == "clock_after":
        m.clock(111)
    cache = f"cache_{mode:#x}"
    assert [e for e in m.events if e.startswith("cache_") or e == "post_162e"] == [
        cache,
        "post_162e",
        cache,
    ]
    if early or scenario == "queued":
        assert m.events.index("post_1630") < m.events.index(cache)
        assert (m.events.index("receive_1630") < m.events.index(cache)) == early
    fields = [window([b]) for b in m.batches if len(b) == 255]
    expected = [(83, 972)] if early else []
    if scenario not in ("none", "early"):
        expected.append(TARGETS[mode])
    assert fields == expected
    verdict = first_slot(mode, m.events)
    order = {
        "none": "no_window",
        "early": "stale_or_wrong",
        "late": "after_ready",
        "clock_before": "after_request",
        "clock_between": "after_first_success",
        "clock_after": "after_ready",
    }.get(scenario, "before_request")
    assert verdict == dict(order=order if active else "no_request", resent_972=early)
    return dict(
        mode=hex(mode),
        model=model,
        scenario=scenario,
        display_29=int(direct),
        order=m.events,
        raw=raw,
        windows_06_09=fields,
        submission=verdict,
    )


class ExitRaw(RawSwitch, DisplayHandoff):
    """Keep task 0x50 active through the two standby exit messages."""


def immediate(firmware, mode):
    m = ExitRaw(*firmware)
    m.states = []
    m.mode = mode
    m.model = mode == 0xA1
    m.start(False, m.model)
    m.put(DISPLAY, "B", 4)
    assert m.transition(False)["preset_fields"] == [(83, 972)] * 2
    assert m.states[-1] == ("0x15e4", 2)
    m.monitor()
    record = m.start(True, m.model, a1_record_state=3)
    assert record["packet_fb"] == 1 and record["state"] == 3
    assert record["fresh_program"]["fields_06_09"] == TARGETS[mode]
    assert m.get(CACHE, "B") == (0x7E,)
    assert m.tick() == 3 and not m.writes
    assert m.tick() == 5
    raw = m.finish()
    assert m.get(CACHE, "B") == (0x7E,)
    assert m.events == [
        "preset_%d_%d" % TARGETS[mode],
        "1540_state_3",
        "ccd_request",
        "1540_state_5",
        "success_1",
        "success_2",
        "1549_ready",
    ]
    return dict(
        mode=hex(mode),
        model=m.model,
        display_after_message=m.states,
        order=m.events,
        cached_mode_at_ready=hex(m.get(CACHE, "B")[0]),
        on_154f=record["fresh_program"],
        raw=raw,
    )


def replay(firmware):
    cases = [
        case(firmware, mode, model, scenario)
        for mode, model in [(0x5E, False), (0xA1, True)]
        for scenario in (
            "direct",
            "late",
            "none",
            "early",
            "queued",
            "recover",
            "clock_short",
            "clock_before",
            "clock_between",
            "clock_after",
        )
    ]
    cases.append(case(firmware, 0xA1, False, "direct"))
    return dict(
        scope=__doc__,
        controls="All cases pass through 0x7E. Early, queued and recover use simulated display completions to generate 0x1630. Late defers display delivery. Clock cases run a registered callback at host-selected times. Success notifications are synthetic.",
        immediate=[immediate(firmware, mode) for mode in (0x5E, 0xA1)],
        cases=cases,
    )


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Enable assertions to validate this replay")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(replay(read_segments_and_profile(parser.parse_args().dat)), indent=2)
    )
