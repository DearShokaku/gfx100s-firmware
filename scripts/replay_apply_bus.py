"""Follow standby display callbacks, a 255-entry queue and the first RAW request.

Device status, descriptor addresses, scheduled callbacks and read replies are
host inputs. A1 uses the simulated movie row and six-slot pool. A device idle
indication and a matching mode byte do not establish an applied pixel window.
"""

import argparse
from itertools import permutations
import json
from pathlib import Path
import struct

import unicorn as uc

from apply_checks import classify_transfer, compare_window
from order_checks import TARGETS
from replay_apply_exit import ExitRaw, HISTORY
from replay_apply_prepare import prepare_joined
from replay_apply_readback import Readback, CHECK
from replay_movie_events import read_segments_and_profile
from replay_order_display import DEVICE, CALLBACK
from replay_order_raw import RawSwitch
from replay_order_sender import D, display
from replay_transition_start import DISPLAY, LR, PC, R0, RAM, Switch
from transition_checks import window, preset

PORT = 0xFFF6C200
BUFFER = 0x028F2940
HANDLE = 0x02A5F4D4


class PollLimit(Exception):
    """Stop observing a deliberately busy port. Not a firmware timeout."""


class Joined(Readback, RawSwitch, ExitRaw):
    live = False

    def arm_exit(self):
        # The unchanged registration from the first callback must survive.
        assert self.get(HISTORY, "B") == (4,)
        assert self.get(DEVICE + 0x23C) == (CALLBACK,)

    def call(self, entry, *args):
        if entry != 0x024187CC:
            return super().call(entry, *args)
        item = self.out[-1]
        if self.warm:
            # The standby 0x162E supplied the state for a direct 0x14E7.
            self.register_exit()
            display(self, item)
            assert self.out[-1][:3] == (0x14E7, 0x50, 0x4A)
            self.first = dict(
                messages=["0x14e7"], display_after=self.get(DISPLAY, "B")[0]
            )
        else:
            self.first = prepare_joined(
                self, item, self.mode, ExitRaw.register_exit, self.order
            )
        assert self.first["display_after"] == 4
        return 0

    def ccd(self, cpu, access, addr, size, value, data):
        super().ccd(cpu, access, addr, size, value, data)
        if addr == 0xFFF6C040 and value == 1:
            self.reads_at_request = self.reads[:]

    def watch_batch(self, scenario):
        self.scenario = scenario
        self.port_writes = []
        self.other_status_reads = []
        self.cpu.hook_add(
            uc.UC_HOOK_MEM_READ, self.status_read, begin=PORT + 0x20, end=PORT + 0x23
        )
        self.polls = []
        self.rc = self.cleanup = self.wrapper = None
        self.key_check = []
        self.cpu.hook_add(uc.UC_HOOK_MEM_WRITE, self.port, begin=PORT, end=PORT + 0x20)
        for pc in (
            0x023939D8,
            0x02393A60,
            0x0250A454,
            0x0250A46C,
            0x024FC15C,
            0x02500848,
        ):
            self.cpu.hook_add(uc.UC_HOOK_CODE, self.observe, begin=pc, end=pc)
        self.cpu.ctl_flush_tb()

    def status_read(self, cpu, access, addr, size, value, data):
        self.other_status_reads.append(hex(cpu.reg_read(LR)))

    def observe(self, cpu, pc, size, data):
        r0 = cpu.reg_read(R0)
        if pc == 0x02500848:
            self.key_check.append((cpu.reg_read(R0 + 6), r0))
            self.events.append("key_1_compare")
        elif pc == 0x023939D8:
            if cpu.reg_read(R0 + 1) == 255:
                assert r0 == BUFFER and cpu.reg_read(R0 + 2) == 0 and not self.polls
                assert self.get(HANDLE) == (0,)
                assert (
                    window([preset(cpu.mem_read(BUFFER, 255 * 8))])
                    == TARGETS[self.mode]
                )
                self.live = True
                self.events.append("batch_enter")
        elif self.live:
            if pc == 0x02393A60:
                assert r0 == 0 and self.get(HANDLE)[0] != 0
            elif pc == 0x0250A454:
                self.rc = r0
                self.events.append("batch_return")
            elif pc == 0x0250A46C:
                self.cleanup = r0
                assert self.get(HANDLE) == (0,)
            elif pc == 0x024FC15C:
                self.wrapper = r0
                self.live = False

    def port(self, cpu, access, addr, size, value, data):
        if not self.live:
            return
        assert size == 4 and cpu.reg_read(PC) == 0x0005AF98
        self.port_writes.append((addr - PORT, value))
        if addr == PORT + 4:
            assert self.polls == [0]
            assert self.get(PORT + 0x10) == (BUFFER,)
            assert preset(cpu.mem_read(BUFFER, 255 * 8)) == self.batches[-1]
            self.events.append("port_start")

    def ready(self, cpu, access, addr, size, value, data):
        if not self.live or addr != PORT + 4:
            return super().ready(cpu, access, addr, size, value, data)
        assert cpu.reg_read(LR) == 0x011B648C and size == 4
        n = len(self.polls)
        if n == 33:
            raise PollLimit
        busy = (n == 0 and self.scenario == "entry_busy") or (
            n > 0
            and (self.scenario == "stuck" or (self.scenario == "pulse" and n == 10))
        )
        self.put(addr, "I", int(busy))
        self.polls.append(int(busy))


def standby_input(firmware, mode):
    """Capture argument bytes in a separate, ordinary standby launch."""
    m = Switch(*firmware)
    inputs = []

    def save(cpu, pc, size, data):
        assert cpu.reg_read(R0 + 1) == cpu.reg_read(R0 + 2) == 0
        inputs.append(bytes(cpu.mem_read(cpu.reg_read(R0), 0x30)))

    m.cpu.hook_add(uc.UC_HOOK_CODE, save, begin=0x0250A7D8, end=0x0250A7D8)
    m.start(False, mode == 0xA1)
    (packet,) = inputs
    assert packet[9] == mode
    return packet


def setup(firmware, mode, warm, bit, order):
    m = Joined(*firmware)
    m.mode = mode
    m.model = mode == 0xA1
    m.replies[1] = CHECK[mode]
    m.order = order
    m.warm = warm
    m.put(0xFFF41254, "I", bit << 9)
    m.standby_packet = None
    if warm:
        # Seed a running driver using its original functions, before a
        # deferred standby start. This models prior state, not a power-on.
        ptr = RAM + 0xC200
        m.cpu.mem_write(ptr, standby_input(firmware, mode))
        m.call(0x02509570, 1946)
        m.call(0x02509590, 0)
        m.call(0x0250A7D8, ptr, 0, 0)
        m.call(0x024FD8B8)
        assert m.get(0x0337A4E0, "BB") == (6, 2)
        m.put(DISPLAY, "B", 4)
        assert m.start(False, m.model)["packet_fb"] == 0
        assert m.deliver(0x1540) == 2
        packet = m.out[-1]
        assert packet[:3] == (0x162E, 0x4F, 0x50)
        display(m, packet)
        assert m.get(D + 0x155, "B") == (1,)
        assert m.get(D + 0xF7C) == (1,) and m.get(D + 0xF9B, "B") == (mode,)
        assert packet[3][0x35] == 1 and packet[3][0x70:0x74] == bytes([0, 0, 0, 3])
        m.standby_packet = dict(
            byte35=packet[3][0x35], tail=packet[3][0x70:0x74].hex(), threshold=1
        )
    else:
        m.start(False, m.model)
        m.put(DISPLAY, "B", 4)
    middle = m.transition(bool(bit))
    assert m.states[-2:] == [("0x15d1", 15), ("0x15e4", 2)]
    assert m.get(DISPLAY, "B") == (2,)
    assert m.get(DEVICE + 0x23C) == (0,)
    m.monitor()
    m.reads.clear()
    return m, middle["preset_fields"]


def run(firmware, mode, scenario, bit=0, order="PAB"):
    m, prev = setup(firmware, mode, scenario == "warm", bit, order)
    m.watch_batch(scenario)
    record = None
    try:
        record = m.start(True, m.model, a1_record_state=3)
    except PollLimit:
        assert scenario == "stuck"
    status = classify_transfer(m.port_writes, m.polls, m.rc, m.cleanup)
    assert status == {"entry_busy": "rejected_busy", "stuck": "pending"}.get(
        scenario, "idle_after_start"
    )
    result = dict(
        mode=hex(mode),
        scenario=scenario,
        bit9=bit,
        prepare=m.first,
        display_exit=m.states,
        standby_162e=m.standby_packet,
        intermediate=prev,
        events=m.events,
        writes=m.port_writes,
        reads_fff6c220=m.other_status_reads,
        polls=m.polls,
        batch_rc=m.rc,
        cleanup_rc=m.cleanup,
        wrapper_rc=m.wrapper,
        status=status,
        key_1_expected_returned=m.key_check,
    )
    assert not m.other_status_reads
    if record is None:
        assert m.polls == [0] + [1] * 32 and not m.reads and not m.writes
        return result
    assert m.wrapper == 0 and record["packet_fb"] == 1 and 0x024DA910 in m.trace
    assert m.polls == {"pulse": [0] * 10 + [1] + [0] * 10, "entry_busy": [1]}.get(
        scenario, [0] * 11
    )
    assert m.key_check == [(CHECK[mode], CHECK[mode])]
    assert m.reads == [(1, CHECK[mode])]
    result["attempted"] = record["fresh_program"]["fields_06_09"]
    result["ticks"] = record["fresh_program"]["ticks"]
    if scenario in ("probe_match", "probe_old"):
        # Additional diagnostic calls only. Do not include these replies in
        # the stock sequence below or treat them as a physical sensor model.
        fields = TARGETS[mode] if scenario == "probe_match" else (83, 972)
        m.replies.update(enumerate(struct.pack("<2H", *fields), 6))
        for k in range(6, 10):
            assert m.call(0x024F718C, k) == m.replies[k]
        result["extra_reads"] = m.reads[1:]
        result["extra_probe"] = compare_window(mode, m.reads[1:])
        assert result["extra_probe"] == (
            "match" if scenario == "probe_match" else "mismatch"
        )
        m.events.append("host_window_probe")
        del m.reads[1:]
    assert m.tick() == 3 and not m.writes
    assert m.tick() == 5 and "ccd_request" in m.events
    assert m.events.index("key_1_compare") < m.events.index("ccd_request")
    result["reads_before_request"] = m.reads_at_request
    assert m.reads_at_request == [(1, CHECK[mode]), (0x40, 0xFF), (0x41, 0x0F)]
    result["raw"] = m.finish()
    assert not m.other_status_reads
    result["stock_window_readback"] = compare_window(mode, m.reads)
    assert result["stock_window_readback"] == "unobserved"
    return result


def presets(firmware):
    """Compare the byte checked at startup with independently queued windows."""
    rows = []
    for mode, check, fields in (
        (0x5E, 0x91, (1143, 2208)),
        (0x56, 0x91, (1719, 1822)),
        (0x7E, 0xB1, (83, 972)),
        (0xA1, 0xAA, (83, 2912)),
        (0x8E, 0xAA, (83, 1374)),
        (0x90, 0xAA, (83, 732)),
        (0x92, 0xAA, (83, 694)),
        (0x94, 0xAA, (83, 368)),
    ):
        m = Switch(*firmware)
        gate = m.call(0x02509FEC, mode)
        if gate:
            # Same EXZM height extraction as replay_preview_presets.
            ptr = RAM + 0xC000
            m.call(0x0239B6A0, mode, 0, ptr)
            m.put(ptr + 16, "II", 0, m.get(ptr)[0])
            m.call(0x02508EF0, ptr + 16)
        m.call(0x024FCCD8, mode)
        m.call(0x024FED4C, mode)
        (batch,) = [b for b in m.batches if len(b) == 255]
        assert dict(batch)[1] == check and window(m.batches) == fields
        rows.append(dict(mode=hex(mode), gate=gate, key_1=hex(check), fields=fields))
    return rows


def replay(firmware):
    cases = []
    for mode in CHECK:
        cases.extend(run(firmware, mode, "warm", bit) for bit in (0, 1))
        cases.extend(
            run(firmware, mode, "joined", bit, "".join(order))
            for bit in (0, 1)
            for order in permutations("PAB")
        )
        cases.extend(
            run(firmware, mode, s)
            for s in ("pulse", "entry_busy", "stuck", "probe_match", "probe_old")
        )
    return dict(
        scope=__doc__,
        controls="Joined supplies the display selector and threshold 1. Warm seeds the driver, then delivers the unchanged standby 0x162E. All cases use simulated status and key replies. Probe cases insert additional host reads before the first recording 0x1540. Stuck stops at 32 post-start samples.",
        port_base=hex(PORT),
        window_controls=presets(firmware),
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
