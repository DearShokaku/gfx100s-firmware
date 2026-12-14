"""GFX100S 2.13 RAW address updates with the ISP worker paused after IRQ1.

Hold the worker and recorder after the first intake. Separately stop the
relay or let it process all inputs. Feed RAW and auxiliary IRQs, including
the next 0x64 after pool exhaustion. Replay the native queues without a
sleeping receiver. The host supplies order, status, task identities, heap
space and the controls from replay_ispjoin_loop, including A1 geometry.
This is a pressure test without a running scheduler or hardware. It cannot
establish which IRQs actually occur, physical reuse or the time to read RAW.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn as uc

from ispjoin_bridge import SEND, VIDEO, V_RING
from ispjoin_wait import COUNTER, CALLBACK
from join_mailbox import TASK
from replay_fault_queue import MAIL as MBOX, SIZE
from replay_order_raw import EVENT
from replay_ispjoin_loop import Loop, capture
from replay_latch_slots import state
from replay_join_rotation import reserve
from replay_movie_events import read_segments_and_profile
from replay_transition_start import PC, R0, LR, RAM

RELAY = 0x4A
RING = RAM + 0x70100
BLOCKS = RAM + 0x71000
LOOP = 0x023AAD98
DISPATCH = 0x023AADB4
FULL = 0xFFFFFFC2  # -62


class Relay:
    """Add the 0x4A FIFO after the recorder has taken its first descriptor."""

    def __init__(self, j):
        self.j = j
        m = self.m = j.m
        u = m.cpu
        u.mem_map(RAM + 0x70000, 0x10000)
        areas = []

        def heap(cpu, pc, n, data):
            size = cpu.reg_read(R0 + 1)
            areas.append(size)
            addr = {192: RING, 7104: BLOCKS, 0x2800: RAM + 0x73000}[size]
            m.put(cpu.reg_read(R0 + 2), "I", addr)
            cpu.reg_write(R0, 0)
            cpu.reg_write(PC, cpu.reg_read(LR))

        hook = u.hook_add(uc.UC_HOOK_CODE, heap, begin=0x4F568, end=0x4F568)
        u.ctl_flush_tb()
        j.rx.run(0x0239D4AC, 0x0239D520, r11=RAM + 0x7F000, sp=RAM + 0x7EF00)
        u.hook_del(hook)
        assert areas == [192, 7104, 10240] and u.reg_read(R0) == u.reg_read(R0 + 6) == 0
        self.q = m.get(0x5D768 + 4 * (RELAY - 1))[0]
        self.pool = m.get(0x5DB50 + 4 * (RELAY - 1))[0]
        assert m.get(self.q, "9I") == (0, 48, RING, RING, 0, 0, 0, 0, 0)
        assert m.get(self.pool + 8, "6I") == (48, 48, BLOCKS, BLOCKS, 7104, 144)
        # Use the boot registration rather than the default empty error handler.
        j.rx.run(0x012CA010, 0x012CA01C)
        assert m.get(0x0181B5D4) == (0x012B760C,)
        self.prior_driver = m.get(0x01B0EAF0)[0]
        original = m.native_service

        def service(pc):
            if pc == SEND and u.reg_read(R0) == RELAY:
                assert u.reg_read(LR) == 0x0239EEB0
                j.in_video = True  # keep third queue out of imgdc pool accounting
                return True
            return original(pc)

        m.native_service = service
        self.posts = []
        self.taken = 0
        self.calls = []
        self.stop = None
        self.errors = []
        self.busy = []
        self.mmio = []
        self.waits = []
        self.out = len(m.out)
        for pc in (
            0x0239EEB0,
            0x024D8440,
            0x012B6CFC,
            0x012B590C,
            0x0232E3B4,
            0x0232EC04,
            0x00053244,
            0x012B760C,
            0x012C6A60,
            0x012C85C4,
            0x024D0C90,
            0x012B64BC,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.probe, begin=pc, end=pc)
        u.hook_add(
            uc.UC_HOOK_MEM_READ | uc.UC_HOOK_MEM_WRITE,
            self.access,
            begin=0xFFF82000,
            end=0xFFF82097,
        )
        for pc in (LOOP, DISPATCH):
            u.hook_add(uc.UC_HOOK_CODE, self.boundary, begin=pc, end=pc)
        u.ctl_flush_tb()

    def boundary(self, u, pc, n, data):
        if self.stop == pc:
            u.emu_stop()

    def access(self, u, op, address, n, val, data):
        self.mmio.append([hex(u.reg_read(PC)), hex(address), op])

    def probe(self, u, pc, n, data):
        a = u.reg_read(R0)
        if pc == 0x012B64BC:
            self.waits.append(hex(u.reg_read(LR)))
        elif pc == 0x024D0C90:
            assert bytes(u.mem_read(a, 6)) == b"IMGDC\0"
            self.busy.append(u.reg_read(R0 + 4))
        elif pc in (0x0239EEB0, 0x024D8440, 0x0232E3B4, 0x0232EC04):
            if pc == 0x0239EEB0:
                self.j.in_video = False
            self.calls.append((pc, a))
        elif pc == 0x00053244:
            assert u.reg_read(R0 + 6) == 0
            self.errors.append((hex(pc), u.reg_read(R0 + 8)))
        elif pc == 0x012C6A60:
            assert (a, u.reg_read(R0 + 1)) == (2, 0x91)
            self.errors.append((hex(pc), 2, "0x91"))
        elif pc == 0x012C85C4:
            if u.reg_read(LR) != 0x012C65CC:
                return
            s = bytes(u.mem_read(u.reg_read(R0 + 1), 32)).rstrip(b"\0").decode("ascii")
            assert s == "errno_set(ERRLVL_DRIVER,0x0091)", (s, self.errors)
            self.errors.append((hex(pc), a, s))
        elif a:
            assert a == (0xFFFFFFCE if pc == 0x012B6CFC else FULL)
            self.errors.append((hex(pc), a - 2**32))

    def depth(self):
        n = len(self.posts) - self.taken
        assert self.m.get(self.q + 16, "3I") == (
            len(self.posts) % 48,
            self.taken % 48,
            n,
        )
        assert self.m.get(self.pool + 8) == (48 - n,)
        return n

    def submit(self, i):
        before = self.depth()
        assert before % 2 == 0
        status = FULL if before == 48 else 0
        self.calls.clear()
        capture(self.j)
        assert self.calls == [
            (0x0239EEB0, status),
            (0x0239EEB0, status),
            (0x024D8440, status),
        ]
        if not status:
            for msg, n in ((0x14B4, 2), (0x14DE, 8)):
                ptr = self.m.get(RING + 4 * (len(self.posts) % 48))[0]
                assert (
                    BLOCKS + 4 <= ptr < BLOCKS + 7104 and (ptr - BLOCKS - 4) % 148 == 0
                )
                assert self.m.get(ptr, "HBBI") == (msg, TASK, RELAY, n)
                body = bytes(self.m.cpu.mem_read(ptr + 8, n))
                if msg == 0x14DE:
                    assert struct.unpack_from("<IB", body) == (i, 0)
                self.posts.append((msg, body))
        assert self.depth() == min(48, before + 2)

    def drain(self):
        m = self.m
        j = self.j
        u = m.cpu
        assert self.depth() == 2
        start = j.depth()
        self.calls.clear()
        for _ in range(2):
            msg, body = self.posts[self.taken]
            j.in_video = True
            m.task = RELAY
            self.stop = DISPATCH
            j.rx.run(LOOP, DISPATCH, r5=MBOX, r6=0xFFFFFFFF, r7=MBOX + 16)
            self.taken += 1
            assert m.get(MBOX + 4, "HBBII") == (msg, TASK, RELAY, len(body), MBOX + 16)
            assert bytes(u.mem_read(MBOX + 16, len(body))) == body
            self.stop = LOOP
            u.emu_start(DISPATCH, RAM, count=500000)
            assert u.reg_read(PC) == LOOP
            if msg == 0x14B4:
                assert not self.calls and j.depth() == start
            elif start < 48:
                i = struct.unpack_from("<I", body)[0]
                ptr = m.get(V_RING + 4 * (len(j.video_posts) % 48))[0]
                assert m.get(ptr, "HBBI") == (0x126E, RELAY, VIDEO, 48)
                payload = bytes(u.mem_read(ptr + 8, 48))
                assert struct.unpack_from("<I", payload)[0] == EVENT + i * SIZE
                j.video_posts.append((i, payload))
            j.in_video = False
            m.task = TASK
        assert self.depth() == 0 and j.depth() == min(48, start + 1)
        assert self.calls == [
            (0x0232E3B4, FULL if start == 48 else 0),
            (0x0232EC04, 0xFFFFFF01 if start == 48 else 0),
        ]


def case(fw, mode, pause):
    loop = Loop(fw, mode, "first_irq")
    first = loop.step(1)
    assert first["blocked"] and first["order"] == ["start", "irq", "start"]
    j = loop.j
    m = j.m
    w = loop.w
    assert j.taken == 1 and not j.depth()
    r = Relay(j)
    reserve(j, 2)
    limit = 24 if pause else 48
    frames = []
    for k in range(1, limit + 2):
        slot = k % m.count
        nxt = (k + 2) % m.count
        before = state(m, slot)
        r.submit(slot)
        assert j.selected[-1] == slot
        assert state(m, slot) == (3, 16, k // m.count + 1)
        if not pause:
            r.drain()
        was = state(m, nxt)
        details = reserve(j, nxt)
        assert state(m, nxt) == (1, *was[1:]) and not j.pending() and not j.returns
        assert len(m.out) == r.out
        assert w.get(COUNTER, "I") == (1,) and w.get(CALLBACK, "I") == (0x022B6CD0,)
        assert bool(r.errors) == (k > limit)
        if nxt == 0 or slot == 0 or k in (1, limit, limit + 1):
            frames.append(
                dict(
                    frame=k + 1,
                    slot=slot,
                    before=before,
                    after=state(m, slot),
                    relay=r.depth(),
                    video=j.depth(),
                    reserved=nxt,
                    prior=was,
                    addresses=details["addresses"],
                )
            )
    assert not r.mmio and not r.waits
    assert r.busy == [i % m.count for i in range(m.count, limit + 4)]
    assert m.get(0x01B0EAF0) == (r.prior_driver or 0x91,)
    assert m.get(0x01BE0138) == (FULL,)
    assert len(r.errors) == 6 * (2 if pause else 1)
    assert r.errors[0][1] == (RELAY if pause else VIDEO)
    # Head and tail remain intact after the failed post. The payload contains
    # an event pointer. Repeated slot IDs point to a shared event record.
    bodies = r.posts if pause else j.video_posts[1:]
    assert len(bodies) == 48
    ring = RING if pause else V_RING
    for i, (_, body) in enumerate(bodies):
        ptr = m.get(ring + 4 * ((i + (0 if pause else 1)) % 48))[0]
        assert bytes(m.cpu.mem_read(ptr + 8, len(body))) == body
    a_events = [
        hex(struct.unpack_from("<I", body)[0]) for i, body in j.video_posts if i == 0
    ]
    assert set(a_events) == {hex(EVENT)} and len(a_events) == (
        1 if pause else 1 + 48 // m.count
    )
    assert sum(state(m, i)[2] for i in range(m.count)) == limit + 2
    assert j.consumed.count(0x1540) == limit + 2

    assert j.result()["selected"] == [i % m.count for i in range(limit + 2)]
    return dict(
        mode=hex(mode),
        stalled_task=hex(RELAY if pause else VIDEO),
        worker=first,
        first_failed_frame=limit + 2,
        raw_updates=limit + 2,
        snapshots=frames,
        busy_slots=r.busy,
        errors=r.errors,
        last_returns=[
            (hex(pc), struct.unpack("<i", struct.pack("<I", value))[0])
            for pc, value in r.calls
        ],
        video_a_events=a_events,
        driver_before=hex(r.prior_driver),
        driver_after=hex(m.get(0x01B0EAF0)[0]),
        capture_isp_mmio=r.mmio,
        wait_calls=r.waits,
        relay_taken=r.taken,
        refs=[state(m, i)[2] for i in range(m.count)],
        video_taken=j.taken,
    )


def replay(fw):
    cases = []
    for mode in (0x5E, 0xA1):
        for pause in (False, True):
            cases.append(case(fw, mode, pause))
            gc.collect()
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to retain validation")
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(p.parse_args().dat)), indent=2))
