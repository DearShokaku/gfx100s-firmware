"""GFX100S 2.13 IIFP producer/consumer and ISP workspace reuse.

The host schedules interrupts and tasks, supplies synthetic accumulation
results, and optionally forces one predicate result or one profile bit in
emulated RAM. The firmware builds jobs, reads statistics and writes tables.
There is no pixel DMA, hardware clock or inference of an actual last read.
"""

import argparse
import gc
import hashlib
import json
from pathlib import Path

import unicorn as uc

from iifp_checks import (
    classify,
    difference,
    group_address,
    split_tables,
    uniform_inputs,
)
from ispjoin_checks import verify_source
from ispjoin_wait import CALLBACK, COUNTER
from ready_pool import PITCH
from replay_encoder_surfaces import PROFILE
from replay_ispjoin_loop import capture
from replay_join_rotation import reserve
from replay_movie_events import read_segments_and_profile
from replay_pressure_jobs import Stream, JOBS, IIFP
from replay_transition_start import R0, PC, LR

TABLE = 0xFFF8326C
INDEX = 0x02A1EC5C
RAW = 0xBB0200A0
A = (700000, 400000, 5000)
NEXT = (700000, 200000, 5000)


def digest(block):
    return hashlib.sha256(block).hexdigest()


class Probe(Stream):
    def __init__(self, fw, mode, skip, disable_consumer):
        super().__init__(fw, mode)
        m = self.m
        u = m.cpu
        self.skip = skip
        self.disable_consumer = disable_consumer
        self.n = m.count + 1
        self.models = []
        self.order_iifp = []
        self.table_regs = []
        self.at_start = []
        self.write_sites = {}
        self.raw_writes = 0
        if disable_consumer:
            assert m.get(PROFILE + 0xB3, "B") == (0x47,)
            m.put(PROFILE + 0xB3, "B", 0x45)
        for pc in (
            0x02338AB8,
            0x022AE500,
            0x022AE728,
            0x022AE854,
            0x022AE96C,
            0x022AE988,
            0x022AE98C,
            0x022B0BAC,
            0x022AE678,
            0x022B0CD4,
            0x022B44BC,
        ):
            u.hook_add(uc.UC_HOOK_CODE, self.visit, begin=pc, end=pc)
        u.hook_add(
            uc.UC_HOOK_MEM_WRITE, self.table_register, begin=TABLE, end=TABLE + 3
        )
        if not m.model:
            self.tables = (0xBC1F2C00, 0xBC234AA0)
        else:
            self.work = self.plan["regions"][0][0] + self.plan["scratch_row"] * PITCH
            self.tables = split_tables(self.work, RAW, PITCH, 2912)
        for a, length in zip(self.tables, (0x690, 0x498)):
            u.hook_add(
                uc.UC_HOOK_MEM_WRITE, self.table_write, begin=a, end=a + length - 1
            )
        if m.model:
            u.hook_add(
                uc.UC_HOOK_MEM_WRITE,
                self.pixel_write,
                begin=RAW - 32,
                end=RAW - 32 + PITCH * 2912 - 1,
            )
        u.ctl_flush_tb()

    def expects_iifp(self):
        return self.m.model and not (
            self.skip == "all" or (self.skip == "last" and len(self.jobs) == self.n)
        )

    def visit(self, u, pc, size, data):
        m = self.m
        r = self.models[-1]
        ctx = self.context
        if pc == 0x02338AB8:
            assert m.task == 0x22 and u.reg_read(R0) == int(m.model)
            r["gate"] = u.reg_read(R0)
            if not self.expects_iifp() and m.model:
                # Change only the result consumed by the branch. Keep class 3.
                u.reg_write(R0, 0)
                r["host_skip"] = True
        elif pc == 0x022AE500:
            assert m.task == 0x22 and self.expects_iifp()
            r["produced"] = u.reg_read(R0 + 6)
        elif pc == 0x022AE728:
            assert m.task == 0x23 and u.reg_read(R0) == ctx
            r["build"] = True
        elif pc == 0x022B0BAC:
            assert not m.model
            r["without_stats"] = True
        elif pc == 0x022AE678:
            if u.reg_read(R0) == 0x02A1E39C:
                assert (u.reg_read(R0 + 1), u.reg_read(R0 + 3)) == (0x8C0, 0x690)
                r["packed_table"] = hex(u.reg_read(R0 + 2))
        elif pc == 0x022B0CD4:
            src, dst = u.reg_read(R0 + 1), u.reg_read(R0)
            assert u.reg_read(R0 + 2) == 0x498
            assert src == int(r["packed_table"], 16) + 0x1F8
            if r["frame"] in (1, self.n):
                assert dst == self.tables[1] and src == self.tables[0] + 0x1F8
            r["copy"] = [hex(src), hex(dst), 0x498]
        elif pc == 0x022AE854:
            assert m.task == 0x23 and m.model and m.get(ctx + 0xE8C) == (3,)
            r["consumed"] = m.get(ctx + 0x1B24, "H")[0]
        elif pc in (0x022AE96C, 0x022AE988):
            i = len(r["reads"])
            address = group_address(r["consumed"]) + (0xFE0, 0x1860)[i]
            assert [u.reg_read(R0 + k) for k in range(4)] == [
                address,
                0x870,
                0x02A1F514 + i * 0x900,
                0x900,
            ]
            r["reads"].append(hex(address))
        elif pc == 0x022AE98C:
            r["first_unpacked"] = [m.get(a)[0] for a in (0x02A1F514, 0x02A1FE14)]
        else:
            assert pc == 0x022B44BC
            r["pointers"] = [hex(m.get(ctx + off)[0]) for off in (0x7E38, 0x7F90)]
            if m.model and r["frame"] in (1, self.n):
                assert r["pointers"] == list(map(hex, self.tables))

    def onwrite(self, u, op, a, size, value, data):
        before = len(self.starts)
        super().onwrite(u, op, a, size, value, data)
        if len(self.starts) == before:
            return
        self.order_iifp.append("A_isp_" + str(len(self.starts)))
        ptr = self.m.get(TABLE)[0]
        if not self.disable_consumer:
            assert ptr == self.tables[before]
        buf = self.snapshot()[before]
        self.at_start.append(
            dict(
                pointer=hex(ptr),
                table_hash=digest(buf) if ptr else None,
                first_12bits=int.from_bytes(buf[:2], "little") & 4095 if ptr else None,
                request=self.starts[-1],
            )
        )

    def table_register(self, u, op, a, size, value, data):
        assert self.m.task == 0x24
        if not self.disable_consumer:
            assert len(self.starts) == len(self.table_regs)
        self.table_regs.append(dict(value=hex(value), site=hex(u.reg_read(LR) - 4)))

    def pixel_write(self, u, op, a, size, value, data):
        self.raw_writes += 1

    def table_write(self, u, op, a, size, value, data):
        if len(self.jobs) < 2:
            return
        t = self.tables
        i = int(a >= t[1])
        key = (len(self.jobs), self.m.task, i)
        if key in self.write_sites:
            return
        if i == 1 and "table_write" not in self.order_iifp:
            self.order_iifp.append("table_write")
        pending = 0x24 in self.saved
        if pending:
            assert self.saved[0x24][2] == JOBS
            assert self.m.get(COUNTER) == (len(self.starts) - 1,) and self.m.get(
                CALLBACK
            ) == (0x022B6CD0,)
            assert self.waiter(0x24) == self.tcb(0x24) + 0x124
            if not self.disable_consumer:
                assert self.m.get(TABLE) == (t[len(self.starts) - 1],)
        self.write_sites[key] = dict(
            frame=key[0],
            task=hex(key[1]),
            table=i + 1,
            pc=hex(u.reg_read(PC)),
            address=hex(a),
            old_isp_waiting=pending,
            active_segment=len(self.starts) if pending else None,
            before=hex(int.from_bytes(u.mem_read(a, size), "little")),
            value=hex(value & ((1 << (size * 8)) - 1)),
        )

    def snapshot(self):
        return [
            bytes(self.m.cpu.mem_read(a, n))
            for a, n in zip(self.tables, (0x690, 0x498))
        ]

    def release(self):
        self.order_iifp.append("A_irq_2")
        self.receipt = self.finish()
        self.order_iifp.append("A_return")

    def produce(self):
        self.worker(0x22)
        r = self.models[-1]
        m = self.m
        if self.expects_iifp():
            i = r["produced"]
            assert m.get(self.context + 0x1B24, "H") == (i,)
            assert m.get(INDEX, "H") == (i + 1,)
            a = group_address(i)
            assert m.get(IIFP + 0x20, "5Q") == tuple(
                a + v for v in (0, 0x9D0, 0x1860, 0xFE0, 0x20E0)
            )
            if len(self.jobs) == self.n:
                self.order_iifp.append("submit")
                assert self.commands[-1]["same_address_as_waiter"] == (
                    0x24 in self.saved
                )
            tag = NEXT if len(self.jobs) == self.n else A
            for off, block in uniform_inputs(*tag):
                m.cpu.mem_write(a + off, block)
            r["host_stats"] = tag
            self.wakeup(0x22)
        else:
            assert "produced" not in r
        r["group_word"] = m.get(self.context + 0x1B24, "H")[0]
        r["next_index"] = m.get(INDEX, "H")[0]
        assert self.pending_worker(0x23) >= 1


def run(fw, mode, release="late", skip="none", disable=False):
    j = Probe(fw, mode, skip, disable)
    m = j.m
    n = j.n
    j.defer_first_irq = release == "before_first_irq"
    for i in range(1, n + 1):
        if i > 1:
            schedule = reserve(j, i % m.count)
            if i == n - 1:
                assert schedule["addresses"][1] == "0xbb020080"
                j.order_iifp.append("requeue")
        j.pulse.fire()
        capture(j)
        ctx = j.video_step()
        r = dict(frame=i, slot=j.slot, ctx=hex(ctx), reads=[])
        j.models.append(r)
        if i == n:
            assert ctx != JOBS and m.get(ctx + 0x40, "Q") == m.get(JOBS + 0x40, "Q")
            j.order_iifp.append("deliver")
        j.worker(0x21)
        if 0x23 in j.saved:
            j.retry()
        j.produce()
        if i == n:
            if release == "after_submit":
                j.release()
            j.order_iifp.append("ready_for_23")
        if i <= 9:
            j.worker(0x23)
        if i == 1:
            j.worker(0x24)
            descriptor = bytes(m.cpu.mem_read(ctx + 0x38, 48))
            assert len(j.starts) == (1 if j.defer_first_irq else 2)
            old = j.snapshot()
        if i == 2 and release == "early":
            j.release()
    after = j.snapshot()
    if j.defer_first_irq:
        # Resume A's original ISR only after the next generation has run 0x23.
        assert len(j.starts) == 1 and j.saved[0x24][2] == JOBS
        j.context = JOBS
        m.task = 0x24
        j.in_video = True
        j.start_second_segment()
        j.in_video = False
    source = verify_source(mode, j.recorder[0], descriptor, j.starts)
    if release == "late" or j.defer_first_irq:
        j.release()
    assert j.returns == [0] and len(j.starts) == 2
    order = classify(j.order_iifp)
    queued = [task for task in (0x23, 0x24) if n in j.outstanding(task)]
    assert queued == ([0x24] if m.model else [0x23])
    assert not j.active_writes and not j.raw_writes
    if not disable:
        assert [int(x["value"], 16) for x in j.table_regs] == list(j.tables)
    else:
        assert j.table_regs == [dict(value="0x0", site="0x21ee7e0")]
    if not m.model:
        assert not j.commands and not j.write_sites
        assert all(r["without_stats"] for r in j.models[:8])
    elif disable:
        assert all("build" not in r for r in j.models)
    else:
        assert len(j.write_sites) == 2
        for (_, task, table_id), item in j.write_sites.items():
            assert item["frame"] == n and task == 0x23
            assert item["old_isp_waiting"] == (release == "late" or j.defer_first_irq)
            assert item["pc"] == ("0x22ae6e4", "0x12ba058")[table_id]
        for job in j.models:
            assert "copy" in job
            assert job["consumed"] == job.get("produced", 0)
            values = job.get("host_stats", A if skip == "last" else (0, 0, 0))
            assert job["first_unpacked"] == list(values[:2])
    return dict(
        mode=hex(mode),
        release=release,
        skip=skip,
        disable_consumer=disable,
        events=j.order_iifp,
        before_second_irq=order,
        jobs=j.models,
        table_registers=j.table_regs,
        at_start=j.at_start,
        first_cpu_writes=list(j.write_sites.values()),
        raw_cpu_writes=j.raw_writes if m.model else None,
        snapshots=[
            dict(
                previous=digest(b),
                current=digest(a),
                first_12bits=[int.from_bytes(v[:2], "little") & 4095 for v in (b, a)],
                **difference(b, a),
            )
            for b, a in zip(old, after)
        ],
        source=source,
        receipt=j.receipt,
        commands=j.commands,
        a_prime_queue=hex(queued[0]),
    )


def labels(fw):
    # Check the source of the statistics names against the same image.
    result = {}
    for addr, token in [
        (0x025ED85C, "位相差積算"),
        (0x02737BA4, "積算結果(G)"),
        (0x02737BF0, "積算結果(ZAF)"),
        (0x02737C14, "積算画素数"),
    ]:
        value = next(
            data[addr - base : addr - base + 80]
            for base, data in fw[0].items()
            if base <= addr < base + len(data)
        )
        line = value.split(b"\0")[0].decode("cp932").strip()
        assert token in line
        result[hex(addr)] = token
    return result


def replay(fw):
    cases = []
    for args in [
        (0x5E,),
        (0xA1, "early"),
        (0xA1, "after_submit"),
        (0xA1,),
        (0xA1, "late", "last"),
        (0xA1, "late", "all"),
        (0xA1, "late", "none", True),
        (0xA1, "late", "all", True),
        (0x5E, "before_first_irq"),
        (0xA1, "before_first_irq"),
    ]:
        cases.append(run(fw, *args))
        gc.collect()
    stock, early, between, late, stale, empty, no_table, neither, stock_first, first = (
        cases
    )
    assert stock_first["snapshots"] == stock["snapshots"]
    assert stock_first["at_start"] == stock["at_start"]
    assert first["snapshots"] == late["snapshots"]
    assert first["at_start"][0] == late["at_start"][0]
    assert [row["active_segment"] for row in first["first_cpu_writes"]] == [1, 1]
    assert [row["active_segment"] for row in late["first_cpu_writes"]] == [2, 2]
    for r, version in ((first, "current"), (late, "previous")):
        assert r["at_start"][1]["table_hash"] == late["snapshots"][1][version]
        assert r["at_start"][1]["request"]["y"] == 1456
    assert first["at_start"][1]["first_12bits"] == 896
    assert late["at_start"][1]["first_12bits"] == 448
    assert early["snapshots"] == between["snapshots"] == late["snapshots"]
    assert [x["bytes_changed"] for x in late["snapshots"]] == [1256, 0x498]
    for r, values in [(late, [448, 896]), (stale, [448, 448]), (empty, [256, 256])]:
        assert [x["first_12bits"] for x in r["snapshots"]] == [values] * 2
    assert late["jobs"][-1]["consumed"] == 6 and stale["jobs"][-1]["consumed"] == 0
    assert stale["snapshots"][1]["current"] == late["snapshots"][1]["previous"]
    assert len(no_table["commands"]) == 7 and not neither["commands"]
    assert no_table["snapshots"] == neither["snapshots"]
    assert all(c["source"] == late["source"] for c in cases if c["mode"] == "0xa1")
    return dict(scope=__doc__, labels=labels(fw), cases=cases)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Keep assertions enabled")
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    print(json.dumps(replay(read_segments_and_profile(cli.parse_args().dat)), indent=2))
