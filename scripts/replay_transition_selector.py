"""回放 GFX100S 2.13 的录像描述符选择、0x1574 暂存和 0x1540 切换。

单线程主机提供前态、菜单行、任务状态和下一条消息。只在诊断组临时改变
模拟内存中的模式映射字节，保留原厂 ARM 代码及配置索引。没有外设或实测时钟。
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct

import unicorn
from unicorn import arm_const as arm

from replay_movie_events import read_segments_and_profile

BASE = 0x035059B8
CURRENT = BASE + 0xAAA0
PREVIOUS = BASE + 0xA724
CONFIG = 0x04E08000
RAM = 0x70010000
SP = RAM + 0xE000
STOP = RAM + 0xF000
SRC = 0x02A7D7F0
STAGED = BASE + 0xAE28
BOARD = 0x027687AC
PAIR = (0, 0x2800)
CHANGE = 0x024CCF1C


def put(cpu, p, f, *v):
    cpu.mem_write(p, struct.pack("<" + f, *v))


def get(cpu, p, f):
    return struct.unpack("<" + f, cpu.mem_read(p, struct.calcsize("<" + f)))


def run(cpu, start, stop=STOP, **kw):
    for name, val in kw.items():
        cpu.reg_write(getattr(arm, "UC_ARM_REG_" + name.upper()), val)
    cpu.emu_start(start, stop, count=500000)
    pc = cpu.reg_read(arm.UC_ARM_REG_PC)
    if pc != stop:
        raise RuntimeError(f"执行 {start:#010x} 后停在 {pc:#010x}，预期 {stop:#010x}")
    return cpu.reg_read(arm.UC_ARM_REG_R0)


def pair_at(cpu, addr):
    return tuple(bytes(cpu.mem_read(addr + offset, 40)) for offset in PAIR)


def records(cpu, scene=1786, fixed=0, column=0, force_mode=None):
    """生成相隔 0x2800 字节的两个首槽，停在 0x02412EF4。调用者提供 CURRENT 前态。

    scene 指普通分支的目标场景，fixed=1 时输入同一菜单行后场景会改变。
    column 选映射表的列，与描述符 +4 不同。force_mode=0xA1 临时
    用 A1 替代本次查询的列。使用 0x70010000 起的 64 KiB。
    """
    if (
        scene not in range(1786, 1798)
        or fixed not in (0, 1)
        or column not in (0, 1)
        or force_mode not in (None, 0xA1)
    ):
        raise ValueError("仅回放 331 至 336 行、两列和原厂或 A1 实验")
    cpu.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
    cpu.mem_write(RAM, bytes(0x10000))
    cpu.mem_write(SRC, bytes(0x5010))
    put(cpu, 0x01A434A4, "I", 3 if column == 0 else 0)
    put(cpu, RAM + 0x2274, "I", 1)
    put(cpu, RAM + 0x2244, "B", fixed)
    put(cpu, RAM + 0x2262, "H", 331 + (scene - 1786) // 2)
    put(cpu, RAM + 0x224E, "B", 1 + scene % 2)
    put(cpu, 0x0337AB2C, "I", RAM)
    put(cpu, 0x01BE1382, "BxHB", *get(cpu, CURRENT, "BxHB"))
    put(cpu, 0x02C47CD0, "I", RAM + 0x4000)
    put(cpu, 0x02C46BE8 + 0x10, "I", RAM + 0x8000)
    put(cpu, 0x02C47CD0 + 4, "I", RAM + 0x9000)
    key = get(cpu, 0x02783AC0 + scene * 44 + 12, "I")[0]
    row = get(cpu, CONFIG + key, "B")[0]
    if row >= 190:
        raise ValueError("配置索引不在原厂映射的 0..189 行内")
    cell = BOARD + 2 * row + column
    old = get(cpu, cell, "B")[0]
    if force_mode is not None:
        put(cpu, cell, "B", force_mode)
    try:
        run(cpu, 0x024123C0, 0x02412EF4, sp=SP, lr=STOP)
    finally:
        if force_mode is not None:
            put(cpu, cell, "B", old)
    return pair_at(cpu, SRC)


def build(cpu, scene=1786, fixed=0, column=0, force_mode=None):
    """执行两条消息。调用者预置 CURRENT 和 BASE+0x2C，返回后可从 CHANGE 继续。"""
    before = get(cpu, CURRENT, "BxHB")
    pair = records(cpu, scene, fixed, column, force_mode)
    code = run(cpu, 0x02412EF4, 0x024B8BF0)
    assert code == 0x1574 and pair_at(cpu, STAGED) == pair
    put(cpu, BASE, "I", 6)
    result = run(cpu, 0x024CF764, r0=code, sp=SP, lr=STOP)
    assert result == 2 and get(cpu, BASE + 0x18, "B") == (2,)
    assert get(cpu, CURRENT, "BxHB") == before and pair_at(cpu, BASE + 0x502C) == pair

    # 受控假设，按状态 6 投递 0x1540，屏蔽两个系统服务并让轮询立即结束。
    put(cpu, BASE + 0xFE8F, "B", 2)

    def service(u, a, n, d):
        u.reg_write(arm.UC_ARM_REG_R0, 0)
        u.reg_write(arm.UC_ARM_REG_PC, u.reg_read(arm.UC_ARM_REG_LR))

    def ready(u, *args):
        put(u, 0xFFF6C204, "I", 0)

    hooks = [
        cpu.hook_add(unicorn.UC_HOOK_CODE, service, begin=pc, end=pc)
        for pc in (0x012B6C9C, 0x012B6094)
    ]
    hooks.append(
        cpu.hook_add(unicorn.UC_HOOK_MEM_READ, ready, begin=0xFFF6C204, end=0xFFF6C204)
    )
    try:
        run(cpu, 0x024CF764, CHANGE, r0=0x1540, sp=SP, lr=STOP)
    finally:
        for handle in hooks:
            cpu.hook_del(handle)
    assert get(cpu, PREVIOUS, "BxHB") == before
    assert get(cpu, CURRENT, "BxHB") == struct.unpack_from("<BxHB", pair[0])
    return pair


def machine(segments, profile, before):
    cpu = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A15)
    for p, size in [
        (0x40000, 0x20000),
        (0x1000000, 0x2A00000),
        (CONFIG, 0x800000),
        (RAM, 65536),
        (0xFFF00000, 0x100000),
    ]:
        cpu.mem_map(p, size)
    for p, data in segments.items():
        cpu.mem_write(p, data)
    cpu.mem_write(CONFIG, bytes(profile))
    put(cpu, 0x018C3CF0, "I", CONFIG)
    put(cpu, CURRENT, "BxHB", *before)
    put(cpu, BASE + 0x2C, "BxHB", *before)
    return cpu


def describe(fields):
    mode, scene, extra = fields
    return {"mode": f"0x{mode:02X}", "scene": scene, "field_04": extra}


def replay(segments, profile, before, scene=1786, fixed=0, column=0, force_mode=None):
    """监视实际的查表指令、状态交接、参数比较及驱动入口。"""
    cpu = machine(segments, profile, before)
    lookup_pc = 0x02462850 if fixed else 0x02462644
    selected_scene = scene + 10568 * fixed
    index = (scene - 1786) // 2
    key = 0x6DF0 + index
    row = (87, 41, 42, 43, 44, 45)[index]
    stock = (0x5E, 0x5D, 0x5C, 0x5B, 0x5C, 0x5B)[index]
    mapped = stock if force_mode is None else force_mode
    original = bytes(cpu.mem_read(BOARD, 380))
    assert 0xA1 not in original and original[2 * row : 2 * row + 2] == bytes(
        [stock, stock]
    )
    assert get(cpu, 0x02783AC0 + 44 * selected_scene + 12, "I") == (key,)
    assert profile[key] == row
    pcs = []
    loads = []
    calls = []
    # 固件使用半字比较 +4 和 +5。当前场景的 +5 为零。
    checks = {0x024D7DF0: "scene", 0x024D81D4: "field_04_05", 0x024D81E8: "mode"}
    handoff = [
        0x024CCC18,
        0x024D29B4,
        0x024DAC3C,
        0x024DB01C,
        0x024DB084,
        0x024DB0EC,
        0x024D601C,
        0x024D604C,
    ]

    def trace(u, pc, n, d):
        pcs.append(pc)
        if pc in (0x02462644, 0x02462850):
            address = u.reg_read(arm.UC_ARM_REG_R0) + u.reg_read(arm.UC_ARM_REG_R7)
            loads.append((pc, address, get(u, address, "B")[0]))
        elif pc == 0x02508CE8:
            calls.append(tuple(u.reg_read(arm.UC_ARM_REG_R0 + i) for i in range(3)))
        elif pc == 0x024625C8:
            assert u.reg_read(arm.UC_ARM_REG_R0) == selected_scene
            assert get(u, u.reg_read(arm.UC_ARM_REG_SP) + 0x28, "B") == (fixed,)

    for pc in [
        0x02412718,
        0x02412A90,
        0x02412CBC,
        0x024625C8,
        0x02462644,
        0x02462850,
        0x024DA910,
        *handoff,
        0x024D7D9C,
        *checks,
        0x024D13FC,
        0x02508CE8,
        0x02508D64,
    ]:
        cpu.hook_add(unicorn.UC_HOOK_CODE, trace, begin=pc, end=pc)
    pair = build(cpu, scene, fixed, column, force_mode)
    assert bytes(cpu.mem_read(BOARD, 380)) == original
    assert loads == [(lookup_pc, BOARD + 2 * row + column, mapped)] * 2
    assert pcs == [
        0x02412718,
        0x02412A90,
        0x024625C8,
        lookup_pc,
        0x02412CBC,
        0x024625C8,
        lookup_pc,
        *handoff,
    ]
    assert pair[0] == pair[1] and pair_at(cpu, BASE + 0x2C) == pair
    after = get(cpu, CURRENT, "BxHB")
    assert after == (mapped, selected_scene, 4 if fixed and scene >= 1790 else 0)
    assert get(cpu, CURRENT + 5, "B") == (0,)
    cpu.hook_add(
        unicorn.UC_HOOK_MEM_READ,
        lambda u, *args: put(u, 0xFFF6C204, "I", 0),
        begin=0xFFF6C204,
        end=0xFFF6C204,
    )
    run(cpu, CHANGE, CHANGE + 4)
    expected = ["scene"]
    if before[1] == after[1]:
        expected.append("field_04_05")
        if before[2] == after[2]:
            expected.append("mode")
    assert [checks[pc] for pc in pcs if pc in checks] == expected
    assert calls == ([(2, mapped, 0)] if before != after else [])
    assert pcs.count(0x024D13FC) == pcs.count(0x02508D64) == len(calls)
    return {
        "before": describe(before),
        "after": describe(after),
        "fixed": fixed,
        "column": column,
        "profile_key": f"0x{key:04X}",
        "row": row,
        "lookup_pc": f"0x{loads[0][0]:08X}",
        "cell": f"0x{loads[0][1]:08X}",
        "loads": len(loads),
        "temporary_override": force_mode is not None,
        "comparisons": expected,
        "calls_02508CE8": calls,
    }


def report(segments, profile):
    cases = [
        replay(segments, profile, (mode, prior, 0), 1786, fixed, column, force_mode)
        for mode, prior, fixed, column, force_mode in [
            (0x5E, 1946, 0, 0, None),
            (0xA1, 1946, 0, 0, None),
            (0xA1, 1946, 0, 0, 0xA1),
            (0xA1, 1946, 0, 1, 0xA1),
            (0xA1, 1786, 0, 0, None),
            (0xA1, 1786, 0, 0, 0xA1),
            (0x5E, 1786, 0, 0, None),
            (0xA1, 1946, 1, 0, None),
            (0xA1, 1946, 1, 1, 0xA1),
        ]
    ]
    sweep = [
        replay(segments, profile, (0xA1, 1946, 0), scene, fixed, column)
        for scene in range(1786, 1798)
        for fixed in (0, 1)
        for column in (0, 1)
    ]
    return {
        "scope": "离线任务状态 6，前态和菜单行由主机提供。0x1574 暂存后由主机投递 0x1540。A1 前态及映射替换均为诊断假设，未测传感器。",
        "stock_matrix": {
            "runs": len(sweep),
            "ordinary_scenes": [
                case["after"]
                for case in sweep
                if not case["fixed"] and not case["column"]
            ],
            "fixed_scenes": [
                case["after"] for case in sweep if case["fixed"] and not case["column"]
            ],
        },
        "cases": cases,
        "preset_scope": "独立对照，先执行状态 6 的 1946→1786 切换至 0x024CCF20，再由主机单独调用 0x0250B390。未确认自动触发或传感器端生效。周期为固件配置换算值。",
        "preset_controls": [
            preset_control(segments, profile, mode, override)
            for mode, override in [(0x5E, None), (0xA1, None), (0xA1, 0xA1)]
        ],
    }


def preset_control(segments, profile, previous_mode, force_mode=None):
    """独立对照。0x1540 处理至 CHANGE+4 后由主机另调 0x0250B390。"""
    cpu = machine(segments, profile, (previous_mode, 1946, 0))
    mode = force_mode or 0x5E
    timing = []
    calls = []
    batches = []

    def register_write(u, access, address, size, value, data):
        assert size == 4 and u.reg_read(arm.UC_ARM_REG_PC) == 0x0005AF98
        timing.append((address, value))

    def watch(u, pc, size, data):
        calls.append(pc)
        if pc == 0x024FC10C:
            count = get(u, 0x034EF378, "H")[0]
            batches.append(
                [bytes(u.mem_read(0x034EF37A + 8 * i, 4)) for i in range(count)]
            )

    # 先装观察点，两段代码会进入同一提交函数。
    for pc in (
        0x024FBBA8,
        0x02508D64,
        0x0250B390,
        0x02509910,
        0x024FCCD8,
        0x024FED4C,
        0x024FC10C,
    ):
        cpu.hook_add(unicorn.UC_HOOK_CODE, watch, begin=pc, end=pc)
    cpu.hook_add(
        unicorn.UC_HOOK_MEM_WRITE, register_write, begin=0xFFF6C190, end=0xFFF6C1B0
    )
    cpu.hook_add(
        unicorn.UC_HOOK_MEM_READ,
        lambda u, *args: put(u, 0xFFF6C204, "I", 0),
        begin=0xFFF6C204,
        end=0xFFF6C204,
    )
    build(cpu, force_mode=force_mode)
    run(cpu, CHANGE, CHANGE + 4)
    assert calls == [0x024FBBA8, 0x02508D64, 0x024FC10C] and len(batches[0]) == 5
    assert get(cpu, 0x032A0569, "B") == (2,) and get(cpu, 0x02C450FC, "B") == (mode,)
    assert len(timing) == 10
    for base, group in [(0xFFF6C190, timing[:5]), (0xFFF6C1A0, timing[5:])]:
        assert group[-1] == (0xFFF6C1B0, 7)
        values = [dict(group)[base + n] & 0xFFFF for n in (0, 4, 8, 12)]
        assert values == (
            [2748, 3228, 930, 932] if mode == 0x5E else [3300, 3762, 798, 800]
        )
    s, n, p, q = values
    ticks = s * p + (n - s) * q
    before = run(cpu, 0x02509B9C, sp=SP, lr=STOP)
    assert ticks == 3003000 and before == ticks // 72
    calls.clear()
    status = run(cpu, 0x0250B390, sp=SP, lr=STOP)
    assert status == 0 and calls == [
        0x0250B390,
        0x02509910,
        0x024FCCD8,
        0x024FED4C,
        0x024FC10C,
    ]
    assert len(timing) == 10 and len(batches[1]) == 255
    staged = list(struct.iter_unpack("<II", cpu.mem_read(0x02FEDED0, 255 * 8)))
    assert batches[1] == [struct.pack(">BHB", 0x81, k, v) for k, v in staged]
    keys = dict(staged)
    pair = [keys[i] | (keys[i + 1] << 8) for i in (6, 8)]
    assert len(keys) == 255 and pair == ([1143, 2208] if mode == 0x5E else [83, 2912])
    after = run(cpu, 0x02509B9C, sp=SP, lr=STOP)
    assert after == before
    return {
        "previous_mode": f"0x{previous_mode:02X}",
        "mapped_mode": f"0x{mode:02X}",
        "temporary_override": force_mode is not None,
        "state6": {
            "queue_count": len(batches[0]),
            "timing_writes": len(timing),
            "s_n_P_Q": values,
            "ticks": ticks,
            "period_us": before,
        },
        "host_call_0250B390": {
            "queue_count": len(batches[1]),
            "keys_06_07__08_09": pair,
            "frames_sha256": sha256(b"".join(batches[1])).hexdigest(),
            "additional_timing_writes": len(timing) - 10,
            "period_us": after,
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    args = parser.parse_args()
    result = report(*read_segments_and_profile(args.dat))
    print(json.dumps(result, ensure_ascii=False, indent=2))
