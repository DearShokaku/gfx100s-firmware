"""中文模块说明：从原厂DAT独立重建发行配置，并执行可选的原厂布局ARM还原。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import struct
import sys

from build import build, ROOT

sys.path.insert(0, str(ROOT / 'src'))
from gfx_sd.image import FirmwareImage
from gfx_sd.modules import FeatureModules


def restore_arm(item):
    """方法说明：实际执行紧凑ARM入口直至原复位续点，再比较完整RAM。"""
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM
    from unicorn import arm_const as arm
    profile, manifest, expected, folder = item
    packed = (folder / 'FFBOOT.BIN').read_bytes()
    init = (folder / 'FFINIT.BIN').read_bytes()
    workspace = struct.unpack_from('<I', init, 0x4000 + 1920 + 12)[0]
    continuation = struct.unpack_from('<I', expected, 0x20)[0]
    cpu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cpu.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A7)
    cpu.mem_map(0, (workspace + 0x30000 + 4095) & ~4095)
    cpu.mem_write(0, packed)
    cpu.reg_write(arm.UC_ARM_REG_SP, workspace + 0x20000)
    cpu.emu_start(manifest['packing']['address'], continuation, count=40000000)
    actual = bytes(cpu.mem_read(0, len(expected)))
    return dict(profile=profile, returned=cpu.reg_read(arm.UC_ARM_REG_PC) == continuation,
                complete_ram_equal=actual == bytes(expected), bytes=len(expected))


def verify(dat, arm=False, assemble=False, clang=None):
    """方法说明：逐配置独立构建，比较发行锁定结果，可再以双线程执行ARM还原。"""
    release = json.loads((ROOT / 'configs/releases.json').read_text('utf-8'))
    config = json.loads((ROOT / 'configs/gfx100s-2.13.json').read_text('utf-8'))
    profiles = json.loads((ROOT / 'configs/profiles.json').read_text('utf-8'))
    rows, arm_jobs = [], []
    firmware = FirmwareImage(dat, config)
    baseline = firmware.ram()
    for name in ['ra-fc', 'ra-fc-eye']:
        folder = ROOT / '.build' / 'verification' / name
        manifest = build(dat, name, folder, assemble=assemble)
        expected_files = release[name]['files']
        matches = all((item['bytes'], item['sha256']) ==
                      (expected_files[item['name']]['bytes'], expected_files[item['name']]['sha256'])
                      for item in manifest['files'])
        rows.append(dict(profile=name, release_equal=matches, reassembled=manifest['reassembled'],
                         files=manifest['files']))
        if arm:
            expected, _ = FeatureModules(ROOT).apply(bytearray(baseline), profiles[name]['modules'], assemble)
            arm_jobs.append((name, manifest, expected, folder))
    arm_rows = []
    if arm:
        with ThreadPoolExecutor(max_workers=2) as pool:
            arm_rows = list(pool.map(restore_arm, arm_jobs))
    components = []
    if clang:
        from compile import compile_component
        packed = compile_component('packed', clang).read_bytes()
        eye = compile_component('eye', clang).read_bytes()
        expected_eye, _ = FeatureModules(ROOT).apply(bytearray(baseline), profiles['ra-fc-eye']['modules'])
        components = [dict(component='packed', bytes=len(packed), equal=packed == (ROOT / 'assets/boot/packed-stage.bin').read_bytes()),
                      dict(component='eye', bytes=len(eye), equal=eye == bytes(expected_eye[0x00899000:0x0089D000]))]
    passed = all(row['release_equal'] for row in rows) and all(
        row['returned'] and row['complete_ram_equal'] for row in arm_rows) and all(row['equal'] for row in components)
    result = dict(passed=passed, source='GFX100S 2.13 official DAT', builds=rows, arm_restore=arm_rows, source_components=components)
    (ROOT / 'docs/验证结果.json').write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n', 'utf-8')
    print(json.dumps(dict(passed=passed, profiles=len(rows), arm_restore=arm_rows), ensure_ascii=False))
    return passed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='核对独立构建与发行文件')
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument('--arm', action='store_true')
    parser.add_argument('--assemble', action='store_true')
    parser.add_argument('--clang', help='同时重新编译C核心及紧凑汇编并比较对应载荷')
    args = parser.parse_args()
    raise SystemExit(0 if verify(args.dat, args.arm, args.assemble, args.clang) else 1)
