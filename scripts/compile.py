"""中文模块说明：使用可指定的Clang编译本项目ARM还原代码或独立眼搜索C核心。"""

import argparse
import json
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def elf_image(path):
    """方法说明：读取ARM ELF的PT_LOAD段和符号表，供两个独立组件共用。"""
    raw = path.read_bytes()
    header = struct.unpack_from('<16sHHIIIIIHHHHHH', raw)
    segments = [struct.unpack_from('<8I', raw, header[5] + index * header[9]) for index in range(header[10])]
    sections = [struct.unpack_from('<10I', raw, header[6] + index * header[11]) for index in range(header[12])]
    symbols = {}
    for section in sections:
        if section[1] != 2:
            continue
        strings = sections[section[6]]
        names = raw[strings[4]:strings[4] + strings[5]]
        for at in range(section[4], section[4] + section[5], section[9]):
            name, value, *_ = struct.unpack_from('<IIIBBH', raw, at)
            symbols[names[name:names.index(0, name)].decode()] = value
    return raw, [segment for segment in segments if segment[0] == 1 and segment[5]], symbols


def compile_component(component, clang):
    """方法说明：在仓库本地构建目录链接ARM组件，产出可比较的完整载荷。"""
    folder = ROOT / '.build' / 'components' / component
    folder.mkdir(parents=True, exist_ok=True)
    elf = folder / 'component.elf'
    command = [clang, '--target=armv7-none-eabi', '-mcpu=cortex-a7', '-marm', '-nostdlib', '-fuse-ld=lld']
    if component == 'packed':
        command += [str(ROOT / 'src/loader/packed_stage.S'), '-Wl,-Ttext=0', '-Wl,-e,gfx_packed_entry']
    else:
        linker = folder / 'eye.ld'
        linker.write_text('''/* 中文说明：眼搜索组件固定代码槽，保持现有载荷布局。 */
PHDRS { code PT_LOAD FLAGS(7); }
SECTIONS {
 .text 0x00899000 : { *(.text*) *(.rodata*) *(.data*) *(.bss*) } :code
 /DISCARD/ : { *(.ARM.exidx*) *(.comment*) *(.note*) }
 ASSERT(SIZEOF(.text) <= 0x4000, "eye module exceeds reserved slot")
}
''', 'utf-8')
        command += ['-mfloat-abi=soft', '-O2', '-ffreestanding', '-fno-builtin', '-fstack-usage',
                    '-Wl,-T,' + str(linker), str(ROOT / 'src/eye_search/native_eye_flow.c')]
    subprocess.run([*command, '-o', str(elf)], check=True, capture_output=True)
    raw, segments, symbols = elf_image(elf)
    if component == 'packed':
        segment = next(segment for segment in segments if segment[2] == 0 and segment[4] > symbols['gfx_packed_header'])
        payload = bytearray(raw[segment[1]:segment[1] + symbols['gfx_packed_records']])
        payload[symbols['gfx_packed_header']:symbols['gfx_packed_records']] = bytes(32)
    else:
        payload = bytearray(0x4000)
        for _, offset, address, _, size, *_ in segments:
            at = address - 0x00899000
            payload[at:at + size] = raw[offset:offset + size]
        model = json.loads((ROOT / 'configs/eye-ranker.json').read_text('utf-8'))
        at = symbols['gfx_eye_rank_model'] - 0x00899000
        binary = bytes.fromhex(model['binary_hex'])
        payload[at:at + len(binary)] = binary
    path = folder / 'component.bin'
    path.write_bytes(payload)
    report = dict(component=component, bytes=len(payload), symbols=symbols)
    (folder / 'manifest.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', 'utf-8')
    print(json.dumps(dict(component=component, output=str(path), bytes=len(payload)), ensure_ascii=False))
    return path


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='编译固定ARM组件')
    parser.add_argument('--component', choices=['packed', 'eye'], required=True)
    parser.add_argument('--clang', default='clang')
    args = parser.parse_args()
    compile_component(args.component, args.clang)
