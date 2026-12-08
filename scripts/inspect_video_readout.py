"""从 GFX100S 2.13 的原厂 DAT 读取图像几何、参考时序和一组 4K 采集缓冲布局。"""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from gfx_sd.image import FirmwareImage


STREAM_BASE = 0x01F28000
STREAM_HASH = 'cf6c76fde4415ba452b7f5ad350f0b8f30ac39e888b5889e1289bd9d4078b9f2'
MODE_COUNT = 209
MODE_COLUMNS = ('mode', 'category', 'geometry_row', 'width', 'height', 'x_divisor',
                'y_divisor', 'nominal_fps', 'drive_index', 'reference_fps',
                'period_a_ticks', 'period_b_ticks')
LAYOUT_COLUMNS = ('cmos_class', 'record_va', 'stage1_width', 'height_lines',
                  'active_row_bytes', 'stride_bytes', 'frame_bytes')


def read_stream(path):
    config = json.loads((ROOT / 'configs/gfx100s-2.13.json').read_text(encoding='utf-8'))
    region = next(region for region in config['regions'] if region['address'] == STREAM_BASE)
    _, data = FirmwareImage(path, config).extract(region)
    if hashlib.sha256(data).hexdigest() != STREAM_HASH:
        raise ValueError('解码段摘要不匹配，无法使用 2.13 的表地址')
    return data


def mode_fields(data, mode):
    descriptor = 0x028DE98C - STREAM_BASE + mode * 12
    geometry_index = data[descriptor + 1]
    geometry = 0x0275B60C - STREAM_BASE + geometry_index * 58
    width, height = struct.unpack_from('<HH', data, geometry + 0x20)
    x_divisor, y_divisor = struct.unpack_from('<BB', data, geometry + 0x2C)

    category_index = data[0x0275ADCC - STREAM_BASE + mode]
    category_start = 0x0275AD60 - STREAM_BASE + category_index * 9
    category = data[category_start:category_start + 9].split(b'\0', 1)[0].decode('ascii')
    rate_index = data[descriptor + 6]
    if rate_index > 22:
        rate_index = 0  # 0x023990C0 的默认表项
    nominal_fps, = struct.unpack_from('<H', data, 0x0275B1AC - STREAM_BASE + 2 * rate_index)
    drive_index = data[0x0283EE98 - STREAM_BASE + mode * 4]
    timing = 0x0283D778 - STREAM_BASE + 28 * drive_index
    milli_fps, = struct.unpack_from('<I', data, timing + 0x14)
    period_a, period_b = struct.unpack_from('<II', data, timing + 0x08)
    return (f'0x{mode:02X}', category, geometry_index, width, height, x_divisor,
            y_divisor, nominal_fps, drive_index, f'{milli_fps / 1000:.3f}', period_a, period_b)


def class4_capture_layout(data):
    # 0x02295D1C 将 CMOS 类别 4 映射到第三条 0x120 字节记录。
    record_va = 0x02736868 + 2 * 0x120
    offset = record_va - STREAM_BASE
    denominator, numerator = struct.unpack_from('<II', data, offset + 0x08)
    width, height = struct.unpack_from('<II', data, offset + 0x28)
    pitch_units, = struct.unpack_from('<I', data, offset + 0x88)
    active_row_bytes = width * numerator // denominator  # 0x02296DC4，stage 1
    stride_bytes = pitch_units * 2                       # 0x02296F90
    return (4, f'0x{record_va:08X}', width, height, active_row_bytes,
            stride_bytes, stride_bytes * height)


def mode_id(value):
    mode = int(value, 0)
    if not 0 <= mode < MODE_COUNT:
        raise argparse.ArgumentTypeError('模式 ID 应在 0x00 至 0xD0 之间')
    return mode


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True, help='本机的原厂 GXUP0004.DAT')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--mode', type=mode_id, action='append', help='选择一个模式，可重复；默认打印全部')
    group.add_argument('--capture-layout', action='store_true', help='打印 CMOS 类别 4 的录像输入布局')
    args = parser.parse_args()
    try:
        data = read_stream(args.dat)
    except (OSError, ValueError) as exc:
        parser.exit(1, f'{parser.prog}: {exc}\n')
    table = csv.writer(sys.stdout, delimiter='\t', lineterminator='\n')
    if args.capture_layout:
        table.writerow(LAYOUT_COLUMNS)
        table.writerow(class4_capture_layout(data))
    else:
        table.writerow(MODE_COLUMNS)
        table.writerows(mode_fields(data, mode) for mode in args.mode or range(MODE_COUNT))


if __name__ == '__main__':
    main()
