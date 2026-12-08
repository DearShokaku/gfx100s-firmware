"""用合成的表项分开验证模式参考帧率、有效行宽与缓冲步长。"""

from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import inspect_video_readout as readout


class VideoReadoutTests(unittest.TestCase):
    def test_nominal_rate_and_drive_timing_have_separate_sources(self):
        base = readout.STREAM_BASE
        data = bytearray(0x028DF200 - base)
        mode = 0xA1
        descriptor = 0x028DE98C - base + 12 * mode
        data[descriptor + 1] = 30
        data[descriptor + 6] = 12
        data[0x0275ADCC - base + mode] = 2
        category = 0x0275AD60 - base + 9 * 2
        data[category:category + 4] = b'EXZM'
        geometry = 0x0275B60C - base + 58 * 30
        struct.pack_into('<HH', data, geometry + 0x20, 3882, 2912)
        struct.pack_into('<BB', data, geometry + 0x2C, 3, 3)
        struct.pack_into('<H', data, 0x0275B1AC - base + 2 * 12, 60)
        data[0x0283EE98 - base + 4 * mode] = 40
        struct.pack_into('<II', data, 0x0283D778 - base + 28 * 40 + 0x08, 798, 800)
        struct.pack_into('<I', data, 0x0283D778 - base + 28 * 40 + 0x14, 30216)
        self.assertEqual(readout.mode_fields(data, mode),
                         ('0xA1', 'EXZM', 30, 3882, 2912, 3, 3, 60, 40, '30.216', 798, 800))

    def test_frame_span_includes_row_padding(self):
        offset = 0x02736AA8 - readout.STREAM_BASE
        data = bytearray(offset + 0x120)
        struct.pack_into('<II', data, offset + 0x08, 8, 16)
        struct.pack_into('<II', data, offset + 0x28, 7, 3)
        struct.pack_into('<I', data, offset + 0x88, 8)
        self.assertEqual(readout.class4_capture_layout(data),
                         (4, '0x02736AA8', 7, 3, 14, 16, 48))
