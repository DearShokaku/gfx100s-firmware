"""中文模块说明：使用小型稀疏RAM场景检验逆序复制及原复位向量还原。"""

from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from gfx_sd.packing import PackedImage


class PackingTests(unittest.TestCase):
    """中文类说明：覆盖有重叠风险的紧凑源布局与不同零页分布。"""

    def check_image(self, populated):
        """方法说明：构造跨页数据，按表模拟还原，并比较整个地址化映像。"""
        raw = bytearray(0x70000)
        raw[:0x1000] = bytes([0x55]) * 0x1000
        struct.pack_into('<I', raw, 0x20, 0x100)
        for start, size, value in populated:
            raw[start:start + size] = bytes([value]) * size
        init = bytearray(0xA100)
        struct.pack_into('<I', init, 0x4000 + 1920 + 12, 0x80000)
        _, packed, stage = PackedImage(ROOT).pack(init, raw)
        memory = bytearray(len(raw))
        memory[:len(packed)] = packed
        header = stage['address'] + stage['header']
        words = struct.unpack_from('<8I', memory, header)
        records = stage['address'] + stage['records']
        copies = [struct.unpack_from('<3I', memory, records + index * 12) for index in range(words[6])]
        zero_base = records + words[6] * 12
        zeros = [struct.unpack_from('<2I', memory, zero_base + index * 8) for index in range(words[7])]
        for destination, source, size in copies:
            memory[destination:destination + size] = bytes(memory[source:source + size])
        for address, size in zeros:
            memory[address:address + size] = bytes(size)
        memory[stage['address']:stage['address'] + stage['size']] = bytes(stage['size'])
        struct.pack_into('<I', memory, words[4], words[5])
        self.assertEqual(memory, raw)

    def test_sparse_high_regions(self):
        """方法说明：多个高地址非零区域经紧凑搬移后保持原始布局。"""
        self.check_image([(0x48000, 0x3000, 0x31), (0x60000, 0x5000, 0x72)])

    def test_long_copy_overlapping_source_span(self):
        """方法说明：连续数据长于源目标间距时，逆序分块避免尚未使用的源被覆盖。"""
        self.check_image([(0x41000, 0x28000, 0x61)])

    def test_low_and_high_runs(self):
        """方法说明：保留低地址数据并恢复多个交替零页。"""
        self.check_image([(0x20000, 0x8000, 0x24), (0x40000, 0x1000, 0x40), (0x50000, 0x1000, 0x50)])


if __name__ == '__main__':
    unittest.main()
