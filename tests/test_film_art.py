"""中文模块说明：检查FC在Q格子的实际可见尺寸及其他资源的保持情况。"""

import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from gfx_sd.modules import FeatureModules
from gfx_sd.film_art import FilmArtwork


class FilmArtworkTests(unittest.TestCase):
    """中文类说明：从发行模块还原图稿，对照RA同位置轮廓并检查修改范围。"""

    @classmethod
    def setUpClass(cls):
        """方法说明：用实际冻结模块生成旧资源和当前构建输出。"""
        cls.before = bytearray()
        for name in ['ra', 'fc']:
            module = json.loads((ROOT / f'assets/modules/{name}.json').read_text('utf-8'))
            cls.before.extend(bytes(module['output_bytes'] - len(cls.before)))
            data = (ROOT / module['payload']).read_bytes()
            for address, offset, size in module['records']:
                cls.before[address:address + size] = data[offset:offset + size]
        cls.after, _ = FeatureModules(ROOT).apply(bytearray(), ['ra', 'fc'])

    @staticmethod
    def bounds(image, address):
        """方法说明：读取真实矢量路径的可见边界和坐标所在区间。"""
        paths, paints = struct.unpack_from('<2I', image, address + 20)
        offset = address + 56 + paints * 36
        xs, ys, spans = [], [], []
        for _ in range(paths):
            count, size = struct.unpack_from('<2I', image, offset + 44)
            start = offset + 56 + (count // 4) * 4
            values = struct.unpack_from(f'<{size // 4}f', image, start)
            xs.extend(values[::2])
            ys.extend(values[1::2])
            spans.append((start, start + size))
            offset = start + size
        return (min(xs), min(ys), max(xs), max(ys)), spans

    def test_fc_matches_ra_quick_footprint(self):
        """方法说明：比较可见轮廓而非描述表宽高，覆盖此前漏掉的缩小问题。"""
        old, _ = self.bounds(self.before, FilmArtwork.FC_QUICK_ADDRESS)
        actual, _ = self.bounds(self.after, FilmArtwork.FC_QUICK_ADDRESS)
        native, _ = self.bounds(self.after, 0x008647EC)  # 冻结RA的Q图稿。
        self.assertEqual(old, (22.0, -35.0, 58.0, -9.0))
        self.assertEqual(actual, (3.5, -46.0, 76.5, -2.0))
        self.assertEqual(native, (0.0, -48.0, 80.0, 0.0))

    def test_changes_are_confined_to_quick_coordinates(self):
        """方法说明：移除本次坐标差异后整份映像一致，覆盖其他图标、成像表与对焦代码。"""
        _, spans = self.bounds(self.after, FilmArtwork.FC_QUICK_ADDRESS)
        restored = bytearray(self.after)
        for start, end in spans:
            restored[start:end] = self.before[start:end]
        self.assertEqual(restored, self.before)


if __name__ == '__main__':
    unittest.main()
