"""中文模块说明：按原厂Q格子的可见尺寸调整FC矢量图稿。"""

import struct


class FilmArtwork:
    """中文类说明：修改既有FC资源坐标，沿用原厂绘制器、画笔和镂空路径。"""

    FC_QUICK_ADDRESS = 0x0087AD5C  # GFX100S 2.13冻结FC模块的Q图稿，资源编号FF002009。

    @classmethod
    def fit_fc_quick(cls, image):
        """方法说明：将Q图稿的36×26轮廓放大，并对齐原厂Q图标的可见留白，其他图稿保持原样。"""
        address = cls.FC_QUICK_ADDRESS
        paths, paints = struct.unpack_from('<2I', image, address + 20)
        offset = address + 56 + paints * 36
        for _ in range(paths):
            count, size = struct.unpack_from('<2I', image, offset + 44)
            start = offset + 56 + (count // 4) * 4
            coordinates = list(struct.unpack_from(f'<{size // 4}f', image, start))
            for index in range(0, len(coordinates), 2):
                # 中文说明：旧图可见边界X=22..58、Y=-35..-9；Q控件80×48，按原厂实际输出保留边缘留白。
                coordinates[index] = 3.5 + (coordinates[index] - 22) * 73 / 36
                coordinates[index + 1] = -2 + (coordinates[index + 1] + 9) * 44 / 26
            struct.pack_into(f'<{len(coordinates)}f', image, start, *coordinates)
            offset = start + size
