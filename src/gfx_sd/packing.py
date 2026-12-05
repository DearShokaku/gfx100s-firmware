"""中文模块说明：四线程压缩RAM零页，沿用已验证的ARM紧凑还原程序和复制顺序。"""

from concurrent.futures import ThreadPoolExecutor
import json
import struct
import zlib


class PackedImage:
    """中文类说明：保留低地址引导区，组织逆序复制记录及清零记录。"""

    def __init__(self, root):
        """方法说明：读取本仓库提供的还原程序及对应ARM源码布局。"""
        self.program = (root / 'assets/boot/packed-stage.bin').read_bytes()
        self.layout = json.loads((root / 'assets/boot/packed-stage.json').read_text('utf-8'))

    def pack(self, init, raw):
        """方法说明：四线程扫描4KiB页，生成复制／清零表并更新加载长度和CRC。"""
        image = raw + bytes((-len(raw)) % 4096)
        prefix = 0x40000
        count = (len(image) - prefix) // 4096

        def pages(span):
            """方法说明：扫描一个独立页区间，标记含有非零数据的页。"""
            return [(at, any(image[at:at + 4096])) for at in range(*span, 4096)]

        spans = [(prefix + count * index // 4 * 4096, prefix + count * (index + 1) // 4 * 4096) for index in range(4)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            groups = list(pool.map(pages, spans))
        runs = []
        for address, nonzero in [row for group in groups for row in group]:
            if runs and runs[-1][2] == nonzero and runs[-1][0] + runs[-1][1] == address:
                runs[-1][1] += 4096
            else:
                runs.append([address, 4096, nonzero])
        packed = bytearray(image[:prefix])
        copies, zeros = [], []
        for address, size, nonzero in runs:
            if not nonzero:
                zeros.append((address, size))
                continue
            source = len(packed)
            packed.extend(image[address:address + size])
            delta = address - source
            if delta:
                end = size
                while end:
                    chunk = min(end, delta)
                    end -= chunk
                    copies.append((address + end, source + end, chunk))
        copies.sort(reverse=True)
        header, records = self.layout['header'], self.layout['records']
        stage = bytearray(self.program[:records])
        stage.extend(b''.join(struct.pack('<3I', *row) for row in copies))
        stage.extend(b''.join(struct.pack('<2I', *row) for row in zeros))
        stage.extend(bytes((-len(stage)) % 32))
        if len(stage) > 0x2000:
            raise ValueError('紧凑还原表超出既有8KiB工作区')
        origin = next(at for at in range(0x1000, prefix - 0x2000, 0x1000) if not any(image[at:at + 0x2000]))
        continuation = struct.unpack_from('<I', raw, 0x20)[0]
        workspace = struct.unpack_from('<I', init, 0x4000 + 1920 + 12)[0]
        struct.pack_into('<8I', stage, header, workspace + 0x6000, len(stage), origin,
                         continuation, 0x20, continuation, len(copies), len(zeros))
        packed[origin:origin + len(stage)] = stage
        struct.pack_into('<I', packed, 0x20, origin)
        struct.pack_into('<2I', init, 0x4000 + 1920 + 4, len(packed), zlib.crc32(packed))
        return init, packed, dict(address=origin, header=header, records=records, size=len(stage),
                                  raw_bytes=len(raw), packed_bytes=len(packed), workers=4)
