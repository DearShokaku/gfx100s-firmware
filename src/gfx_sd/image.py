"""中文模块说明：由用户提供的原厂DAT重建地址化RAM映像，使用标准库和四线程。"""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import struct


class FirmwareImage:
    """中文类说明：按固定机型配方提取原厂段，再应用已验证的冷启动调整。"""

    def __init__(self, path, config):
        """方法说明：在输入边界核对一次原厂版本摘要，并取得反相后的更新容器。"""
        raw = path.read_bytes()
        if len(raw) != config['source_bytes'] or hashlib.sha256(raw).hexdigest() != config['source_sha256']:
            raise ValueError('请提供配置对应的GFX100S 2.13原厂GXUP0004.DAT')
        self.data = raw.translate(bytes.maketrans(bytes(range(256)), bytes(255 - value for value in range(256))))
        self.config = config

    def extract(self, region):
        """方法说明：按DAT来源提取一段原始数据或method-4压缩段。"""
        start = region['dat_offset']
        if region['compression'] == 'raw':
            return region['address'], self.data[start:start + region['decoded_size']]
        unpacked, packed, _, _, _ = struct.unpack_from('<5I', self.data, start)
        body = memoryview(self.data)[start + 20:start + packed]
        result = bytearray()
        position = 0
        while position < len(body):
            command = body[position]
            position += 1
            if command < 0x80:
                result.extend(body[position:position + command])
                position += command
            else:
                second = body[position]
                position += 1
                distance = ((command & 0x7F) << 4) | (second >> 4)
                for _ in range(second & 15):
                    result.append(result[-distance])
        if len(result) != unpacked:
            raise ValueError('method-4解包长度与原厂段头不符')
        return region['address'], result

    def ram(self):
        """方法说明：四线程提取独立段，在零初始化映像上恢复本机地址和冷启动接点。"""
        image = bytearray(self.config['ram_bytes'])
        with ThreadPoolExecutor(max_workers=4) as pool:
            for address, data in pool.map(self.extract, self.config['regions']):
                image[address:address + len(data)] = data
        for edit in self.config['base_edits']:
            address = edit['address']
            data = bytes.fromhex(edit['data'])
            image[address:address + len(data)] = data
        return image
