"""中文模块说明：依据FujiMod固定版模板重定位原厂DDR初始化，并安装XP4快速加载器。"""

import json
import struct
import zlib


class SdLoader:
    """中文类说明：复用FujiMod GPL-2.0-only加载程序和布局，绑定GFX100S文件接口。"""

    def __init__(self, root, config):
        """方法说明：读取仓库自带的固定版模板，取得本机启动配方。"""
        self.assets = root / 'third_party/fujimod'
        self.config = config
        self.layout = json.loads((self.assets / 'sd-boot-v1-xp4-loader.generated.json').read_text('utf-8'))['ffinit']
        self.symbols = self.layout['symbols']

    @staticmethod
    def immediate(word, value):
        """方法说明：替换ARM MOVW／MOVT的16位立即数字段。"""
        return (word & ~0x000F0FFF) | ((value & 0xF000) << 4) | (value & 0xFFF)

    @staticmethod
    def branch(site, target, link=False):
        """方法说明：编码当前SRAM范围内的ARM相对跳转。"""
        return (0xEB000000 if link else 0xEA000000) | (((target - site - 8) // 4) & 0xFFFFFF)

    def build(self, inverted, payload):
        """方法说明：从DAT提取DDR设置和头部，重定位模板、寄存器表与ROM文件接口。"""
        setup, api = self.config['setup'], self.config['file_api']
        template = (self.assets / 'sd-boot-v1-xp4-loader.generated.bin').read_bytes()
        prefix = inverted[setup['dat_offset']:setup['dat_offset'] + setup['active_size']]
        code = prefix[setup['code_offset']:setup['code_offset'] + setup['code_size']]
        data_start = setup['code_offset'] + setup['code_size']
        data = bytearray(prefix[data_start:setup['continuation_offset']])
        base = api['load_address']
        region = base + 0x4000
        data_address = region + self.symbols['ffinit_setup_data']
        source_data = setup['flash_aperture'] + data_start
        update_end = setup['flash_aperture'] + len(inverted) - setup['dat_offset']
        for at in range(0, len(data), 4):
            value = struct.unpack_from('<I', data, at)[0]
            if setup['flash_aperture'] <= value < update_end:
                struct.pack_into('<I', data, at, data_address + value - source_data)
        suffix = template[self.layout['suffix']['offset']:self.layout['suffix']['offset'] + self.layout['suffix']['size']]
        size = 0x4000 + self.symbols['ffinit_setup_data'] + len(data) + len(suffix)
        output = bytearray(((size + 3) & ~3) + 16)
        output[:len(code)] = code
        text = self.layout['text']
        output[0x4000:0x4000 + text['size']] = template[text['offset']:text['offset'] + text['size']]
        for index in range(256):
            value = index
            for _ in range(8):
                value = (value >> 1) ^ (0xEDB88320 if value & 1 else 0)
            struct.pack_into('<I', output, 0x4000 + self.symbols['ffinit_crc_table'] + index * 4, value)
        workspace = (len(payload) + 0xFFFF) & ~0xFFFF
        struct.pack_into('<9I', output, 0x4000 + self.symbols['ffinit_config'],
                         0, len(payload), zlib.crc32(payload), workspace, api['mount'], api['open'],
                         api['read'], api['close'], data_address)
        header = 0x4000 + self.symbols['ffinit_boot_header']
        output[header:header + 0x800] = prefix[:0x800]
        data_offset = 0x4000 + self.symbols['ffinit_setup_data']
        output[data_offset:data_offset + len(data)] = data
        output[data_offset + len(data):data_offset + len(data) + len(suffix)] = suffix
        stack = api['workspace'] & ~0xFFF
        for at, kind, value in self.layout['fixups']:
            if value == -1:
                address = stack
            elif value == -2:
                address = base + 4
            else:
                shifted = value + len(data) - 4 if value >= self.symbols['ffinit_setup_data'] + 4 else value
                address = region + shifted
            location = 0x4000 + at
            old = struct.unpack_from('<I', output, location)[0]
            new = address if kind == 2 else self.immediate(old, address if kind == 43 else address >> 16)
            struct.pack_into('<I', output, location, new)
        for at in range(0, len(code) - 4, 4):
            low, high = struct.unpack_from('<2I', code, at)
            if (low >> 28 == high >> 28 and (low & 0x0FF00000) == 0x03000000
                    and (high & 0x0FF00000) == 0x03400000 and (low >> 12 & 15) == (high >> 12 & 15)):
                value = ((low >> 4 & 0xF000) | (low & 0xFFF)) | (((high >> 4 & 0xF000) | (high & 0xFFF)) << 16)
                if setup['flash_aperture'] <= value < update_end:
                    relocated = data_address + value - source_data
                    struct.pack_into('<2I', output, at, self.immediate(low, relocated), self.immediate(high, relocated >> 16))
        struct.pack_into('<I', output, 0, self.branch(0, 0x4000 + self.symbols['ffinit_entry']))
        struct.pack_into('<I', output, 0xA0, region + self.symbols['ffinit_dram_ready'])
        return output

    def fast(self, init, packed_stage=None):
        """方法说明：重定位上游Fast程序，接通多块读、流水CRC和可选紧凑还原表。"""
        layout = json.loads((self.assets / 'sd-boot-v1-xp4-sd-card-fast-read.generated.json').read_text('utf-8'))
        api = self.config['file_api']
        base, offset = api['load_address'], 0x2000
        symbols = {key: base + offset + value for key, value in layout['symbols'].items()}
        program = bytearray((self.assets / 'sd-boot-v1-xp4-sd-card-fast-read.generated.bin').read_bytes())
        for at in layout['fixups']:
            value = struct.unpack_from('<I', program, at)[0]
            struct.pack_into('<I', program, at, base + offset + value)
        native = {key: base + 0x4000 + value for key, value in self.symbols.items()}
        config = layout['symbols']['sd_card_fast_read_config']
        workspace = struct.unpack_from('<I', init, 0x4000 + self.symbols['ffinit_config'] + 12)[0]
        struct.pack_into('<I', init, 0x4000 + self.symbols['ffinit_config'] + 24, symbols['sd_card_fast_read'])
        struct.pack_into('<5I', program, config, 0xFFFC4000, api['read'], workspace + 0x1000,
                         native['ffinit_crc_table'], native['ffinit_config'] + 8)
        for name, target in [('sd_card_fast_read_ffinit_load', 'ffinit_load'),
                             ('sd_card_fast_read_ffinit_enter_ram', 'ffinit_enter_ram')]:
            struct.pack_into('<I', program, layout['symbols'][name], native[target])
        for start, stop, target, replacement, link in [
            ('ffinit_dram_ready', 'ffinit_resume_setup', 'ffinit_load', 'sd_card_fast_read_entry', False),
            ('ffinit_load', 'ffinit_entry', 'ffinit_enter_ram', 'sd_card_fast_read_enter_ram', True)]:
            site = next(at for at in range(native[start] - base, native[stop] - base, 4)
                        if struct.unpack_from('<I', init, at)[0] == self.branch(base + at, native[target], link))
            struct.pack_into('<I', init, site, self.branch(base + site, symbols[replacement], link))
        site = native['ffinit_crc32'] - base
        struct.pack_into('<I', init, site, self.branch(base + site, symbols['sd_card_fast_read_crc32']))
        if packed_stage:
            struct.pack_into('<4I', program, config + 20, packed_stage['address'], packed_stage['header'],
                             packed_stage['records'], packed_stage['size'])
        init[offset:offset + len(program)] = program
        return init
