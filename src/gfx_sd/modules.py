"""中文模块说明：按配置组合冻结RA、FC和眼搜索优化差分，并支持ARM源片段重汇编。"""

import json

from .film_art import FilmArtwork


class FeatureModules:
    """中文类说明：差分使用固件地址、数据偏移与长度，保留独立模块依赖。"""

    def __init__(self, root):
        """方法说明：所有源代码与差分均相对于当前仓库目录定位。"""
        self.root = root

    def apply(self, image, enabled, assemble=False):
        """方法说明：依次合入所选模块；可选从对应ARM源片段重新生成机器码。"""
        applied = []
        for name in enabled:
            module = json.loads((self.root / f'assets/modules/{name}.json').read_text('utf-8'))
            if any(dependency not in applied for dependency in module['requires']):
                raise ValueError(f'{name}所需的前置模块为{module["requires"]}')
            payload = (self.root / module['payload']).read_bytes()
            image.extend(bytes(module['output_bytes'] - len(image)))
            for address, offset, size in module['records']:
                image[address:address + size] = payload[offset:offset + size]
            if name == 'fc':
                FilmArtwork.fit_fc_quick(image)
            applied.append(name)
        count = self.assemble(image, enabled) if assemble else 0
        return image, dict(enabled=applied, reassembled=count)

    def assemble(self, image, enabled):
        """方法说明：用Keystone重汇编60份已定位ARM片段，并保持各片段原有代码槽。"""
        from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
        assembler = Ks(KS_ARCH_ARM, KS_MODE_ARM)
        entries = json.loads((self.root / 'assets/modules/assembly.json').read_text('utf-8'))
        count = 0
        for entry in entries:
            if entry['module'] not in enabled:
                continue
            source = (self.root / entry['source']).read_text('utf-8')
            source = '\n'.join(line for line in source.splitlines() if not line.lstrip().startswith('@'))
            code = bytes(assembler.asm(source, addr=entry['address'])[0])
            if len(code) > entry['bytes']:
                raise ValueError(f'{entry["source"]}超出当前代码槽；请同步调整模块布局')
            image[entry['address']:entry['address'] + len(code)] = code
            count += 1
        return count
