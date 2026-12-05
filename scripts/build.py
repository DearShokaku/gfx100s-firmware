"""中文模块说明：独立构建GFX100S SD双文件，默认仅依赖Python标准库。"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from gfx_sd.image import FirmwareImage
from gfx_sd.loader import SdLoader
from gfx_sd.modules import FeatureModules
from gfx_sd.packing import PackedImage


def build(dat, profile, output, loader='fast', layout='packed', assemble=False):
    """方法说明：提取原厂、应用功能模块、生成加载器并写出SD目录和简洁清单。"""
    config = json.loads((ROOT / 'configs/gfx100s-2.13.json').read_text('utf-8'))
    profiles = json.loads((ROOT / 'configs/profiles.json').read_text('utf-8'))
    selected = profiles[profile]
    firmware = FirmwareImage(dat, config)
    image, features = FeatureModules(ROOT).apply(firmware.ram(), selected['modules'], assemble)
    sd_loader = SdLoader(ROOT, config)
    init = sd_loader.build(firmware.data, image)
    stage = None
    if layout == 'packed':
        init, image, stage = PackedImage(ROOT).pack(init, image)
    if loader == 'fast':
        init = sd_loader.fast(init, stage)
    output.mkdir(parents=True, exist_ok=True)

    def save(item):
        """方法说明：两个线程各写一个最终文件，登记一次发行边界摘要。"""
        name, data = item
        (output / name).write_bytes(data)
        return dict(name=name, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

    with ThreadPoolExecutor(max_workers=2) as pool:
        files = list(pool.map(save, [('FFINIT.BIN', init), ('FFBOOT.BIN', image)]))
    manifest = dict(project='gfx100s-fireware', version='0.1.1-preview', model='GFX100S', firmware='2.13',
                    profile=profile, description=selected['description'], modules=features['enabled'],
                    reassembled=features['reassembled'], loader=loader, layout=layout, packing=stage,
                    baseline_revision=selected['revision'], source_firmware=dat.name, files=files)
    (output / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + '\n', 'utf-8')
    print(json.dumps(dict(output=str(output), files=files), ensure_ascii=False), flush=True)
    return manifest


def main():
    """方法说明：解析DAT、可选模块配置、输出目录和源汇编开关。"""
    parser = argparse.ArgumentParser(description='从GFX100S 2.13 DAT构建SD启动包')
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument('--profile', choices=['stock', 'ra', 'ra-fc', 'ra-fc-eye'], default='ra-fc-eye')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--loader', choices=['rom', 'fast'], default='fast')
    parser.add_argument('--layout', choices=['raw', 'packed'], default='packed')
    parser.add_argument('--assemble', action='store_true', help='从ARM源片段重汇编，需要keystone-engine')
    args = parser.parse_args()
    build(args.dat, args.profile, args.output or ROOT / 'sd' / args.profile, args.loader, args.layout, args.assemble)


if __name__ == '__main__':
    main()
