"""中文模块说明：把已构建的SD双文件、清单和说明打成独立版本下载包。"""

import argparse
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def package(profile):
    """方法说明：保留双文件在压缩包根目录，附带当前功能、操作说明与来源登记。"""
    folder = ROOT / 'sd' / profile
    manifest = json.loads((folder / 'manifest.json').read_text('utf-8'))
    destination = ROOT / 'dist' / f'gfx100s-2.13-{"full" if profile == "ra-fc-eye" else profile}-{manifest["version"]}.zip'
    destination.parent.mkdir(exist_ok=True)
    with zipfile.ZipFile(destination, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name in ['FFINIT.BIN', 'FFBOOT.BIN', 'manifest.json']:
            archive.write(folder / name, name)
        for name in ['README.md', 'CHANGELOG.md', 'UPSTREAM.md', 'LICENSE', 'docs/功能与测试状态.md', 'docs/构建说明.md', 'docs/验证结果.json', 'docs/眼搜索优化.md', 'docs/FC图标尺寸修复.md', 'docs/FC图标尺寸验证.json', 'docs/images/fc-q-before.png', 'docs/images/fc-q-ra.png', 'docs/images/fc-q-after.png', 'docs/SD卡准备.md', 'docs/菜单自动翻页排查.md', 'docs/菜单跳页反馈摘要.json', 'docs/菜单ROM读卡对照验证.json']:
            archive.write(ROOT / name, name)
    print(json.dumps(dict(archive=str(destination), bytes=destination.stat().st_size), ensure_ascii=False))
    return destination


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='打包已构建SD文件')
    parser.add_argument('--profile', choices=['stock', 'ra', 'ra-fc', 'ra-fc-eye'], default='ra-fc-eye')
    package(parser.parse_args().profile)
