#!/usr/bin/python3
"""为同一个版本构建安装包、一份源码与一份校验文件；--windows 追加 Windows 安装器。"""
import argparse
from pathlib import Path

import build_desktop
import build_server
import build_windows


def build(output, go, windows=False):
    desktop = build_desktop.build(output, go, with_source=False)
    server = build_server.build(output, go, with_source=False)
    artifacts = [desktop, server]
    if windows:
        artifacts.append(build_windows.build(output, go))
    source = build_server.build_source(output)
    build_server.write_checksums(output, *artifacts, source)
    print('Artifacts: ' + str(output))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=build_server.ROOT / 'dist/release')
    parser.add_argument('--go', default='go', help='Go executable (1.26 or newer)')
    parser.add_argument('--windows', action='store_true',
                        help='同时构建 Windows x64 安装器（需要 .NET SDK 10+ 与 Inno Setup 6）')
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.go, arguments.windows)