#!/usr/bin/python3
"""为同一个版本构建两个安装包、一份源码与一份校验文件。"""
import argparse
from pathlib import Path

import build_desktop
import build_server


def build(output, go):
    desktop = build_desktop.build(output, go, with_source=False)
    server = build_server.build(output, go, with_source=False)
    source = build_server.build_source(output)
    build_server.write_checksums(output, desktop, server, source)
    print('Artifacts: ' + str(output))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=build_server.ROOT / 'dist/release')
    parser.add_argument('--go', default='go', help='Go executable (1.26 or newer)')
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.go)
