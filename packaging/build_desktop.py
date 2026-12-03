#!/usr/bin/python3
"""Build an Ubuntu 24.04 amd64 desktop bundle and matching source archive."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile

from build_server import ROOT, add_source_file, needs_lf, source_files, write

VERSION = '0.2.3'


def add_path(archive, path, name):
    info = archive.gettarinfo(str(path), arcname=name)
    info.uid = info.gid = 0
    info.uname = info.gname = 'root'
    if path.is_file():
        add_source_file(archive, path, info)
    else:
        archive.addfile(info)


def build(output, go):
    output.mkdir(parents=True, exist_ok=True)
    stem = f'link-vpn-desktop_{VERSION}_ubuntu24.04_amd64'
    with tempfile.TemporaryDirectory(prefix='link-vpn-desktop-build-') as directory:
        stage = Path(directory) / f'link-vpn-desktop-{VERSION}'
        binary = stage / 'bin/link-core'
        binary.parent.mkdir(parents=True)
        environment = dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH='amd64')
        subprocess.run([go, '-C', str(ROOT / 'core'), 'build', '-trimpath', '-buildvcs=false',
                        '-ldflags=-s -w', '-o', str(binary), './cmd/link-core'],
                       env=environment, check=True)
        binary.chmod(0o755)
        # Explicit payload: no checkout-wide copy, local settings, old binaries,
        # credentials or build caches. Build only in the temporary stage.
        for relative in ['install.py', 'make_manifest.py', 'ui/app.py', 'ui/storage.py',
                         'system/link-vpn-helper', 'system/org.linkvpn.connect.policy',
                         'Link VPN.desktop', 'LICENSE', 'README.md', 'SERVER.md',
                         'THIRD_PARTY_NOTICES.md', 'VALIDATION.md']:
            source = ROOT / relative
            if source.is_symlink() or not source.is_file() or ROOT not in source.resolve().parents:
                raise RuntimeError('Invalid desktop payload path: ' + relative)
            target = stage / relative
            mode = 0o755 if relative in {'install.py', 'system/link-vpn-helper'} else 0o644
            if needs_lf(source):
                # 校验清单必须基于安装包里的 LF 文件，而不是 Windows 检出副本。
                write(target, source.read_text(encoding='utf-8'), mode)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
                target.chmod(mode)
        subprocess.run([sys.executable, '-I', str(stage / 'make_manifest.py')], cwd=stage, check=True)
        if json.loads((stage / 'manifest.json').read_text())['version'] != VERSION:
            raise RuntimeError('Desktop package and manifest versions do not match')
        stage.chmod(0o755)
        for path in stage.rglob('*'):
            if path.is_dir():
                path.chmod(0o755)
        with tarfile.open(output / (stem + '.tar.gz'), 'w:gz') as archive:
            add_path(archive, stage, stage.name)
            for path in sorted(stage.rglob('*')):
                add_path(archive, path, stage.name + '/' + path.relative_to(stage).as_posix())
    source = output / f'link-vpn-desktop-{VERSION}-source.tar.gz'
    with tarfile.open(source, 'w:gz') as archive:
        for path in source_files():
            add_path(archive, path, f'link-vpn-desktop-{VERSION}/' + path.relative_to(ROOT).as_posix())
    names = [stem + '.tar.gz', source.name]
    write(output / 'SHA256SUMS', ''.join(
        hashlib.sha256((output / name).read_bytes()).hexdigest() + '  ' + name + '\n' for name in names))
    print('Artifacts: ' + str(output))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'dist/desktop')
    parser.add_argument('--go', default='go', help='Go executable (1.26 or newer)')
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.go)
