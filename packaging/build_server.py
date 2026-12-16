#!/usr/bin/python3
"""Build an Ubuntu Server 22.04/24.04 amd64 package and matching source archive."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
VERSION = (ROOT / 'VERSION').read_text(encoding='ascii').strip()
if not re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}', VERSION):
    raise ValueError('VERSION must be a numeric major.minor.patch version')


def write(path, content, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8', newline='\n')
    path.chmod(mode)


def source_files():
    # Explicit source roots; never walk user configuration, .git, build caches,
    # binaries or unrelated files from the surrounding workspace.
    top = ['.gitattributes', '.gitignore', 'LICENSE', 'README.md', 'SERVER.md', 'THIRD_PARTY_NOTICES.md',
           'VALIDATION.md', 'WINDOWS.md', 'install.py', 'make_manifest.py', 'Link VPN.desktop', 'VERSION']
    paths = [ROOT / name for name in top]
    for directory in ['core', 'ui', 'system', 'tests', 'server', 'packaging', 'gui']:
        paths.extend((ROOT / directory).rglob('*'))
    for path in sorted(set(paths)):
        if path.is_symlink():
            raise RuntimeError('Source archive cannot contain symlinks: ' + str(path))
        if not path.is_file() or '__pycache__' in path.parts or '.git' in path.parts \
                or 'bin' in path.parts or 'obj' in path.parts \
                or path.suffix in {'.pyc', '.log', '.cred', '.deb', '.exe'}:
            continue
        is_top = path in [ROOT / name for name in top]
        # vendor 目录整体入档：wintun.dll 与许可文本是分发的一部分，源码归档需可审计。
        is_vendor = ROOT.joinpath('packaging', 'vendor') in path.parents
        if not is_top and not is_vendor \
                and path.suffix not in {'.go', '.py', '.md', '.yml', '.yaml', '.png', '.plist', '.policy', '.service',
                                        '.cs', '.csproj', '.xaml', '.slnx', '.iss', '.ps1'} \
                and path.name not in {'LICENSE', 'Dockerfile', 'go.mod', 'go.sum', '.gitignore', 'config.toml.example', 'link-vpn-helper'}:
            continue
        yield path


def needs_lf(path):
    return path.suffix in {'.py', '.service', '.desktop', '.policy', '.iss', '.ps1'} or path.name in {'link-vpn-helper', 'VERSION'}


def add_source_file(archive, path, info):
    if needs_lf(path):
        data = path.read_bytes().replace(b'\r\n', b'\n')
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    else:
        with path.open('rb') as stream:
            archive.addfile(info, stream)


def build_source(output, name='link-vpn'):
    root_name = f'{name}-{VERSION}'
    source = output / f'{root_name}-source.tar.gz'
    with tarfile.open(source, 'w:gz') as archive:
        for path in source_files():
            info = archive.gettarinfo(str(path), arcname=f'{root_name}/' + path.relative_to(ROOT).as_posix())
            info.uid = info.gid = 0
            info.uname = info.gname = 'root'
            add_source_file(archive, path, info)
    return source


def write_checksums(output, *files):
    write(output / 'SHA256SUMS', ''.join(
        hashlib.sha256(path.read_bytes()).hexdigest() + '  ' + path.name + '\n' for path in files))


def build(output, go, *, with_source=True):
    output.mkdir(parents=True, exist_ok=True)
    package = output / f'link-vpn-server_{VERSION}_amd64.deb'
    with tempfile.TemporaryDirectory(prefix='link-vpn-server-build-') as directory:
        stage = Path(directory) / 'package'
        binary = stage / 'opt/link-vpn-server/bin/link-core'
        binary.parent.mkdir(parents=True)
        environment = dict(os.environ, CGO_ENABLED='0', GOOS='linux', GOARCH='amd64')
        subprocess.run([go, '-C', str(ROOT / 'core'), 'build', '-trimpath', '-buildvcs=false', '-ldflags=-s -w',
                        '-o', str(binary), './cmd/link-core'], env=environment, check=True)
        binary.chmod(0o755)
        write(binary.parent.parent / 'VERSION', VERSION + '\n')
        cli = stage / 'usr/sbin/link-vpn-server'
        # 不能直接复制 Windows 检出的 CRLF，否则 Linux 会把回车传给 Python 的 -I 参数。
        write(cli, (ROOT / 'server/cli.py').read_text(encoding='utf-8'), 0o755)
        service = stage / 'usr/lib/systemd/system/link-vpn-server.service'
        write(service, (ROOT / 'server/link-vpn-server.service').read_text(encoding='utf-8'))
        docs = stage / 'usr/share/doc/link-vpn-server'
        docs.mkdir(parents=True)
        for name in ['LICENSE', 'README.md', 'SERVER.md', 'THIRD_PARTY_NOTICES.md', 'VALIDATION.md']:
            shutil.copyfile(ROOT / name, docs / name)
            (docs / name).chmod(0o644)
        write(stage / 'DEBIAN/control', f'''Package: link-vpn-server
Version: {VERSION}
Section: net
Priority: optional
Architecture: amd64
Maintainer: Link VPN contributors
Depends: python3 (>= 3.10), python3-cryptography (>= 3.4.8), systemd (>= 249), iproute2
Installed-Size: {sum(p.stat().st_size for p in stage.rglob('*') if p.is_file()) // 1024 + 1}
Description: Headless VPN client with encrypted credentials
 Native Ubuntu Server 22.04/24.04 client with pinned certificates, managed routes,
 privilege separation, and optional boot-time connection.
''')
        write(stage / 'DEBIAN/postinst', '''#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
echo 'Link VPN Server installed. Run: sudo link-vpn-server configure'
exit 0
''', 0o755)
        write(stage / 'DEBIAN/prerm', '''#!/bin/sh
set -e
case "$1" in
    remove|deconfigure)
        if [ -d /run/systemd/system ]; then
            systemctl stop link-vpn-server.service || true
            systemctl disable link-vpn-server.service || true
        fi
        ;;
esac
exit 0
''', 0o755)
        write(stage / 'DEBIAN/postrm', '''#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload
fi
# Operator credentials are intentionally retained during remove/purge.
exit 0
''', 0o755)
        stage.chmod(0o755)
        for path in stage.rglob('*'):
            if path.is_dir():
                path.chmod(0o755)
        subprocess.run(['dpkg-deb', '--root-owner-group', '--build', str(stage), str(package)], check=True)
    if with_source:
        write_checksums(output, package, build_source(output))
        print('Artifacts: ' + str(output))
    return package


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'dist/server')
    parser.add_argument('--go', default='go', help='Go executable (1.26 or newer)')
    arguments = parser.parse_args()
    build(arguments.output.resolve(), arguments.go)
