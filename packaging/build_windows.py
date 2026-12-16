#!/usr/bin/python3
"""构建 Windows x64 安装包：Go 核心 + 自包含 WPF 界面 + wintun，由 Inno Setup 封装。

产物：dist/windows/LinkVPN-<版本>-setup-x64.exe 与 SHA256SUMS。
前置：Go 1.26+、.NET SDK 10+、Inno Setup 6（iscc.exe）。
"""
import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

import build_server

ROOT = build_server.ROOT
VERSION = build_server.VERSION

WINTUN_VERSION = '0.14.1'
WINTUN_DLL = ROOT / 'packaging' / 'vendor' / f'wintun-{WINTUN_VERSION}.dll'
# 官方 wintun.net 0.14.1 构建中未经修改的 wintun.dll 的 SHA256。预编译二进制
# 许可（第 3.d 条）要求从官方渠道分发且不得修改，因此任何不匹配都直接失败。
WINTUN_SHA256 = 'e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce'
WINTUN_LICENSE = ROOT / 'packaging' / 'vendor' / 'wintun-prebuilt-binaries-license.txt'


def find_iscc(explicit=None):
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise RuntimeError(f'iscc 不存在: {explicit}')
        return str(path)
    found = shutil.which('iscc')
    if found:
        return found
    candidates = [
        Path(os.environ.get('ProgramFiles(x86)', r'C:\Program Files (x86)')) / 'Inno Setup 6' / 'iscc.exe',
        Path(os.environ.get('ProgramFiles', r'C:\Program Files')) / 'Inno Setup 6' / 'iscc.exe',
        Path(os.environ.get('LOCALAPPDATA', '')) / 'Programs' / 'Inno Setup 6' / 'iscc.exe',
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise RuntimeError('未找到 Inno Setup 6：请安装（winget install JRSoftware.InnoSetup）或用 --iscc 指定 iscc.exe')


def build(output, go='go', dotnet='dotnet', iscc=None):
    output = output.resolve()
    digest = hashlib.sha256(WINTUN_DLL.read_bytes()).hexdigest()
    if digest != WINTUN_SHA256:
        raise RuntimeError(f'wintun.dll SHA256 不匹配: {digest}（期望 {WINTUN_SHA256}）')
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='link-vpn-windows-build-') as directory:
        stage = Path(directory) / 'staging'
        stage.mkdir()
        environment = dict(os.environ, CGO_ENABLED='0', GOOS='windows', GOARCH='amd64')
        subprocess.run([go, '-C', str(ROOT / 'core'), 'build', '-trimpath', '-buildvcs=false',
                        '-ldflags', f'-s -w -X main.version={VERSION}',
                        '-o', str(stage / 'link-core.exe'), './cmd/link-core'],
                       env=environment, check=True)
        # 自包含目录式发布：不依赖用户机器上的 .NET 运行时，也不经 %TEMP% 解包。
        subprocess.run([dotnet, 'publish', str(ROOT / 'gui' / 'LinkVPN.Client' / 'LinkVPN.Client.csproj'),
                        '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
                        '-p', f'Version={VERSION}', '-p', f'InformationalVersion={VERSION}',
                        '-o', str(stage / 'gui')], check=True)
        shutil.copyfile(WINTUN_DLL, stage / 'wintun.dll')
        shutil.copyfile(ROOT / 'gui' / 'LinkVPN.Client' / 'app.ico', stage / 'app.ico')
        shutil.copyfile(WINTUN_LICENSE, stage / 'wintun-prebuilt-binaries-license.txt')
        for name in ['LICENSE', 'THIRD_PARTY_NOTICES.md', 'VERSION', 'WINDOWS.md']:
            shutil.copyfile(ROOT / name, stage / name)
        subprocess.run([find_iscc(iscc), '/Qp',
                        f'/DMyAppVersion={VERSION}',
                        f'/DSetupStagingDir={stage}',
                        f'/DSetupOutputDir={output}',
                        str(ROOT / 'packaging' / 'windows' / 'link-vpn.iss')], check=True)
    produced = output / f'LinkVPN-{VERSION}-setup-x64.exe'
    if not produced.is_file():
        raise RuntimeError('iscc 报告成功但安装包不存在')
    build_server.write_checksums(output, produced)
    print('Artifacts: ' + str(output))
    return produced


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT / 'dist/windows')
    parser.add_argument('--go', default='go', help='Go 可执行文件（1.26 或更新）')
    parser.add_argument('--dotnet', default='dotnet', help='dotnet SDK（10.0 或更新）')
    parser.add_argument('--iscc', default=None, help='iscc.exe 路径（默认自动探测）')
    arguments = parser.parse_args()
    build(arguments.output, arguments.go, arguments.dotnet, arguments.iscc)