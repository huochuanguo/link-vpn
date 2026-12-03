#!/usr/bin/python3
"""Install a hash-checked build and remove the superseded personal-client components."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

BASE = Path(__file__).resolve().parent
DEST = Path('/opt/link-vpn')
HELPER = Path('/usr/local/libexec/link-vpn-helper')
POLICY = Path('/usr/share/polkit-1/actions/org.linkvpn.connect.policy')
DESKTOP = Path('/usr/share/applications/org.linkvpn.Client.desktop')


def main():
    if os.geteuid() != 0:
        os.execv('/usr/bin/pkexec', ['pkexec', '/usr/bin/python3', '-I', str(Path(__file__).resolve())])
    for unit in ['link-vpn.service', 'buaa-connect.service']:
        if subprocess.run(['/usr/bin/systemctl', 'is-active', '--quiet', unit]).returncode == 0:
            raise RuntimeError('请先断开当前连接，再安装更新。')
    manifest = json.loads((BASE / 'manifest.json').read_text())
    allowed = ['bin/link-core', 'ui/app.py', 'ui/storage.py', 'VERSION', 'system/link-vpn-helper',
               'system/org.linkvpn.connect.policy', 'LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md', 'Link VPN.desktop']
    payload = {}
    for relative in allowed:
        path = BASE / relative
        if path.is_symlink() or not path.is_file() or BASE not in path.resolve().parents:
            raise RuntimeError('安装文件路径无效：' + relative)
        content = path.read_bytes()
        if hashlib.sha256(content).hexdigest() != manifest['files'].get(relative):
            raise RuntimeError('安装文件校验失败：' + relative)
        payload[relative] = content
    if payload['VERSION'].decode('ascii').strip() != manifest.get('version'):
        raise RuntimeError('安装包版本与清单不一致。')
    if DEST.is_symlink() or (DEST.exists() and not (DEST / 'INSTALLATION.json').is_file()):
        raise RuntimeError('目标目录不属于本程序，停止安装。')
    legacy = Path('/opt/buaa-connect')
    if legacy.exists():
        marker = legacy / 'INSTALLATION.json'
        if legacy.is_symlink() or not marker.is_file() or json.loads(marker.read_text()).get('application') != 'Buaa Connect':
            raise RuntimeError('旧版安装标记不匹配，停止迁移。')
    for relative in ['bin/link-core', 'ui/app.py', 'ui/storage.py', 'VERSION', 'LICENSE', 'README.md', 'THIRD_PARTY_NOTICES.md']:
        target = DEST / relative
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        target.write_bytes(payload[relative])
        target.chmod(0o755 if relative == 'bin/link-core' else 0o644)
        os.chown(target, 0, 0)
    for directory in [DEST, DEST / 'bin', DEST / 'ui']:
        directory.chmod(0o755)
        os.chown(directory, 0, 0)
    for destination, source, mode in [(HELPER, 'system/link-vpn-helper', 0o755),
                                      (POLICY, 'system/org.linkvpn.connect.policy', 0o644),
                                      (DESKTOP, 'Link VPN.desktop', 0o644)]:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload[source])
        destination.chmod(mode)
        os.chown(destination, 0, 0)
    marker = DEST / 'INSTALLATION.json'
    marker.write_text(json.dumps(manifest, ensure_ascii=False, indent=2))
    marker.chmod(0o644)
    os.chown(marker, 0, 0)
    if legacy.exists():
        shutil.rmtree(legacy)
    for filename in ['/usr/local/libexec/buaa-connect-helper', '/usr/share/polkit-1/actions/org.buaa.connect.policy', '/usr/share/applications/org.buaa.Connect.desktop']:
        Path(filename).unlink(missing_ok=True)
    subprocess.run(['/usr/bin/update-desktop-database', '/usr/share/applications'], check=True)
    print('Link VPN 已安装，旧版系统组件已移除。')


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('安装失败：' + str(error), file=sys.stderr)
        sys.exit(1)
