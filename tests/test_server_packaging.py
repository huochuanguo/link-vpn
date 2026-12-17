"""验证 Windows 换行不会进入 Ubuntu 安装包。"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('build_server', ROOT / 'packaging/build_server.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)


@unittest.skipUnless(os.name == 'posix' and shutil.which('dpkg-deb'), '需要 Linux 和 dpkg-deb')
class ServerPackagingTests(unittest.TestCase):
    def test_crlf_checkout_produces_executable_lf_launcher(self):
        run = subprocess.run

        def build_or_run(command, **kwargs):
            if command[0] == 'test-go':
                Path(command[command.index('-o') + 1]).write_bytes(b'test-placeholder')
                return subprocess.CompletedProcess(command, 0)
            return run(command, **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            source, output, unpacked = (parent / name for name in ('source', 'output', 'unpacked'))
            for path in ('server/cli.py', 'server/link-vpn-server.service', 'packaging/build_server.py'):
                target = source / path
                target.parent.mkdir(exist_ok=True, parents=True)
                target.write_bytes((ROOT / path).read_text(encoding='utf-8').encode('utf-8').replace(b'\n', b'\r\n'))
            for path in ('LICENSE', 'README.md', 'SERVER.md', 'THIRD_PARTY_NOTICES.md', 'VALIDATION.md'):
                (source / path).touch()
            shutil.copyfile(ROOT / 'VERSION', source / 'VERSION')
            with patch.object(builder, 'ROOT', source), patch.object(builder.subprocess, 'run', side_effect=build_or_run):
                builder.build(output, 'test-go')

            package = next(output.glob('*.deb'))
            self.assertEqual(subprocess.check_output(['dpkg-deb', '-f', str(package), 'Version'], text=True).strip(),
                             builder.VERSION)
            subprocess.run(['dpkg-deb', '-x', str(package), str(unpacked)], check=True)
            self.assertEqual((unpacked / 'opt/link-vpn-server/VERSION').read_text().strip(), builder.VERSION)
            launcher = unpacked / 'usr/sbin/link-vpn-server'
            self.assertEqual(launcher.read_bytes().split(b'\n', 1)[0], b'#!/usr/bin/python3 -I')
            self.assertNotIn(b'\r', launcher.read_bytes())
            self.assertTrue(os.access(launcher, os.X_OK))
            unit = unpacked / 'usr/lib/systemd/system/link-vpn-server.service'
            self.assertNotIn(b'\r', unit.read_bytes())
            settings = unit.read_text().splitlines()
            for setting in ('Restart=on-failure', 'RestartSec=30s', 'RestartPreventExitStatus=75 78',
                            'RuntimeDirectoryPreserve=restart', 'CacheDirectory=link-vpn-server',
                            'CacheDirectoryMode=0700'):
                self.assertIn(setting, settings)
            if os.access('/usr/bin/python3', os.X_OK):
                self.assertEqual(subprocess.check_output([str(launcher), '--version'], text=True).strip(),
                                 f'Link VPN Server {builder.VERSION}')

            with tarfile.open(next(output.glob('*.tar.gz'))) as archive:
                with archive.extractfile(f'link-vpn-{builder.VERSION}/VERSION') as entry:
                    self.assertEqual(entry.read().decode('ascii').strip(), builder.VERSION)
                for path in ('server/cli.py', 'server/link-vpn-server.service', 'packaging/build_server.py'):
                    with archive.extractfile(f'link-vpn-{builder.VERSION}/{path}') as entry:
                        self.assertNotIn(b'\r', entry.read())
