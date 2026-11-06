"""Opt-in first-start regression against a real user systemd manager.

No VPN, root permissions, system units or credentials are involved. Run with:
LINK_VPN_SYSTEMD_USER_TEST=1 python3 -B -m unittest discover -s tests -p test_server_systemd.py -v
"""
from contextlib import redirect_stdout
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('server_cli_systemd', ROOT / 'server/cli.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


@unittest.skipUnless(os.environ.get('LINK_VPN_SYSTEMD_USER_TEST') == '1', 'requires opt-in and a running user systemd manager')
class SystemdFirstStartTests(unittest.TestCase):
    def test_installed_but_unloaded_unit_starts_through_cli(self):
        real_run = subprocess.run
        unit = 'link-vpn-first-start-' + uuid.uuid4().hex + '.service'
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / unit
            path.write_text('[Unit]\nDescription=Link VPN first start regression probe\n[Service]\nType=oneshot\nExecStart=/usr/bin/true\n')
            calls = []

            def user_systemctl(command, **kwargs):
                self.assertEqual(command[0], '/usr/bin/systemctl')
                result = real_run([command[0], '--user', *command[1:]], **kwargs)
                calls.append((command[1], result.returncode))
                return result

            try:
                real_run(['/usr/bin/systemctl', '--user', 'link', '--runtime', str(path)], capture_output=True, check=True)
                with patch.object(cli, 'UNIT', unit), patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', side_effect=user_systemctl), redirect_stdout(io.StringIO()):
                    self.assertEqual(cli.main(['start']), 0)
                self.assertEqual(calls, [('reset-failed', 1), ('start', 0)])
            finally:
                real_run(['/usr/bin/systemctl', '--user', 'stop', unit], capture_output=True)
                real_run(['/usr/bin/systemctl', '--user', 'disable', '--runtime', unit], capture_output=True)
                real_run(['/usr/bin/systemctl', '--user', 'daemon-reload'], capture_output=True, check=True)


if __name__ == '__main__':
    unittest.main()
