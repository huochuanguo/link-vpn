"""Headless CLI security tests; all credentials and probes are synthetic."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('server_cli', ROOT / 'server/cli.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

INFO = {'event': 'certificate', 'host': 'vpn.example:8443', 'fingerprint': 'a' * 64, 'legacy_required': False}
REQUEST = {'server': 'vpn.example:8443', 'username': 'synthetic-user',
           'password': 'synthetic-password', 'fingerprint': 'a' * 64, 'allow_legacy': False}


class HeadlessCLITests(unittest.TestCase):
    def test_endpoint_validation(self):
        self.assertEqual(cli.normalize_server('HTTPS://VPN.EXAMPLE:8443/'), 'vpn.example:8443')
        self.assertEqual(cli.normalize_server('2001:db8::1'), '[2001:db8::1]:443')
        for address in ['vpn.example:0', 'vpn.example:65536', 'http://vpn.example', 'https://user:password@vpn.example', 'vpn.example/path', 'bad_host', '[fe80::1%lo]']:
            with self.subTest(address=address), self.assertRaises(ValueError):
                cli.normalize_server(address)

    def test_configure_refuses_pipeline_passwords(self):
        with patch.object(cli.os, 'geteuid', return_value=0), patch.object(cli.sys.stdin, 'isatty', return_value=False), patch.object(cli, 'encrypt_connection') as encrypt:
            with self.assertRaises(ValueError):
                cli.configure()
            encrypt.assert_not_called()

    def test_mismatched_certificate_never_requests_password(self):
        with patch.object(cli, 'require_root'), patch.object(cli.sys.stdin, 'isatty', return_value=True), patch.object(cli, 'unit_active', return_value=False), patch.object(cli, 'probe', return_value=INFO), patch('builtins.input', side_effect=['vpn.example:8443', 'b' * 64]), patch.object(cli.getpass, 'getpass') as password, redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                cli.configure()
            password.assert_not_called()

    def test_legacy_tunnel_requires_explicit_consent(self):
        with patch.object(cli, 'require_root'), patch.object(cli.sys.stdin, 'isatty', return_value=True), patch.object(cli, 'unit_active', return_value=False), patch.object(cli, 'probe', return_value=dict(INFO, legacy_required=True)), patch('builtins.input', side_effect=['vpn.example:8443', 'a' * 64, '']), patch.object(cli.getpass, 'getpass') as password, redirect_stdout(io.StringIO()):
            with self.assertRaises(ValueError):
                cli.configure()
            password.assert_not_called()

    def test_interactive_configuration_does_not_print_password(self):
        output = io.StringIO()
        with patch.object(cli, 'require_root'), patch.object(cli.sys.stdin, 'isatty', return_value=True), patch.object(cli, 'unit_active', return_value=False), patch.object(cli, 'probe', return_value=INFO), patch('builtins.input', side_effect=['vpn.example:8443', 'a' * 64, 'synthetic-user']), patch.object(cli.getpass, 'getpass', return_value='synthetic-password'), patch.object(cli, 'encrypt_connection') as encrypt, redirect_stdout(output):
            cli.configure()
            encrypt.assert_called_once_with(REQUEST)
        self.assertNotIn('synthetic-password', output.getvalue())

    def test_start_is_blocked_before_any_systemctl_call_without_configuration(self):
        with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured', side_effect=ValueError('not configured')), patch.object(cli.subprocess, 'run') as run, redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(['start']), 1)
            run.assert_not_called()

    def test_enable_command_has_no_shell_or_credentials(self):
        result = subprocess.CompletedProcess([], 0)
        with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', return_value=result) as run:
            self.assertEqual(cli.main(['enable']), 0)
            self.assertEqual(run.call_args.args[0], ['/usr/bin/systemctl', 'enable', '--now', cli.UNIT])
            self.assertNotIn('shell', run.call_args.kwargs)

    def test_unloaded_unit_does_not_block_first_start_or_enable(self):
        for action in ['start', 'enable']:
            with self.subTest(action=action):
                results = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]
                with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', side_effect=results) as run:
                    self.assertEqual(cli.main([action]), 0)
                    self.assertEqual(run.call_count, 2)
                    self.assertEqual(run.call_args_list[0].args[0], ['/usr/bin/systemctl', 'reset-failed', cli.UNIT])
                    self.assertFalse(run.call_args_list[0].kwargs['check'])
                    expected = ['/usr/bin/systemctl', action]
                    if action == 'enable':
                        expected.append('--now')
                    self.assertEqual(run.call_args_list[1].args[0], expected + [cli.UNIT])

    def test_restart_cancels_pending_retry_and_clears_its_window(self):
        results = [subprocess.CompletedProcess([], 0)] * 4
        with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', side_effect=results) as run:
            self.assertEqual(cli.main(['restart']), 0)
            self.assertEqual([call.args[0][1:] for call in run.call_args_list], [
                ['stop', cli.UNIT], ['reset-failed', cli.UNIT],
                ['clean', '--what=runtime', cli.UNIT], ['start', cli.UNIT],
            ])

    def test_restart_does_not_start_again_if_retry_cleanup_failed(self):
        results = [subprocess.CompletedProcess([], status) for status in (0, 0, 5)]
        with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', side_effect=results) as run:
            self.assertEqual(cli.main(['restart']), 5)
            self.assertEqual(run.call_count, 3)

    def test_stop_and_disable_clear_the_retry_window_without_restarting(self):
        result = subprocess.CompletedProcess([], 0)
        for action, stop_args in [('stop', ['stop']), ('disable', ['disable', '--now'])]:
            with self.subTest(action=action), patch.object(cli, 'require_root'), patch.object(cli.subprocess, 'run', return_value=result) as run:
                self.assertEqual(cli.main([action]), 0)
                self.assertEqual([call.args[0][1:] for call in run.call_args_list], [
                    [*stop_args, cli.UNIT], ['reset-failed', cli.UNIT],
                    ['clean', '--what=runtime', cli.UNIT],
                ])

    def test_actual_start_failure_is_returned_after_failed_reset(self):
        results = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 5)]
        with patch.object(cli, 'require_root'), patch.object(cli, 'check_configured'), patch.object(cli.subprocess, 'run', side_effect=results):
            self.assertEqual(cli.main(['start']), 5)

    def test_certificate_output_removes_terminal_control_characters(self):
        self.assertNotIn('\x1b', cli.terminal_text('bad\x1b[2J\nsubject'))


@contextmanager
def private_configuration():
    with tempfile.TemporaryDirectory() as directory:
        folder = Path(directory) / 'config'
        with patch.object(cli, 'CONFIG_DIR', folder), patch.object(cli, 'CREDENTIAL', folder / 'connection.cred'), patch.object(cli, 'MASTER_KEY', folder / 'master.key'):
            yield folder


@unittest.skipUnless(os.geteuid() == 0, 'run with unshare -Ur to test root-owned files without host privileges')
class HeadlessCredentialTests(unittest.TestCase):
    def test_real_encryption_is_private_and_contains_no_plaintext(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        with private_configuration() as folder, patch.object(cli.subprocess, 'run') as run:
            cli.encrypt_connection(REQUEST)
            encrypted, key = cli.CREDENTIAL.read_bytes(), cli.MASTER_KEY.read_bytes()
            self.assertEqual(folder.stat().st_mode & 0o777, 0o700)
            for path in [cli.CREDENTIAL, cli.MASTER_KEY]:
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                self.assertEqual(path.stat().st_uid, 0)
            self.assertNotIn(REQUEST['password'].encode(), encrypted)
            self.assertEqual(len(key), 32)
            size = len(cli.CREDENTIAL_MAGIC)
            self.assertEqual(encrypted[:size], cli.CREDENTIAL_MAGIC)
            self.assertEqual(json.loads(AESGCM(key).decrypt(encrypted[size:size+12], encrypted[size+12:], cli.CREDENTIAL_MAGIC)), REQUEST)
            self.assertEqual(len(list(folder.iterdir())), 2)
            run.assert_not_called()  # No password-bearing subprocess, argv or environment.

    def test_reconfiguration_reuses_key_with_fresh_nonce(self):
        with private_configuration():
            cli.encrypt_connection(REQUEST)
            old_key, old_encrypted = cli.MASTER_KEY.read_bytes(), cli.CREDENTIAL.read_bytes()
            cli.encrypt_connection(REQUEST)
            self.assertEqual(cli.MASTER_KEY.read_bytes(), old_key)
            self.assertNotEqual(cli.CREDENTIAL.read_bytes(), old_encrypted)

    def test_encryption_failure_keeps_old_configuration(self):
        with private_configuration() as folder:
            cli.encrypt_connection(REQUEST)
            old_key, old_encrypted = cli.MASTER_KEY.read_bytes(), cli.CREDENTIAL.read_bytes()
            with patch.object(cli, 'seal_connection', side_effect=ValueError('encryption failed')):
                with self.assertRaises(ValueError):
                    cli.encrypt_connection(REQUEST)
            self.assertEqual(cli.MASTER_KEY.read_bytes(), old_key)
            self.assertEqual(cli.CREDENTIAL.read_bytes(), old_encrypted)
            self.assertEqual(len(list(folder.iterdir())), 2)

    def test_failed_atomic_write_keeps_old_configuration(self):
        with private_configuration() as folder:
            cli.encrypt_connection(REQUEST)
            old_key, old_encrypted = cli.MASTER_KEY.read_bytes(), cli.CREDENTIAL.read_bytes()
            with patch.object(cli.os, 'replace', side_effect=OSError('synthetic write failure')):
                with self.assertRaises(OSError):
                    cli.encrypt_connection(REQUEST)
            self.assertEqual(cli.MASTER_KEY.read_bytes(), old_key)
            self.assertEqual(cli.CREDENTIAL.read_bytes(), old_encrypted)
            self.assertEqual(len(list(folder.iterdir())), 2)

    def test_crypto_failure_message_discloses_no_password(self):
        with patch('cryptography.hazmat.primitives.ciphers.aead.AESGCM', side_effect=ValueError(REQUEST['password'])):
            with self.assertRaises(ValueError) as error:
                cli.seal_connection(json.dumps(REQUEST).encode(), bytes(32))
            self.assertNotIn(REQUEST['password'], str(error.exception))

    def test_symlink_or_readable_master_key_is_rejected(self):
        with private_configuration() as folder:
            cli.encrypt_connection(REQUEST)
            cli.MASTER_KEY.chmod(0o644)
            with self.assertRaises(ValueError):
                cli.encrypt_connection(REQUEST)
            cli.MASTER_KEY.chmod(0o600)
            other = folder / 'other'
            cli.MASTER_KEY.rename(other)
            cli.MASTER_KEY.symlink_to(other)
            with self.assertRaises(OSError):
                cli.encrypt_connection(REQUEST)

    def test_legacy_credentials_require_reconfiguration(self):
        with private_configuration():
            cli.encrypt_connection(REQUEST)
            cli.CREDENTIAL.write_bytes(b'old systemd encrypted envelope')
            with self.assertRaisesRegex(ValueError, 'configure'):
                cli.check_configured()

    def test_missing_or_invalid_key_blocks_start(self):
        with private_configuration():
            cli.encrypt_connection(REQUEST)
            cli.MASTER_KEY.write_bytes(bytes(31))
            with self.assertRaises(ValueError):
                cli.check_configured()
            cli.MASTER_KEY.unlink()
            with self.assertRaisesRegex(ValueError, 'configure'):
                cli.check_configured()

    def test_valid_configuration_can_be_loaded(self):
        with private_configuration(), patch.object(cli, 'unit_active', return_value=True):
            cli.encrypt_connection(REQUEST)
            cli.check_configured()

    @unittest.skipUnless(os.environ.get('LINK_VPN_CORE_TEST_BINARY'), 'set pure Go test binary for interoperability check')
    def test_python_go_credential_interoperability(self):
        with private_configuration() as folder:
            cli.encrypt_connection(dict(REQUEST, password='synthetic-password-测试'))
            environment = dict(os.environ, LINK_VPN_TEST_CREDENTIALS=str(folder))
            result = subprocess.run([os.environ['LINK_VPN_CORE_TEST_BINARY'], '-test.run=^TestServicePythonCredential$', '-test.v'], env=environment, capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('--- PASS: TestServicePythonCredential', result.stdout)


if __name__ == '__main__':
    unittest.main()
