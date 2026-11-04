import importlib.util
import json
from pathlib import Path
import stat
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('storage', ROOT / 'ui/storage.py')
storage = importlib.util.module_from_spec(spec)
spec.loader.exec_module(storage)


class ProfileSecurityTests(unittest.TestCase):
    def test_unknown_fields_and_secrets_never_persist(self):
        with tempfile.TemporaryDirectory() as directory:
            original = storage.PROFILE_DIR
            storage.PROFILE_DIR = Path(directory) / 'profiles'
            try:
                profile = storage.new_profile()
                profile.update(server='vpn.example:8443', username='test-user', password='secret-canary', token='token-canary')
                storage.save_profiles({'active':profile['id'], 'profiles':[profile], 'password':'outside-canary'})
                path = storage.PROFILE_DIR / 'profiles.json'
                text = path.read_text()
                for secret in ['secret-canary', 'token-canary', 'outside-canary']:
                    self.assertNotIn(secret, text)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(storage.load_profiles()['profiles'][0]['username'], 'test-user')
                path.write_text('{broken')
                with self.assertRaises(ValueError):storage.load_profiles()
                self.assertEqual(path.read_text(), '{broken')
            finally:
                storage.PROFILE_DIR = original

    def test_normalization(self):
        for source, normalized in {'vpn.example':'vpn.example:443', 'HTTPS://VPN.EXAMPLE:8443/':'vpn.example:8443', '192.0.2.1:443':'192.0.2.1:443', '[2001:db8::1]:8443':'[2001:db8::1]:8443', '2001:db8::1':'[2001:db8::1]:443'}.items():
            self.assertEqual(storage.normalize_server(source), normalized)
        for source in ['', 'http://vpn.example', 'https://user:password@vpn.example', 'vpn.example/path', 'vpn.example?query', 'vpn.example#hash', 'vpn.example:0', 'vpn.example:65536', 'vpn.example:', 'bad_host', 'vpn .example', '[fe80::1%lo]']:
            with self.subTest(source=source), self.assertRaises(ValueError):storage.normalize_server(source)

    def test_new_server_drops_trust_and_identity(self):
        profile=storage.new_profile()
        profile.update(server='one.example:443', username='first-user', fingerprint='a'*64, trusted_at='2026-11-04', allow_legacy=True)
        self.assertFalse(storage.update_endpoint(profile, 'https://ONE.EXAMPLE/'))
        self.assertEqual(profile['fingerprint'], 'a'*64)
        self.assertTrue(storage.update_endpoint(profile, 'two.example:8443'))
        for field in ['username','fingerprint','trusted_at']:self.assertEqual(profile[field], '')
        self.assertFalse(profile['allow_legacy'])

    def test_keyring_scoped_by_profile_endpoint_and_username(self):
        profile=storage.new_profile();profile.update(server='one.example:443',username='user')
        first=storage.secret_attributes(profile)
        for field, value in [('id','a'*32),('server','two.example:443'),('username','other')]:
            self.assertNotEqual(first,storage.secret_attributes(dict(profile,**{field:value})))


if __name__ == '__main__':unittest.main()
