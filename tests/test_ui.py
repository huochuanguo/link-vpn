"""Native-widget regression tests with an isolated, non-secret profile store."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('link_ui',ROOT/'ui/app.py')
ui=importlib.util.module_from_spec(spec);spec.loader.exec_module(ui)


class ProfileInteractionTests(unittest.TestCase):
    def setUp(self):
        self.directory=tempfile.TemporaryDirectory()
        self.storage=patch.object(ui.storage,'PROFILE_DIR',Path(self.directory.name)/'profiles');self.storage.start()
        self.background=patch.object(ui,'background',lambda fn:None);self.background.start()
        self.application=ui.Adw.Application(application_id='org.linkvpn.Tests.t'+uuid.uuid4().hex,flags=ui.Gio.ApplicationFlags.NON_UNIQUE)
        self.application.register(None)
        self.window=ui.Window(self.application)

    def tearDown(self):
        self.window.destroy();self.background.stop();self.storage.stop();self.directory.cleanup()

    def test_multi_profile_switch_keeps_servers_and_trust_separate(self):
        w=self.window
        w.server.set_text('https://one.example:8443')
        w.name.set_text('Office')
        w.username.set_text('one-user');w.password.set_text('test-one-secret')
        self.assertTrue(w.commit())
        w.profile['fingerprint']='a'*64;w.profile['allow_legacy']=True;w.legacy.set_active(True)
        first=w.profile['id']
        w.add_profile(None)
        self.assertNotEqual(first,w.profile['id']);self.assertEqual(w.password.get_text(),'')
        self.assertEqual(w.profile['fingerprint'],'');self.assertFalse(w.legacy.get_active())
        w.server.set_text('two.example');w.name.set_text('Lab');w.username.set_text('two-user')
        self.assertTrue(w.commit())
        w.selector.set_selected(0)
        context=ui.GLib.MainContext.default()
        while context.pending():context.iteration(False)
        self.assertEqual(w.profile['id'],first)
        self.assertEqual(w.server.get_text(),'one.example:8443')
        self.assertEqual(w.profile['fingerprint'],'a'*64)
        self.assertTrue(w.legacy.get_active())
        self.assertEqual(w.password.get_text(),'')

    def test_editing_endpoint_clears_saved_identity_and_form_password(self):
        w=self.window
        w.server.set_text('one.example');w.username.set_text('old-user');w.password.set_text('secret')
        self.assertTrue(w.commit())
        w.profile['fingerprint']='a'*64;w.legacy.set_active(True)
        w.server.set_text('two.example')
        self.assertTrue(w.commit())
        self.assertEqual(w.username.get_text(),'');self.assertEqual(w.password.get_text(),'')
        self.assertEqual(w.profile['fingerprint'],'');self.assertFalse(w.legacy.get_active())


    def test_connection_loss_preserves_failure_details_after_exit(self):
        w = self.window
        w.handle_event({'event': 'connected', 'address': '192.0.2.1', 'routes': 1, 'legacy': False})
        w.handle_event({'event': 'error', 'code': 'connection_lost',
                        'stage': 'vpn_send', 'reason': 'session_ended'})
        w.connection_finished(1)
        self.assertEqual(w.detail.get_label(), '发送 VPN 数据失败：VPN 服务器结束了当前会话。')
        self.assertEqual(w.status.get_label(), '连接未完成')
        self.assertEqual(w.connect_button.get_label(), '连接')


if __name__=='__main__':unittest.main()
