#!/usr/bin/python3
"""Link VPN native GTK application."""
from datetime import datetime, timezone
import json
from pathlib import Path
import resource
import socket
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
import storage
import gi
gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Gtk, Adw, GLib, Gio

ROOT = Path(__file__).resolve().parent.parent
VERSION = (ROOT / 'VERSION').read_text(encoding='ascii').strip()
CORE = ROOT / 'bin/link-core'
HELPER = Path('/usr/local/libexec/link-vpn-helper')
ERRORS = {
    'invalid_request': '连接资料不完整，请检查服务器、账号和密码。',
    'isolation_failed': '连接组件未能以隔离账号启动，已停止连接。',
    'legacy_confirmation_required': '服务器需要兼容隧道，请先查看并确认兼容设置。',
    'certificate_changed': '服务器证书与固定的指纹不符，已阻止连接。请联系管理员核验。',
    'certificate_expired': '服务器证书已过期或尚未生效，已阻止连接。',
    'authentication_failed': 'VPN 会话未能建立，请检查网络、账号或服务器兼容性。',
    'resolve_failed': '无法解析服务器地址，请检查地址和网络。',
    'tunnel_failed': '未能建立数据隧道，请稍后重试。',
    'interface_failed': '无法创建虚拟网卡，请检查是否已有连接。',
    'no_routes': '没有可用的内网路由，请联系服务器管理员。',
    'privilege_drop_failed': '网络管理权限未能释放，已停止连接。',
    'connection_lost': '数据连接已断开，请重新连接。',
    'probe_failed': '无法读取证书或完成协议握手，请检查地址、网络及服务器兼容性。',
    'internal_error': '连接组件异常退出，虚拟网卡会随进程关闭。',
}

DATA_STAGES = {
    'interface_read': '读取虚拟网卡',
    'interface_write': '写入虚拟网卡',
    'vpn_send': '发送 VPN 数据',
    'vpn_receive': '接收 VPN 数据',
}
DATA_FAILURES = {
    'session_ended': 'VPN 服务器结束了当前会话。',
    'reconnect_later': 'VPN 服务器要求稍后重连。',
    'stream_ended': '数据通道已关闭。',
    'timeout': '数据通道超时。',
    'invalid_packet': '收到无法识别的数据包。',
}


def background(fn):
    threading.Thread(target=fn, daemon=True).start()


def human_bytes(value):
    value = float(value)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1024 or unit == 'GB':
            return f'{value:.1f} {unit}'
        value /= 1024


class Window(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title='Link VPN', default_width=680, default_height=860)
        self.load_error = False
        try:
            self.data = storage.load_profiles()
        except (OSError, ValueError, KeyError, TypeError):
            self.load_error = True
            profile = storage.new_profile()
            self.data = {'version': 1, 'active': profile['id'], 'profiles': [profile]}
        self.profile = next(p for p in self.data['profiles'] if p['id'] == self.data['active'])
        self.loading = True
        self.generation = 0
        self.process = None
        self.pending_credentials = None
        self.connected_at = None
        self.closing = False
        self.stopping = False
        self.last_error = False
        self.probing = False
        self.set_size_request(500, 600)
        self.connect('close-request', self.close_requested)
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title='Link VPN', subtitle='VPN 客户端'))
        about = Gtk.Button(icon_name='help-about-symbolic', tooltip_text='关于 Link VPN')
        about.connect('clicked', self.about)
        header.pack_end(about)
        toolbar.add_top_bar(header)
        self.toasts = Adw.ToastOverlay()
        self.toasts.set_child(toolbar)
        self.set_content(self.toasts)
        scroll = Gtk.ScrolledWindow(hscrollbar_policy=Gtk.PolicyType.NEVER)
        toolbar.set_content(scroll)
        clamp = Adw.Clamp(maximum_size=600, tightening_threshold=500)
        scroll.set_child(clamp)
        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=22,
                         margin_top=24, margin_bottom=24, margin_start=24, margin_end=24)
        clamp.set_child(content)
        status = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        icon = Gtk.Image.new_from_icon_name('network-vpn-symbolic')
        icon.set_pixel_size(32)
        status.append(icon)
        labels = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, hexpand=True)
        self.status = Gtk.Label(label='尚未连接', xalign=0)
        self.status.add_css_class('title-2')
        self.detail = Gtk.Label(label='选择或新建连接，访问授权的内网资源。', xalign=0, wrap=True)
        self.detail.add_css_class('dim-label')
        self.traffic = Gtk.Label(xalign=0)
        self.traffic.add_css_class('dim-label')
        for widget in [self.status, self.detail, self.traffic]:
            labels.append(widget)
        status.append(labels)
        self.connect_button = Gtk.Button(label='连接', valign=Gtk.Align.CENTER, width_request=100)
        self.connect_button.add_css_class('suggested-action')
        self.connect_button.connect('clicked', self.connect_clicked)
        status.append(self.connect_button)
        content.append(status)

        self.connections = Adw.PreferencesGroup(title='连接')
        actions = Gtk.Box(spacing=6)
        add = Gtk.Button(icon_name='list-add-symbolic', tooltip_text='新增连接')
        add.connect('clicked', self.add_profile)
        remove = Gtk.Button(icon_name='user-trash-symbolic', tooltip_text='删除当前连接')
        remove.connect('clicked', self.remove_profile)
        save = Gtk.Button(label='保存')
        save.connect('clicked', lambda _: self.commit(show_toast=True))
        for widget in [add, remove, save]:
            actions.append(widget)
        self.connections.set_header_suffix(actions)
        self.selector = Adw.ComboRow(title='已保存的连接')
        self.selector.connect('notify::selected', self.select_profile)
        self.name = Adw.EntryRow(title='连接名称')
        self.server = Adw.EntryRow(title='服务器地址（可含端口）')
        for widget in [self.selector, self.name, self.server]:
            self.connections.add(widget)
        content.append(self.connections)

        self.account = Adw.PreferencesGroup(title='登录')
        self.username = Adw.EntryRow(title='账号')
        self.username.connect('changed', self.username_changed)
        self.password = Adw.PasswordEntryRow(title='密码')
        self.remember = Adw.SwitchRow(title='保存到系统密钥环', subtitle='按连接、服务器和账号分别保存')
        for widget in [self.username, self.password, self.remember]:
            self.account.add(widget)
        content.append(self.account)

        self.security = Adw.PreferencesGroup(title='服务器身份')
        self.cert_row = Adw.ActionRow(title='证书尚未确认')
        self.cert_button = Gtk.Button(label='检查证书', valign=Gtk.Align.CENTER)
        self.cert_button.connect('clicked', self.probe_certificate)
        self.cert_row.add_suffix(self.cert_button)
        self.security.add(self.cert_row)
        self.legacy = Adw.SwitchRow(title='允许兼容隧道', subtitle='旧版 TLS 1.1 / RC4；仅在服务器需要且你接受风险时开启')
        self.security.add(self.legacy)
        content.append(self.security)

        checks = Adw.PreferencesGroup(title='连接检查')
        self.route_row = Adw.ActionRow(title='内网路由', subtitle='连接后配置，断开后自动移除')
        checks.add(self.route_row)
        self.test_target = Adw.EntryRow(title='测试地址（可选，主机:端口）')
        checks.add(self.test_target)
        self.test_row = Adw.ActionRow(title='连通性', subtitle='检查指定内网服务的 TCP 端口')
        self.test_button = Gtk.Button(label='测试', sensitive=False, valign=Gtk.Align.CENTER)
        self.test_button.connect('clicked', self.test_connection)
        self.test_row.add_suffix(self.test_button)
        checks.add(self.test_row)
        content.append(checks)
        self.note = Gtk.Label(label='连接时需要系统认证。关闭窗口将断开连接。', wrap=True, xalign=0)
        self.note.add_css_class('dim-label')
        self.note.add_css_class('caption')
        content.append(self.note)
        self.show_profile()
        if self.load_error:
            self.editable(False)
            self.connect_button.set_sensitive(False)
            self.detail.set_label('连接配置无法读取，原文件已保留。请修复配置后重新打开应用。')

    def toast(self, message):
        self.toasts.add_toast(Adw.Toast.new(message))

    def editable(self, enabled):
        for group in [self.connections, self.account, self.security]:
            group.set_sensitive(enabled)

    def refresh_selector(self):
        previous = self.loading
        self.loading = True
        self.selector.set_model(Gtk.StringList.new([p['name'] for p in self.data['profiles']]))
        self.selector.set_selected(next(i for i, p in enumerate(self.data['profiles']) if p['id'] == self.profile['id']))
        self.loading = previous

    def show_profile(self):
        self.loading = True
        self.generation += 1
        self.refresh_selector()
        p = self.profile
        self.name.set_text(p['name'])
        self.server.set_text(p['server'])
        self.username.set_text(p['username'])
        self.password.set_text('')
        self.remember.set_active(p['save_password'])
        self.legacy.set_active(p['allow_legacy'])
        self.test_target.set_text(p['test_target'])
        self.test_row.set_subtitle('检查指定内网服务的 TCP 端口')
        self.refresh_certificate()
        self.loading = False
        self.load_secret()

    def load_secret(self):
        profile, generation = dict(self.profile), self.generation
        profile['username'] = self.username.get_text().strip()
        if not self.remember.get_active():
            return
        def work():
            try:
                password = storage.get_password(profile)
                if password:
                    GLib.idle_add(self.fill_secret, profile, generation, password)
            except Exception:
                GLib.idle_add(self.toast, '密钥环暂不可用，请手动输入密码。')
        background(work)

    def fill_secret(self, profile, generation, password):
        if generation == self.generation and profile['id'] == self.profile['id'] and profile['server'] == self.profile['server'] and self.username.get_text().strip() == profile['username'] and not self.password.get_text():
            self.password.set_text(password)

    def username_changed(self, _entry):
        if not self.loading:
            self.generation += 1
            self.password.set_text('')
            self.load_secret()

    def commit(self, show_toast=False):
        if self.load_error or self.process or self.probing:
            return False
        old = dict(self.profile)
        updated = dict(old)
        try:
            changed = storage.update_endpoint(updated, self.server.get_text())
            reset = changed and bool(old['server'])
            updated.update(name=self.name.get_text().strip(),
                           username='' if reset else self.username.get_text().strip(),
                           allow_legacy=False if reset else self.legacy.get_active(),
                           save_password=self.remember.get_active(),
                           test_target=self.test_target.get_text().strip())
            updated = storage.sanitize_profile(updated)
            data = dict(self.data, profiles=[updated if p['id'] == old['id'] else p for p in self.data['profiles']])
            storage.save_profiles(data)
        except (OSError, ValueError) as error:
            self.toast(str(error) if isinstance(error, ValueError) else '连接信息无法保存，请检查配置目录权限。')
            return False
        self.data, self.profile = data, updated
        self.server.set_text(updated['server'])
        self.refresh_selector()
        self.refresh_certificate()
        if changed:
            self.generation += 1
        if reset:
            self.loading = True
            self.username.set_text('')
            self.password.set_text('')
            self.legacy.set_active(False)
            self.loading = False
            self.toast('服务器已更改。请重新填写账号并确认新服务器证书。')
        elif show_toast:
            self.toast('连接已保存。密码将在连接成功后按设置保存。')
        if (old['server'], old['username']) != (updated['server'], updated['username']) or not updated['save_password']:
            def forget():
                try:
                    storage.forget_password(old)
                except Exception:
                    GLib.idle_add(self.toast, '旧密钥环条目未能清除，请在系统密码管理器中检查。')
            background(forget)
        return True

    def select_profile(self, selector, _property):
        if self.loading or self.process or self.probing:
            return
        index = selector.get_selected()
        if index >= len(self.data['profiles']):
            return
        wanted = self.data['profiles'][index]['id']
        if wanted == self.profile['id']:
            return
        # GtkDropDown is still updating its internal selection during notify.
        # Replacing its model here can invalidate GTK's active selection stack.
        self.connect_button.set_sensitive(False)
        GLib.idle_add(self.apply_selection, wanted)

    def apply_selection(self, wanted):
        self.connect_button.set_sensitive(True)
        if self.process or self.probing or not any(p['id'] == wanted for p in self.data['profiles']):
            return False
        if not self.commit():
            self.refresh_selector()
            return False
        self.data['active'] = wanted
        self.profile = next(p for p in self.data['profiles'] if p['id'] == wanted)
        storage.save_profiles(self.data)
        self.show_profile()
        return False

    def add_profile(self, _button):
        if not self.commit():
            return
        if len(self.data['profiles']) >= 100:
            self.toast('最多保存 100 个连接。')
            return
        self.profile = storage.new_profile()
        self.data['profiles'].append(self.profile)
        self.data['active'] = self.profile['id']
        storage.save_profiles(self.data)
        self.show_profile()
        self.server.grab_focus()

    def remove_profile(self, _button):
        if self.process or self.probing:
            return
        profile = dict(self.profile)
        dialog = Adw.MessageDialog(transient_for=self, heading='删除此连接？', body='将删除连接配置和对应的密钥环密码。')
        dialog.add_response('cancel', '取消')
        dialog.add_response('delete', '删除')
        dialog.set_response_appearance('delete', Adw.ResponseAppearance.DESTRUCTIVE)
        dialog.set_close_response('cancel')
        def response(_dialog, choice):
            if choice != 'delete':
                return
            self.editable(False)
            self.connect_button.set_sensitive(False)
            def work():
                try:
                    storage.forget_password(profile)
                    GLib.idle_add(self.deleted_profile, profile['id'])
                except Exception:
                    GLib.idle_add(self.delete_failed)
            background(work)
        dialog.connect('response', response)
        dialog.present()

    def delete_failed(self):
        self.editable(True)
        self.connect_button.set_sensitive(True)
        self.toast('密钥环条目未能删除，连接配置已保留。')

    def deleted_profile(self, profile_id):
        profiles = [p for p in self.data['profiles'] if p['id'] != profile_id] or [storage.new_profile()]
        self.profile = profiles[0]
        self.data = {'version': 1, 'active': self.profile['id'], 'profiles': profiles}
        storage.save_profiles(self.data)
        self.editable(True)
        self.connect_button.set_sensitive(True)
        self.show_profile()

    def refresh_certificate(self):
        pin = self.profile['fingerprint']
        self.cert_row.set_title('证书指纹已固定' if pin else '证书尚未确认')
        self.cert_row.set_subtitle('SHA-256  ' + pin[:16] + '…' + pin[-12:] if pin else '首次连接前，请检查并确认当前服务器证书')

    def probe_certificate(self, _button=None):
        if not self.commit():
            return
        if not self.profile['server']:
            self.toast('请先填写服务器地址。')
            return
        profile = dict(self.profile)
        self.probing = True
        self.editable(False)
        self.connect_button.set_sensitive(False)
        self.cert_button.set_label('检查中…')
        def work():
            info = None
            try:
                result = subprocess.run([str(CORE), '--probe', profile['server']], capture_output=True, text=True, timeout=50)
                for line in result.stdout.splitlines():
                    item = json.loads(line)
                    if item.get('event') == 'certificate' and item.get('host') == profile['server']:
                        info = item
            except (OSError, ValueError, subprocess.TimeoutExpired):
                pass
            GLib.idle_add(self.probe_finished, profile, info)
        background(work)

    def probe_finished(self, profile, info):
        self.probing = False
        self.editable(True)
        self.connect_button.set_sensitive(True)
        self.cert_button.set_label('检查证书')
        if not info:
            self.toast(ERRORS['probe_failed'])
            return
        if profile['id'] != self.profile['id'] or profile['server'] != self.profile['server']:
            return
        self.legacy.set_subtitle('当前探测仅兼容 TLS 1.1 / RC4；请优先使用有额外加密的内网服务' if info['legacy_required'] else '当前服务器支持 TLS 1.2 / AES，无需开启兼容模式')
        matches = self.profile['fingerprint'] == info['fingerprint']
        heading = '证书指纹一致' if matches else ('服务器证书发生变化' if self.profile['fingerprint'] else '确认服务器身份')
        body = '当前证书与固定的指纹一致。' if matches else '这是当前网络观察到的证书，尚未独立核验。请通过可信渠道向服务器管理员核对指纹；首次信任仍有仿冒风险。'
        dialog = Adw.MessageDialog(transient_for=self, heading=heading, body=body)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        box.append(Gtk.Label(label=profile['server'], wrap=True, selectable=True))
        pin = info['fingerprint']
        label = Gtk.Label(label='\n'.join(pin[i:i+32] for i in range(0, 64, 32)), selectable=True)
        label.add_css_class('monospace')
        box.append(label)
        box.append(Gtk.Label(label='SHA-256 · 有效期至 ' + info['expires'][:10], wrap=True))
        box.append(Gtk.Label(label=info['subject'], wrap=True))
        dialog.set_extra_child(box)
        dialog.add_response('cancel', '关闭' if matches else '暂不信任')
        dialog.set_close_response('cancel')
        if not matches:
            checkbox = Gtk.CheckButton(label='已核验指纹，或接受首次信任的风险')
            box.append(checkbox)
            dialog.add_response('trust', '固定此证书')
            dialog.set_response_appearance('trust', Adw.ResponseAppearance.SUGGESTED)
            dialog.set_response_enabled('trust', False)
            checkbox.connect('toggled', lambda widget: dialog.set_response_enabled('trust', widget.get_active()))
            def response(_dialog, choice):
                if choice == 'trust' and self.profile['id'] == profile['id'] and self.profile['server'] == profile['server']:
                    self.profile.update(fingerprint=pin, trusted_at=datetime.now(timezone.utc).isoformat())
                    storage.save_profiles(self.data)
                    self.refresh_certificate()
            dialog.connect('response', response)
        dialog.present()

    def connect_clicked(self, _button):
        if self.process:
            self.disconnect()
            return
        if not self.commit():
            return
        p = self.profile
        if not p['server']:
            self.toast('请先填写服务器地址。')
            return
        if not p['fingerprint']:
            self.probe_certificate()
            return
        if not HELPER.is_file():
            self.toast('请先安装系统连接组件。')
            return
        if Path('/sys/class/net/linkvpn0').exists():
            self.toast('已有连接正在运行，请回到原窗口操作。')
            return
        password = self.password.get_text()
        if not p['username'] or not password:
            self.toast('请输入账号和密码。')
            return
        self.pending_credentials = {k: p[k] for k in ['server', 'username', 'fingerprint', 'allow_legacy']}
        self.pending_credentials['password'] = password
        self.last_error = self.stopping = False
        self.status.set_label('等待系统认证')
        self.detail.set_label('请在 Ubuntu 认证窗口中确认创建连接。')
        self.connect_button.set_label('取消连接')
        self.editable(False)
        try:
            self.process = subprocess.Popen(['/usr/bin/pkexec', str(HELPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        except OSError:
            self.process = None
            self.connection_finished(1)
            return
        process = self.process
        def events():
            for line in process.stdout:
                if len(line) > 8192:
                    continue
                try:
                    GLib.idle_add(self.handle_event, json.loads(line))
                except ValueError:
                    pass
            GLib.idle_add(self.connection_finished, process.wait())
        def drain():
            while process.stderr.read(4096):
                pass
        background(events)
        background(drain)

    def handle_event(self, event):
        if self.stopping:
            return
        kind = event.get('event')
        if kind == 'ready' and self.process and self.pending_credentials:
            try:
                self.process.stdin.write(json.dumps(self.pending_credentials) + '\n')
                self.process.stdin.flush()
                self.pending_credentials = None
            except (BrokenPipeError, OSError):
                pass
        elif kind == 'status':
            self.status.set_label('正在验证服务器' if event.get('state') == 'verifying' else '正在登录')
            self.detail.set_label('正在建立经过证书验证的连接。')
        elif kind == 'connected':
            self.connected_at = time.monotonic()
            self.status.set_label('已连接')
            self.detail.set_label(self.profile['name'] + ' · 内网地址 ' + event['address'])
            self.connect_button.set_label('断开')
            self.route_row.set_subtitle(f"已配置 {event['routes']} 条路由 · 网络管理权限已释放")
            self.test_button.set_sensitive(True)
            self.note.set_label('兼容隧道 TLS 1.1 / RC4：请优先使用 SSH、HTTPS 或启用 TLS 的服务。' if event['legacy'] else 'TLS 1.2 / AES 隧道。关闭窗口将断开连接。')
            profile, password = dict(self.profile), self.password.get_text()
            def save():
                try:
                    if profile['save_password']:
                        storage.put_password(profile, password)
                    else:
                        storage.forget_password(profile)
                except Exception:
                    GLib.idle_add(self.toast, '已连接，但密钥环操作失败。密码不会写入配置文件。')
            background(save)
        elif kind == 'traffic':
            elapsed = int(time.monotonic() - self.connected_at) if self.connected_at else 0
            traffic = f"{elapsed // 60:02d}:{elapsed % 60:02d} · 已发送 {human_bytes(event['sent'])} · 已接收 {human_bytes(event['received'])}"
            if event.get('filtered_packets'):
                traffic += f" · 已过滤 {event['filtered_packets']} 个数据包"
            self.traffic.set_label(traffic)
        elif kind == 'error':
            self.last_error = True
            code = event.get('code')
            detail = ERRORS.get(code, '连接未完成，请检查网络后重试。')
            if code == 'connection_lost':
                stage = DATA_STAGES.get(event.get('stage'))
                if stage:
                    detail = f'{stage}失败：' + DATA_FAILURES.get(event.get('reason'), '数据通道发生 I/O 错误。')
            self.detail.set_label(detail)

    def disconnect(self):
        if not self.process:
            return
        self.stopping = True
        self.status.set_label('正在断开')
        self.connect_button.set_sensitive(False)
        self.pending_credentials = None
        try:
            self.process.stdin.write('{"command":"disconnect"}\n')
            self.process.stdin.flush()
            self.process.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass

    def connection_finished(self, code):
        self.process = self.pending_credentials = self.connected_at = None
        self.status.set_label('连接未完成' if self.last_error else '尚未连接')
        if not self.last_error:
            self.detail.set_label('连接已关闭。' if code == 0 or self.stopping else '系统认证未完成，或连接组件未能启动。')
        self.connect_button.set_label('连接')
        self.connect_button.set_sensitive(True)
        self.editable(True)
        self.test_button.set_sensitive(False)
        self.route_row.set_subtitle('连接后配置，断开后自动移除')
        self.traffic.set_label('')
        if self.closing:
            app = self.get_application()
            self.destroy()
            app.quit()

    def test_connection(self, _button):
        try:
            endpoint = storage.normalize_server(self.test_target.get_text())
            self.profile['test_target'] = endpoint
            storage.save_profiles(self.data)
        except (ValueError, OSError):
            self.toast('请填写有效的测试地址和端口。')
            return
        target = urlsplit('https://' + endpoint)
        profile_id = self.profile['id']
        self.test_button.set_sensitive(False)
        self.test_row.set_subtitle('正在检查 TCP 端口…')
        def work():
            try:
                with socket.create_connection((target.hostname, target.port), timeout=6):
                    result = 'TCP 端口可达 · ' + endpoint
            except OSError:
                result = '暂不可达，请检查访问授权或服务状态'
            GLib.idle_add(self.test_finished, profile_id, result)
        background(work)

    def test_finished(self, profile_id, result):
        if self.profile['id'] == profile_id:
            self.test_row.set_subtitle(result)
        self.test_button.set_sensitive(self.connected_at is not None)

    def close_requested(self, _window):
        if self.process:
            self.closing = True
            self.disconnect()
            return True
        if not self.load_error and not self.probing:
            return not self.commit()
        return False

    def about(self, _button):
        dialog = Adw.MessageDialog(transient_for=self, heading=f'Link VPN {VERSION}', body='Ubuntu VPN 客户端\n\n支持多个服务器配置、账号密码登录、内网直连和连接检查。\n\n密码由系统密钥环管理；服务器证书逐次验证；网络权限在配置完成后释放。\n\n兼容模式的加密限制由服务器决定。本软件尚未经过独立安全审计。\n\n许可证：AGPL-3.0。授权与来源说明见随附文档。')
        dialog.add_response('close', '关闭')
        dialog.present()


class Application(Adw.Application):
    def __init__(self):
        super().__init__(application_id='org.linkvpn.Client', flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.connect('activate', self.activated)

    def activated(self, _app):
        window = self.get_active_window() or Window(self)
        window.present()


if __name__ == '__main__':
    raise SystemExit(Application().run(sys.argv))
