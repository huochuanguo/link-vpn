"""Server-scoped profiles and Secret Service credentials for Link VPN."""
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit
import uuid

import gi
gi.require_version('Secret', '1')
from gi.repository import Secret

PROFILE_DIR = Path.home() / '.config/link-vpn'
SCHEMA = Secret.Schema.new('org.linkvpn.Client.Password', Secret.SchemaFlags.NONE, {
    'profile': Secret.SchemaAttributeType.STRING,
    'server': Secret.SchemaAttributeType.STRING,
    'username': Secret.SchemaAttributeType.STRING,
})


def normalize_server(value, default_port=443):
    """Accept an HTTPS endpoint, host[:port], IPv4, or bracketed IPv6."""
    value = value.strip()
    if not value or len(value) > 320 or any(ch.isspace() for ch in value):
        raise ValueError('请输入有效的服务器地址。')
    if '://' not in value:
        try:
            address = ipaddress.ip_address(value)
            value = f'[{address}]' if address.version == 6 else str(address)
        except ValueError:
            pass
        value = 'https://' + value
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() != 'https' or parsed.username is not None or parsed.password is not None or parsed.path not in ('', '/') or parsed.query or parsed.fragment:
            raise ValueError()
        host = parsed.hostname
        if not host or '%' in host or parsed.netloc.endswith(':'):
            raise ValueError()
        port = parsed.port if parsed.port is not None else default_port
        if not 1 <= port <= 65535:
            raise ValueError()
        try:
            address = ipaddress.ip_address(host)
            host = f'[{address}]' if address.version == 6 else str(address)
        except ValueError:
            host = host.rstrip('.').encode('idna').decode('ascii').lower()
            if len(host) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in host.split('.')):
                raise ValueError()
        return f'{host}:{port}'
    except (ValueError, UnicodeError):
        raise ValueError('地址格式无效，请使用域名或 IP，可附加端口；不支持路径或账号信息。') from None


def new_profile():
    return {'id': uuid.uuid4().hex, 'name': '新连接', 'server': '', 'username': '',
            'fingerprint': '', 'trusted_at': '', 'allow_legacy': False,
            'save_password': True, 'test_target': ''}


def sanitize_profile(value):
    if not isinstance(value, dict) or not isinstance(value.get('id'), str) or not re.fullmatch(r'[a-f0-9]{32}', value['id']):
        raise ValueError('连接标识无效。')
    server = value.get('server', '')
    if not isinstance(server, str):
        raise ValueError('服务器地址无效。')
    result = {'id': value['id'], 'server': normalize_server(server) if server else ''}
    for field, limit in [('name', 80), ('username', 256), ('trusted_at', 80), ('test_target', 320)]:
        item = value.get(field, '')
        if not isinstance(item, str) or len(item) > limit or any(ord(ch) < 32 for ch in item):
            raise ValueError('连接信息格式无效。')
        result[field] = item
    result['name'] = result['name'].strip() or result['server'] or '新连接'
    pin = value.get('fingerprint', '')
    if not isinstance(pin, str) or (pin and not re.fullmatch(r'[a-f0-9]{64}', pin)):
        raise ValueError('证书指纹无效。')
    result['fingerprint'] = pin if result['server'] else ''
    result['allow_legacy'] = (value.get('allow_legacy') is True) if result['server'] else False
    result['save_password'] = value.get('save_password', True) is True
    if result['test_target']:
        result['test_target'] = normalize_server(result['test_target'])
    return result


def update_endpoint(profile, server):
    """Changed endpoints never inherit another server's trust or credentials."""
    normalized = normalize_server(server) if server.strip() else ''
    changed = normalized != profile['server']
    if changed:
        profile.update(server=normalized, username='', fingerprint='', trusted_at='', allow_legacy=False)
    return changed


def load_profiles():
    path = PROFILE_DIR / 'profiles.json'
    if not path.exists():
        profile = new_profile()
        return {'version': 1, 'active': profile['id'], 'profiles': [profile]}
    value = json.loads(path.read_text())
    profiles = [sanitize_profile(item) for item in value['profiles']]
    ids = [item['id'] for item in profiles]
    if not profiles or len(profiles) > 100 or len(ids) != len(set(ids)):
        raise ValueError('连接列表无效。')
    return {'version': 1, 'active': value['active'] if value.get('active') in ids else ids[0], 'profiles': profiles}


def save_profiles(value):
    profiles = [sanitize_profile(item) for item in value['profiles']]
    ids = [item['id'] for item in profiles]
    if not profiles or len(profiles) > 100 or len(ids) != len(set(ids)) or value['active'] not in ids:
        raise ValueError('连接列表无效。')
    allowed = {'version': 1, 'active': value['active'], 'profiles': profiles}
    PROFILE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    PROFILE_DIR.chmod(0o700)
    fd, temporary = tempfile.mkstemp(prefix='.profiles-', dir=PROFILE_DIR)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(allowed, stream, ensure_ascii=False, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, PROFILE_DIR / 'profiles.json')
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def secret_attributes(profile):
    return {'profile': profile['id'], 'server': normalize_server(profile['server']), 'username': profile['username']}


def get_password(profile):
    if not profile['server'] or not profile['username']:
        return None
    return Secret.password_lookup_sync(SCHEMA, secret_attributes(profile), None)


def put_password(profile, password):
    if not Secret.password_store_sync(SCHEMA, secret_attributes(profile), Secret.COLLECTION_DEFAULT,
                                      'Link VPN · ' + profile['name'], password, None):
        raise RuntimeError('密钥环保存失败')


def forget_password(profile):
    if profile['server'] and profile['username']:
        Secret.password_clear_sync(SCHEMA, secret_attributes(profile), None)
