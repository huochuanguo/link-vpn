#!/usr/bin/python3 -I
"""Headless administration. Passwords are accepted only from a terminal."""
import argparse
import getpass
import ipaddress
import json
import os
from pathlib import Path
import re
import resource
import stat
import subprocess
import sys
import tempfile
import warnings
from urllib.parse import urlsplit

CORE = '/opt/link-vpn-server/bin/link-core'
UNIT = 'link-vpn-server.service'
CONFIG_DIR = Path('/etc/link-vpn-server')
CREDENTIAL = CONFIG_DIR / 'connection.cred'
MASTER_KEY = CONFIG_DIR / 'master.key'
CREDENTIAL_MAGIC = b'LVPNCRED\x01'
MAX_CREDENTIAL = 12000 + len(CREDENTIAL_MAGIC) + 12 + 16


def normalize_server(value):
    value = value.strip()
    if not value or len(value) > 320 or any(ch.isspace() for ch in value):
        raise ValueError('服务器地址无效。')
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
        port = parsed.port if parsed.port is not None else 443
        if not host or '%' in host or parsed.netloc.endswith(':') or not 1 <= port <= 65535:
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
        raise ValueError('请填写域名或 IP，可含端口，不包含路径或账号信息。') from None


def terminal_text(value):
    return ''.join(ch for ch in str(value) if ch.isprintable())[:1024]


def probe(server):
    result = subprocess.run([CORE, '--probe', server], capture_output=True, text=True, timeout=55)
    for line in result.stdout.splitlines():
        try:
            info = json.loads(line)
        except ValueError:
            continue
        if info.get('event') == 'certificate' and info.get('host') == server:
            if not re.fullmatch(r'[a-f0-9]{64}', info.get('fingerprint', '')):
                break
            return info
    raise ValueError('无法检查服务器证书或协议握手，请核对地址、网络和服务器兼容性。')


def show_certificate(info):
    for label, field in [('服务器', 'host'), ('SHA-256', 'fingerprint'), ('主体', 'subject'), ('颁发者', 'issuer'), ('有效期至', 'expires')]:
        print(f'{label}：{terminal_text(info.get(field, ""))}')
    print('兼容隧道：' + ('需要 TLS 1.1 / RC4' if info.get('legacy_required') else '无需开启'))
    print('以上来自当前网络探测；请通过可信渠道向服务器管理员独立核对指纹。')


def require_root():
    if os.geteuid() != 0:
        raise ValueError('此操作需要管理员权限，请使用 sudo。')


def unit_active():
    result = subprocess.run(['/usr/bin/systemctl', 'show', '--property=ActiveState', '--value', UNIT], capture_output=True, text=True)
    return result.returncode == 0 and result.stdout.strip() in {'active', 'activating', 'reloading', 'deactivating', 'refreshing'}


def read_private_file(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if info.st_uid != 0 or info.st_mode & 0o077 or not stat.S_ISREG(info.st_mode):
            raise ValueError('凭据和密钥必须是 root 所有的私有普通文件。')
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError('凭据或密钥文件过长。')
    return data


def sync_config_dir():
    descriptor = os.open(CONFIG_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def load_or_create_key():
    try:
        key = read_private_file(MASTER_KEY, 32)
    except FileNotFoundError:
        key = os.urandom(32)
        descriptor, temporary = tempfile.mkstemp(prefix='.key-', dir=CONFIG_DIR)
        try:
            with os.fdopen(descriptor, 'wb') as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                # Publish a complete key without replacing a concurrent writer's
                # key. Never rotate it implicitly on reconfiguration.
                os.link(temporary, MASTER_KEY, follow_symlinks=False)
            except FileExistsError:
                key = read_private_file(MASTER_KEY, 32)
        finally:
            os.unlink(temporary)
        sync_config_dir()
    if len(key) != 32:
        raise ValueError('凭据主密钥无效；未替换现有配置。')
    return key


def seal_connection(encoded, key):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        nonce = os.urandom(12)
        return CREDENTIAL_MAGIC + nonce + AESGCM(key).encrypt(nonce, encoded, CREDENTIAL_MAGIC)
    except Exception:
        raise ValueError('凭据加密失败；未保存密码或替换原配置。') from None


def encrypt_connection(request):
    # AES-256-GCM is provided by the distribution's cryptography library. Only
    # ciphertext is written to disk; passwords never enter argv or environment.
    encoded = json.dumps(request, ensure_ascii=False, separators=(',', ':')).encode()
    if len(encoded) >= 12000:
        raise ValueError('连接配置过长。')
    if CONFIG_DIR.is_symlink():
        raise ValueError('配置目录不能是符号链接。')
    CONFIG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = CONFIG_DIR.stat()
    if info.st_uid != 0 or not stat.S_ISDIR(info.st_mode):
        raise ValueError('配置目录必须归 root 所有。')
    CONFIG_DIR.chmod(0o700)
    if CREDENTIAL.is_symlink():
        raise ValueError('凭据文件不能是符号链接。')
    encrypted = seal_connection(encoded, load_or_create_key())
    fd, temporary = tempfile.mkstemp(prefix='.connection-', dir=CONFIG_DIR)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(encrypted)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, CREDENTIAL)
        sync_config_dir()
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def configure():
    require_root()
    if not sys.stdin.isatty():
        raise ValueError('请在交互式终端配置，不接受管道、命令参数或环境变量中的密码。')
    if unit_active():
        raise ValueError('请先执行 sudo link-vpn-server stop，再修改配置。')
    server = normalize_server(input('服务器地址（可含端口）：'))
    info = probe(server)
    show_certificate(info)
    expected = input('核对后输入完整 SHA-256 指纹（留空取消）：').replace(':', '').replace(' ', '').lower()
    if expected != info['fingerprint']:
        raise ValueError('指纹未确认，配置已取消。')
    legacy = False
    if info.get('legacy_required'):
        print('旧版隧道加密较弱，请使用 SSH、HTTPS 或启用 TLS 的数据库连接。')
        if input('接受后输入 ALLOW-LEGACY，其他输入取消：') != 'ALLOW-LEGACY':
            raise ValueError('未授权兼容隧道，配置已取消。')
        legacy = True
    username = input('VPN 账号：').strip()
    if not username or len(username.encode()) > 256 or any(ord(ch) < 32 for ch in username):
        raise ValueError('账号格式无效。')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        password = getpass.getpass('VPN 密码（不回显）：')
        repeated = getpass.getpass('再次输入密码：')
    if not password or len(password.encode()) > 4096:
        raise ValueError('密码不能为空或超过长度限制。')
    if password != repeated:
        raise ValueError('两次密码不一致，配置已取消。')
    encrypt_connection({'server': server, 'username': username, 'password': password,
                        'fingerprint': expected, 'allow_legacy': legacy})
    print('已保存本机加密凭据。运行 sudo link-vpn-server start 连接；enable 可同时启用开机自启。')


def check_configured():
    if CONFIG_DIR.is_symlink() or CREDENTIAL.is_symlink() or MASTER_KEY.is_symlink():
        raise ValueError('配置路径不能是符号链接。')
    try:
        directory = CONFIG_DIR.stat()
        encrypted = read_private_file(CREDENTIAL, MAX_CREDENTIAL)
    except FileNotFoundError:
        raise ValueError('尚未配置，请先执行 sudo link-vpn-server configure。') from None
    if directory.st_uid != 0 or directory.st_mode & 0o077 or not stat.S_ISDIR(directory.st_mode):
        raise ValueError('凭据路径必须归 root 所有，目录权限 0700、文件权限 0600。')
    if not encrypted.startswith(CREDENTIAL_MAGIC):
        raise ValueError('凭据格式已更新，请停止服务后重新执行 sudo link-vpn-server configure。')
    try:
        key = read_private_file(MASTER_KEY, 32)
    except FileNotFoundError:
        raise ValueError('缺少凭据主密钥，请停止服务后重新运行 configure。') from None
    if len(key) != 32 or len(encrypted) < len(CREDENTIAL_MAGIC) + 12 + 16:
        raise ValueError('凭据或主密钥无效，请停止服务后重新运行 configure。')
    if Path('/sys/class/net/linkvpn0').exists() and not unit_active():
        raise ValueError('已有 VPN 使用 linkvpn0，请先断开现有连接。')


def read_version():
    launcher = Path(__file__).resolve()
    if launcher.name == 'cli.py':
        version_file = launcher.parent.parent / 'VERSION'
    else:
        # 相对于启动器定位打包版本，确保未安装的解包目录也可运行 --version。
        version_file = launcher.parents[2] / 'opt/link-vpn-server/VERSION'
    return version_file.read_text(encoding='ascii').strip()


def main(argv=None):
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description='Link VPN · Ubuntu Server 后台客户端')
    parser.add_argument('--version', action='version', version=f'Link VPN Server {read_version()}')
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('configure', help='交互式核验证书、配置账号和加密凭据')
    probe_parser = sub.add_parser('probe', help='探测服务器证书，不发送账号密码')
    probe_parser.add_argument('server', help='域名或 IP，可含端口')
    for command, help_text in [('start', '连接'), ('stop', '断开'), ('restart', '重新连接'),
                               ('enable', '启用开机自启并立即连接'), ('disable', '关闭开机自启并断开'),
                               ('status', '查看服务和连接状态')]:
        sub.add_parser(command, help=help_text)
    logs_parser = sub.add_parser('logs', help='查看服务日志')
    logs_parser.add_argument('--follow', action='store_true', help='持续跟踪日志')
    args = parser.parse_args(argv)
    try:
        if args.command == 'probe':
            show_certificate(probe(normalize_server(args.server)))
            return 0
        if args.command == 'configure':
            configure()
            return 0
        if args.command == 'logs':
            command = ['/usr/bin/journalctl', '--unit=' + UNIT, '--lines=50', '--no-pager']
            if args.follow:
                command.append('--follow')
        elif args.command == 'status':
            command = ['/usr/bin/systemctl', '--no-pager', '--full', 'status', UNIT]
        else:
            require_root()
            systemctl = '/usr/bin/systemctl'
            if args.command in ('start', 'restart', 'enable'):
                check_configured()
            if args.command in ('stop', 'restart', 'disable'):
                stop_action = ['disable', '--now'] if args.command == 'disable' else ['stop']
                stopped = subprocess.run([systemctl, *stop_action, UNIT])
                if stopped.returncode:
                    return stopped.returncode
            # 首次启动时单元可能尚未加载，清除失败状态失败不应阻止后续操作。
            subprocess.run([systemctl, 'reset-failed', UNIT],
                           check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if args.command in ('stop', 'restart', 'disable'):
                # 清除 systemd 等待自动重启时可能保留的运行状态。
                cleaned = subprocess.run([systemctl, 'clean', '--what=runtime', UNIT])
                if cleaned.returncode or args.command != 'restart':
                    return cleaned.returncode
            command = [systemctl, 'start' if args.command == 'restart' else args.command]
            if args.command == 'enable':
                command.append('--now')
            command.append(UNIT)
        return subprocess.run(command).returncode
    except (ValueError, OSError, subprocess.SubprocessError, EOFError, getpass.GetPassWarning) as error:
        # Do not print subprocess stderr, request content or credential values.
        print('操作未完成：' + (str(error) if isinstance(error, ValueError) else '请检查服务状态、系统组件和权限。'), file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print('\n已取消。', file=sys.stderr)
        return 130


if __name__ == '__main__':
    sys.exit(main())
