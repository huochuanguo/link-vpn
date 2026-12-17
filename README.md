# Link VPN

Link VPN 是独立的 VPN 客户端，服务器地址由用户填写，不内置专用服务器、单位名称或内网测试地址。当前兼容 EasyConnect 协议的账号密码认证，不支持任意 VPN 协议，短信、扫码和证书账号认证暂不支持。来源及授权见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) 和 [LICENSE](LICENSE)。

| 版本 | 适用环境 | 使用方式 | 分发格式 |
| --- | --- | --- | --- |
| Desktop 0.4.1 | Ubuntu 24.04，amd64/x86_64，图形桌面 | GTK 界面、系统密钥环；关闭窗口即断开 | 带已编译核心的 `.tar.gz` 安装包 |
| Server 0.4.1 | Ubuntu 22.04 / 24.04，amd64/x86_64，systemd 249+ | 命令行、加密凭据、后台运行、可选开机自启 | `.deb` 安装包 |
| Windows 0.4.1 | Windows 10/11 x64 | WPF 界面 + 系统服务；按需启动服务，关闭窗口即断开 | Inno Setup 安装包 `.exe` |

Server 版也是用来访问内网的 VPN **客户端**，不会把机器变成供其他设备接入的 VPN 服务端或共享网关。Ubuntu 22.04 目前适配的是 Server 版；桌面版使用较新的 libadwaita 控件，不能据此视为已支持 22.04。Windows 版的安装、安全模型与验证清单见 [WINDOWS.md](WINDOWS.md)。

**下载预编译版本**：[GitHub Releases](https://github.com/huochuanguo/link-vpn/releases)。三个版本使用同一个版本号与 GitHub Release，按环境下载对应的安装包；共用一份完整源码和 `SHA256SUMS`。

## 一、从源码打包

以下命令均在仓库根目录执行。打包需要 **Go 1.26 或更新版本、Python 3.10+**；Server 的 `.deb` 构建还需要 `dpkg-deb`（Ubuntu 通常已提供）；Windows 安装包的构建需要 **.NET SDK 10+ 与 Inno Setup 6**，且只能在 Windows 上执行（见下文）。目标机器使用预编译安装包时不需要 Go。

```bash
go version
python3 --version
```

Ubuntu 软件源中的默认 Go 版本可能不满足要求，请先安装符合版本要求的 Go 并加入 `PATH`。如果 Go 没在 `PATH` 中，以下打包脚本均支持 `--go /path/to/go`。构建时需要能够下载 `core/go.mod` 中的依赖。

### 打包统一发布版本

根目录的 `VERSION` 是全部安装包的版本来源。统一发布时执行：

```bash
python3 packaging/build_release.py --output dist/release
```

```text
dist/release/
├── link-vpn-desktop_0.4.1_ubuntu24.04_amd64.tar.gz
├── link-vpn-server_0.4.1_amd64.deb
├── link-vpn-0.4.1-source.tar.gz
└── SHA256SUMS
```

将这四个文件上传至同一个 `v0.4.1` Release。如只需构建一个客户端，可使用下面的单独打包命令。在具备 Windows 工具链的机器上，`python3 packaging/build_release.py --windows` 会额外生成 Windows 安装器并纳入 `SHA256SUMS`。

### 单独打包桌面客户端

```bash
python3 packaging/build_desktop.py --output dist/desktop
```

生成以下文件：

```text
dist/desktop/
├── link-vpn-desktop_0.4.1_ubuntu24.04_amd64.tar.gz
├── link-vpn-desktop-0.4.1-source.tar.gz
└── SHA256SUMS
```

第一个是可安装的桌面分发包，内含已编译的核心、界面、权限助手、安装脚本及 `manifest.json`，接收者无需自行编译。第二个是完整对应源码，包含核心、界面、打包脚本及许可证；分发时应同时提供。桌面版目前使用压缩包安装，未提供桌面 `.deb`、AppImage 或 Snap。

脚本在临时目录使用 `CGO_ENABLED=0` 构建 linux/amd64 核心，复制明确列出的发布文件，并调用 `make_manifest.py` 为实际载荷生成 SHA-256 清单；不会改写工作目录中原有的 `bin/link-core` 或 `manifest.json`，也不会安装或启动 VPN。不要将整个工作目录直接压缩，以免带入配置、密钥、日志或构建缓存。

### 单独打包 Server 客户端

```bash
python3 packaging/build_server.py --output dist/server
```

生成以下文件，同一个 `.deb` 用于 Ubuntu Server 22.04 和 24.04：

```text
dist/server/
├── link-vpn-server_0.4.1_amd64.deb
├── link-vpn-0.4.1-source.tar.gz
└── SHA256SUMS
```

这些脚本只负责构建和打包，不代替下文的测试。发布文件均不应包含账号、密码、个人连接配置、主密钥或日志。

### 单独打包 Windows 安装器

在 Windows 上执行（仓库根目录）。需要 .NET SDK 10+ 与 Inno Setup 6（`winget install JRSoftware.InnoSetup`）：

```powershell
python packaging\build_windows.py --output dist\windows
```

生成以下文件：

```text
dist/windows/
├── LinkVPN-0.4.1-setup-x64.exe
└── SHA256SUMS
```

脚本以 `CGO_ENABLED=0` 交叉编译 windows/amd64 核心并注入版本号，`dotnet publish` 自包含目录式发布 WPF 界面，校验 `packaging/vendor/wintun-0.14.1.dll` 的 SHA-256（与官方渠道不一致即失败），再由 Inno Setup 封装。安装、使用、安全模型与真机验证清单见 [WINDOWS.md](WINDOWS.md)。

### 校验发布文件

在对应输出目录执行。以下命令假定安装包、源码包和 `SHA256SUMS` 都在同一目录：

```bash
cd dist/release
sha256sum -c SHA256SUMS
```

单独打包时，在对应的 `dist/desktop` 或 `dist/server` 中校验。如果只从 Release 下载了一个安装包，可运行 `sha256sum -c --ignore-missing SHA256SUMS`，只校验已下载的文件。`SHA256SUMS` 和桌面安装清单用于检测内容变化，不是发布者数字签名；应从可信渠道取得安装包及校验文件。

## 二、桌面客户端安装与使用

### 安装依赖与安装包

在 Ubuntu 24.04 图形桌面上安装运行依赖：

```bash
sudo apt update
sudo apt install python3 python3-gi gir1.2-gtk-4.0 gir1.2-adw-1 \
  gir1.2-secret-1 gnome-keyring pkexec polkitd systemd iproute2 desktop-file-utils
```

将桌面分发压缩包复制到目标机器，在该文件所在目录执行：

```bash
tar -xzf link-vpn-desktop_0.4.1_ubuntu24.04_amd64.tar.gz
cd link-vpn-desktop-0.4.1
python3 -I install.py
```

安装程序会弹出 Ubuntu 管理员认证，校验载荷后安装到 `/opt/link-vpn`，注册 **Link VPN** 应用入口。更新前先断开当前连接；重新运行新版安装程序即可，用户连接配置和系统密钥环密码保留。安装包内的 README、界面或核心如果被修改，需要重新生成清单，不能沿用旧 `manifest.json`。

从应用菜单打开 **Link VPN**，或以普通桌面用户运行：

```bash
python3 -I /opt/link-vpn/ui/app.py
```

### 首次连接

1. 填写连接名称、服务器地址、账号和密码。地址可以是 `vpn.example.com:8443`，也可以是没有路径的 `https://vpn.example.com:8443`；省略端口时使用 443，支持域名、IPv4 和 IPv6。
2. 点击“检查证书”，通过可信渠道向服务器管理员核对 SHA-256 指纹，再决定是否固定。
3. 如果提示需要旧版隧道，阅读风险说明后决定是否打开“允许兼容隧道”；默认关闭。
4. 点击“连接”，在系统弹窗输入 Ubuntu 系统密码，授权创建网卡和路由。这里的系统认证与 VPN 账号密码不同。
5. 连接后，SSH、数据库和浏览器可直接访问服务端授权的内网 IPv4 地址，不需要额外配置 SOCKS 或 HTTP 代理。“连接检查”只检查自定义目标 TCP 端口是否可达，不进行 SSH 或数据库登录。

“新增连接”可保存其他服务器；同一时间只能激活一条连接。“保存”只保存连接元数据；密码仅在连接成功后按开关设置存入系统密钥环。不同连接、服务器和账号独立管理密码与信任；修改服务器地址会清除原账号、表单密码、指纹和兼容授权。

桌面版保留了从 0.2.3 开始的兼容隧道 `ping` 修复：网关未列出显式 IPv4 ICMP 或全协议规则时，客户端会把发往已有 TCP/UDP 资源地址的标准 `ping` 交给网关处理。TCP 和 UDP 继续按网关下发的目标 IP、协议和端口检查。升级保留原有连接配置和密码。如果连接断开，界面会显示错误发生的阶段和原因类别。

点击“断开”或关闭窗口会退出核心并清理临时网卡、路由。桌面版暂不提供自动重连、关闭窗口后驻留或开机自连，这些需求应使用 Server 版。

### 可选：直接从源码安装桌面版

已安装上述桌面依赖和 Go 后，可以不生成分发压缩包，直接在仓库根目录执行：

```bash
mkdir -p bin
CGO_ENABLED=0 go -C core build -trimpath -buildvcs=false -ldflags='-s -w' -o ../bin/link-core ./cmd/link-core
python3 make_manifest.py
python3 -I install.py
```

必须保留 `CGO_ENABLED=0`，以支持所有 OS 线程释放网络管理权限。不要使用仓库中遗留的旧二进制配合新清单发布。

## 三、Server 客户端安装与使用

详细运维说明见 [SERVER.md](SERVER.md)。不需要桌面、GTK、图形密钥环、Docker 或持续保持 SSH 登录。

### 安装、输入账号密码与启动

在 `.deb` 所在目录执行：

```bash
sudo apt install ./link-vpn-server_0.4.1_amd64.deb
sudo link-vpn-server configure
```

`apt` 会安装 Python 3.10+、`python3-cryptography`、systemd 249+ 和 iproute2 等运行依赖。安装不会自动连接。

`configure` 只能在交互式终端运行，依次提示：

1. **服务器地址**：如 `https://vpn.example.com:8443`，也支持不带协议的地址。
2. **完整 SHA-256 指纹**：程序先展示当前网络探测结果，需通过可信渠道独立核对后输入。留空或不匹配会取消，不会继续询问密码。
3. **兼容授权**：只有服务器需要 TLS 1.1 / RC4 时才询问；接受风险后输入完整的 `ALLOW-LEGACY`，其他输入取消。
4. **VPN 账号**。
5. **VPN 密码两遍**：输入时不显示字符或星号，输入完成后按回车。

`sudo` 最先询问的是本机系统用户密码，随后提示的才是 VPN 账号密码。密码不要放在命令参数、环境变量或脚本里。配置成功只表示加密文件已保存；VPN 账号是否有效，要在启动时由服务器验证。

```bash
sudo link-vpn-server start
link-vpn-server status
```

`start` 成功返回表示隧道与路由初始化完成；服务状态应为 `active (running)`。首次连接仍应检查实际所需内网地址和端口是否可达。SSH、数据库等应用直接访问内网，无需设置代理。

### 后台运行、开机自启与日志

```bash
# 立即连接并启用开机自启；退出 SSH 后继续运行
sudo link-vpn-server enable

# 状态、最近日志、持续跟踪日志
link-vpn-server status
sudo link-vpn-server logs
sudo link-vpn-server logs --follow

# 重新连接
sudo link-vpn-server restart

# 仅断开；若已启用自启，下次开机仍会连接
sudo link-vpn-server stop

# 关闭开机自启并立即断开
sudo link-vpn-server disable
```

也可以直接用 `systemctl` / `journalctl` 管理 `link-vpn-server.service`。Server 0.4.1 起，原本允许自动重试的故障按以下节奏恢复。

- 首小时依次等 30 秒、1 分钟、2 分钟、5 分钟，此后每次失败等 5 分钟。满一小时仍未恢复，清除本轮退避计数，由 systemd 重新启动核心并重新读取凭据。若仍失败，每 30 分钟继续尝试，成功即重置。
- 每次优先解析网关域名。同一网关连续两次解析失败时，可使用最近 7 天内通过正常解析成功建立隧道的对端 IP。原域名、端口和固定证书指纹仍然有效。首次升级需成功连接一次才能建立缓存。
- 认证、证书或配置错误仍停止自动重试。手动 `stop` 或 `disable` 会终止当前重试，`sudo link-vpn-server restart` 可跳过等待立即重连。详见 [Server 维护说明](SERVER.md)。

修改地址、账号、密码或证书前，先 `sudo link-vpn-server stop`，再执行 `configure` 和 `start`。

### 升级与卸载

从 0.3.1 至 0.3.8 升级到 0.4.1，**无需重新配置账号密码或证书**：

```bash
sudo apt install ./link-vpn-server_0.4.1_amd64.deb
sudo link-vpn-server restart
```

安装更新不会自动中断现有连接；`restart` 才会切换到新核心。从 0.3.0 升级时凭据格式改变，需在可断线时执行 `stop`、`configure`、`start`，不能直接沿用旧密文。

卸载使用 `sudo apt remove link-vpn-server`，会停止并禁用后台服务。remove / purge 均保留 `/etc/link-vpn-server` 中的加密配置和主密钥，避免误删；彻底清除凭据需由管理员另行处理该目录。

### 常见提示与排错

- **0.3.6 执行命令报 Python `Unknown option: -`**：Windows 换行混入了 Linux 命令入口，升级到 0.3.7 或更新版本可修复。在升级前可用 `sudo /usr/bin/python3 -I /usr/sbin/link-vpn-server restart` 临时重连，无需重新配置。

- **APT 提示 `_apt` 无法访问本地 `.deb`，已改用 root 下载**：若前面显示“正在设置 link-vpn-server”并成功结束，说明已安装完成。这是本地文件访问提示，不需要重装或放宽整个家目录的权限。
- **0.3.1 的 `Unit link-vpn-server.service not loaded`**：启动器在首次调用实际 start 之前，将清除失败状态的错误当作致命错误。升级到 0.3.2 已修复，不需要重新配置账号密码。旧版可临时直接执行以下命令绕过启动器；如果直接启动仍失败，应查看真实服务日志。

```bash
sudo systemctl daemon-reload
sudo systemctl start link-vpn-server.service
sudo systemctl status link-vpn-server.service --no-pager --full
sudo journalctl -u link-vpn-server.service -n 50 --no-pager
```

- **0.3.2 启动即报 `invalid_request` / `78/CONFIG`**：在使用 ACL 分发只读凭据的 systemd 环境中，旧核心会误判权限。请升级至 0.3.5，无需重新配置，也不要手动调整 `/etc/link-vpn-server` 的权限。
- **SSH 正常但 `ping` 无回应**：两者使用不同协议。旧版可能在抵达网关前丢弃 `ping`。0.3.5 在兼容隧道没有显式 IPv4 ICMP 或全协议规则时，将发往已有 TCP/UDP 资源的标准 `ping` 请求交给网关处理。若仍无回应，可同时验证所需 TCP 端口，并核对网关与目标主机的 ICMP 策略。
- **能访问内网 IP，不能访问内网域名**：本客户端保留系统 DNS，不自动接管内网 DNS，需要取得正确的内网 DNS 配置后另行配置。
- **已有 `linkvpn0` / 已有 VPN 连接**：先断开本机另一个 Link VPN 连接，包括桌面版和 Server 版；不要手动删除其他进程正在使用的网卡。
- **证书变化或认证失败**：根据日志处理证书、账号或网络问题后再重试，不要反复重输密码或跳过指纹核验。`active` 只表示完成过初始化，目标服务仍可能受访问权限、路由冲突或服务状态影响。

## 四、连接数量、网络与安全边界

- 同一台机器只运行一条 Link VPN 隧道，桌面版和 Server 版共用 `linkvpn0`。桌面可以保存多个配置，但同一时间只连接其中一个。
- 一条隧道可同时承载多个 SSH、数据库和网页连接；客户端不额外设置这些应用连接的数量上限，实际容量取决于系统资源、带宽和服务端策略。同一 VPN 账号能否在多台机器同时登录，由 VPN 服务端决定。
- 当前内网数据只支持 IPv4，使用服务端授权路由。隧道按网关规则匹配 TCP、UDP 和 ICMP，兼容隧道的标准 `ping` 按上述规则处理；不转发 IPv4 分片。默认路由、系统 DNS 保留不变，不设置全局代理，也不添加 IP 转发或 NAT。远程服务器首次接入后应检查管理连接；与现有网络冲突的内网路由需要结合实际环境处理。
- 认证、令牌及隧道的 TLS 连接核验固定的 SHA-256 指纹和证书有效期；HTTP 控制通道最低 TLS 1.2，禁止自动跳转。首次探测到的指纹不等于已独立核验服务器身份。
- 桌面密码存入 Secret Service，普通配置位于 `~/.config/link-vpn/profiles.json`，文件 0600、目录 0700，只保存白名单元数据。
- Windows 配置与密码位于 `%LOCALAPPDATA%\LinkVPN`：密码为 DPAPI 当前用户加密块，仅同用户进程可解；数据面在 LocalSystem 服务内运行，普通用户只有服务的查询与启动权限；界面与服务的身份核验和威胁模型见 [WINDOWS.md](WINDOWS.md)。
- Server 的 `/etc/link-vpn-server/connection.cred` 使用 AES-256-GCM 加密，随机 256 位主密钥为同目录下的 `master.key`；两个文件 0600、目录 0700，均归 root 所有。systemd `LoadCredential` 将二者交给动态普通用户核心，在内存中解密。篡改、错误密钥和不受支持的格式会被拒绝，不回退明文。
- 密文与主密钥同存本机，拿到二者即可解密；不提供 TPM 或硬件绑定，不能防护 root 失陷或完整磁盘/备份泄露。运行时密码存在内存中。迁移机器应重新配置，或由管理员安全处理两份文件；不要只备份密文后丢失密钥。
- 核心以动态普通用户运行；配置网卡时仅授予 CAP_NET_ADMIN，随后在所有线程清空有效、许可、继承和环境能力，并阻止进一步提权。停止时关闭非持久网卡并清理附属路由。日志不输出密码、认证令牌或上游原始日志。

部分服务器仅支持 TLS 1.1 / RC4 隧道，需要显式允许，其协议风险仍然存在；内网应用应使用 SSH、HTTPS 或启用 TLS 的数据库连接。软件尚未经过独立安全审计，兼容性也取决于具体服务器版本和认证策略。

## 五、开发验证与目录

发布前按改动范围执行检查。下面的完整 Python 套件需要上述 GTK / Secret 依赖、`python3-cryptography` 及可用的图形会话；测试环境可用 `sudo apt install python3-cryptography` 补充加密依赖。不要在纯 Server 环境直接运行全部 GTK 测试。

```bash
go -C core test -race ./internal/certpin ./client/easyconnect ./cmd/link-core
go -C core vet ./cmd/link-core
python3 -B -m unittest discover -s tests -v
git diff --check
```

只检查无界面 Server 逻辑时：

```bash
python3 -B -m unittest discover -s tests -p test_server.py -v
```

Windows 主机上另执行以下检查（核心测试、vet 与界面单元测试）：

```powershell
go -C core test ./internal/certpin ./client/easyconnect ./cmd/link-core
go -C core vet ./cmd/link-core
dotnet test gui/LinkVPN.Client.Tests
```

普通用户运行时会跳过需要 root 所有权的凭据测试。在允许用户命名空间的 Linux 上，可用以下方式运行文件权限、Python / Go 加密互通和跨线程权限释放测试，不需要宿主机 root：

```bash
mkdir -p build
CGO_ENABLED=0 go -C core test -c -o "$PWD/build/link-core.test" ./cmd/link-core
LINK_VPN_CORE_TEST_BINARY="$PWD/build/link-core.test" unshare -Ur python3 -B -m unittest discover -s tests -p test_server.py -v
LINK_CAP_TEST=1 unshare -Ur ./build/link-core.test -test.run=TestDropCapabilitiesAllThreads -test.v
```

可选的真实 systemd 首次启动测试需要运行中的**用户** systemd 管理器；它只创建并清理临时测试单元，不启动 VPN、不使用系统服务或真实凭据：

```bash
LINK_VPN_SYSTEMD_USER_TEST=1 python3 -B -m unittest discover -s tests -p test_server_systemd.py -v
```

实际完成的测试及尚未验证的环境见 [VALIDATION.md](VALIDATION.md)。静态校验、容器安装和单元测试不能替代目标服务器的实际 VPN 连接与重启验证。

| 路径 | 内容 |
| --- | --- |
| `ui/` | GTK 桌面界面、连接配置、密钥环管理 |
| `core/` | 保留上游协议源码与版权，实际入口为 `cmd/link-core` |
| `system/` | 桌面版固定命令权限助手及 PolicyKit 配置 |
| `server/` | 无界面命令行与 systemd 服务 |
| `gui/` | Windows WPF 界面与单元测试（C# / .NET 10） |
| `packaging/build_desktop.py` | 桌面安装压缩包、完整对应源码和校验文件 |
| `packaging/build_server.py` | Server `.deb`、完整对应源码和校验文件 |
| `packaging/build_windows.py`、`packaging/windows/link-vpn.iss` | Windows 安装器构建与 Inno Setup 脚本 |
| `make_manifest.py`、`install.py` | 桌面载荷校验清单与安装程序 |
| `tests/` | 配置、GTK、Server 凭据及首次启动回归测试 |
| `SERVER.md`、`WINDOWS.md`、`VALIDATION.md` | 服务器与 Windows 运维细节、实际测试范围 |

Git 仓库只保存源码，不提交生成的 `bin/link-core`、`manifest.json`、`dist/`、安装包、个人配置、密钥或日志。源码沿用 AGPL-3.0，发布、修改及提供网络服务时应遵守相应源码和授权义务。
