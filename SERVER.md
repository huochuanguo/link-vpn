# Link VPN Server 0.4.1

适用于 **Ubuntu Server 22.04 / 24.04、amd64/x86_64、Python 3.10+、systemd 249+**。这是在服务器上运行的 VPN 客户端，用来访问获得授权的内网；不会把这台机器变成供其他设备接入的 VPN 服务端或共享网关。

不需要桌面、GTK、密钥环会话、Docker 或持续保持 SSH 登录。当前支持账号密码认证、固定服务器证书、IPv4 内网路由、systemd 后台运行和可选开机自启。其他协议和短信、扫码认证暂不支持。每台机器仍限一条隧道，桌面版与服务器版共用 `linkvpn0`，应先断开现有连接。

## 安装

将 `.deb` 复制到目标服务器，在该文件所在目录运行：

```bash
sudo apt install ./link-vpn-server_0.4.1_amd64.deb
sudo link-vpn-server configure
sudo link-vpn-server start
link-vpn-server status
```

同一个安装包适用于以上两个系统，`apt` 会从 Ubuntu 软件源安装 `python3-cryptography` 等依赖。桌面图形版仍以 Ubuntu 24.04 为目标，此次适配的是无界面的 Server 版。

安装不会自动连接。`configure` 在终端询问服务器地址、账号和密码；密码不回显，不应放进聊天、命令参数、环境变量或 shell 脚本。命令会先探测并展示 SHA-256 证书指纹，必须通过可信渠道向管理员核对后输入完整指纹。需要旧版隧道时，还会要求输入 `ALLOW-LEGACY`；不要为省事允许未知证书。

`start` 成功返回表示隧道及路由已就绪。单次连接初始化最多等待约 90 秒，自动重连的退避等待另计。配置阶段不提交账号密码，也不验证账号是否有效，认证在启动时进行。连接使用服务端授权路由，默认路由和系统 DNS 保留不变。通过远程 SSH 操作时，首次启动后应确认管理连接及所需内网端口仍可达；与管理网络冲突的路由需要结合实际环境处理。

## 后台管理

```bash
# 开机自启，并立即连接；退出 SSH 后继续运行
sudo link-vpn-server enable

# 查看状态和最近日志
link-vpn-server status
sudo link-vpn-server logs
sudo link-vpn-server logs --follow

# 断开；若仍启用了开机自启，下次开机仍会连接
sudo link-vpn-server stop

# 同时关闭开机自启并断开
sudo link-vpn-server disable

# 断开后修改地址、证书或密码，再重新连接
sudo link-vpn-server stop
sudo link-vpn-server configure
sudo link-vpn-server start
```

也可直接使用 `systemctl` / `journalctl` 管理 `link-vpn-server.service`。服务的 `active (running)` 表示曾完成隧道和路由初始化；目标内网服务是否可达仍取决于访问权限与服务状态。

### 断线恢复

从首次可重试故障或已建立的隧道断开计时。每次失败由 systemd 在 30 秒后启动新进程，核心只补足剩余的等待时间。日志中的 `retry_wait.seconds` 是补足时间。

| 阶段 | 行为 |
| --- | --- |
| 首小时 | 依次等 30 秒、1 分钟、2 分钟、5 分钟，此后每次失败等 5 分钟 |
| 满一小时 | 记录 `retry_restart` 并重置快速重试计数。systemd 重新启动核心，新进程读取凭据后立即尝试一次 |
| 此后 | 每次失败等 30 分钟继续尝试。连接成功即清除重试状态，下一次断线从快速重试开始 |

退避期间可能显示 `activating`，只有隧道和路由就绪后才显示 `active`。手动执行 `sudo link-vpn-server restart` 可取消等待、清除运行状态并立即尝试。主动 `stop` 或 `disable` 后不会被自动拉起。没有额外的定时任务，也不会定时中断健康连接。

原有错误分类不变。证书变化、配置错误、认证失败等返回状态 78，需要人工处理。认证阶段的网络错误如被归类为认证失败，也会停止重试，以免反复提交凭据导致锁号。重试状态读写错误返回状态 75。systemd 仍会对短时间内反复崩溃等异常启动限流。

### 网关解析与缓存

每次连接都先解析网关域名，解析超时为 10 秒。失败时 `resolve_failed.reason` 只记录超时、无记录等类别。相同域名、端口和证书指纹连续两次解析失败后，如有有效缓存，记录 `gateway_cache_used`，用上一次实际连通的网关 IP 拨号。DNS 一旦恢复立即优先使用新的解析结果。缓存不会替代证书校验、改变网关域名或修改系统 DNS。

缓存位于 systemd 管理的 `/var/cache/link-vpn-server/gateway.json`，目录权限 0700，文件权限 0600。仅保存网关和指纹的组合摘要、接收隧道实际对端 IP 和保存时间。只有正常解析并且隧道、路由就绪后才写入，有效期 7 天，使用缓存连接不会延长有效期。手动重启保留缓存，但会清除连续失败记录。缓存缺失、损坏、过期或不匹配时继续按正常节奏重试。在服务已停止时可运行 `sudo systemctl clean --what=cache link-vpn-server.service` 清除缓存。

## 凭据与权限

- `/etc/link-vpn-server/connection.cred` 保存 AES-256-GCM 加密并校验完整性的连接配置；`master.key` 是随机生成的 256 位主密钥。目录权限 0700，两个文件权限 0600，均归 root 所有。没有明文配置副本或明文密码临时文件。
- 加密由 Ubuntu 提供的 `python3-cryptography` 实现，核心使用 Go 标准库在内存解密。版本头也纳入认证，篡改、错误密钥或旧格式会被拒绝，不回退到明文。重新配置复用主密钥并生成新随机 nonce；替换前写入失败保留原连接文件。
- 服务启动时使用 systemd 249 支持的 `LoadCredential`，将密文和主密钥传入仅服务可访问的运行时凭据目录。不依赖 systemd 250 才加入的加密凭据接口，也不读取或修改全局 systemd host key。
- 主密钥和密文都存储在本机；获取二者即可解密，并不绑定硬件或特定机器。不能保护 root 失陷、完整磁盘被盗或同时包含二者的泄露备份；这些场景需要磁盘/备份加密等额外保护。本版不使用 TPM。密码在连接时存在内存中，文件权限不能替代进程隔离。
- 核心以 systemd 动态普通用户运行；配置网卡时仅授予 CAP_NET_ADMIN，之后在所有线程清空有效、许可、继承和环境能力，并阻止进一步提权。收到停止信号时关闭隧道和临时网卡，附属路由随之清理。
- 日志只保留客户端状态事件，不输出上游原始日志、认证令牌或密码，也不逐秒记录流量。状态事件可能包含本机分配的内网地址，日志应按系统管理员权限管理。

部分服务器使用 TLS 1.1 / RC4 隧道，协议加密风险仍然存在，内网应用应使用 SSH、HTTPS 或启用 TLS 的数据库连接。证书变化必须重新核验，后台模式不会自动接受新指纹。不自动接管内网 DNS，也不增加 IP 转发或 NAT 规则。

## 升级、卸载与源码

0.4.1 延长无人值守恢复时间并增加网关 IP 缓存。从 0.3.1–0.3.8 升级后执行 `sudo link-vpn-server restart` 即可，无需重新配置。首次正常连接成功后才有可用的缓存。

0.3.8 与桌面版使用同一个发布版本，凭据格式和重连策略不变。下载可直接前往 [统一发布页](https://github.com/huochuanguo/link-vpn/releases/tag/v0.3.8)。

0.3.7 修复从 Windows 检出目录打包时，Linux 命令入口因 CRLF 换行无法启动的问题。升级保留现有凭据和 0.3.6 的重试策略。

0.3.6 延长 Server 自动重连窗口，不改变凭据格式。从 0.3.1 至 0.3.5 升级不需要重新运行 `configure`，安装后执行 `sudo link-vpn-server restart` 即可启用新策略。

安装新版 `.deb` 不会自动中断正在运行的连接。**从 0.3.1 至 0.3.4 升级到 0.3.5 无需重新配置，已有账号、密码、证书及兼容授权继续使用。** 0.3.3 修复 systemd 以 ACL 将只读凭据交给动态服务账号时，核心误判权限并报 `invalid_request` / `78/CONFIG` 的问题。配置目录和源凭据权限保持 0700 / 0600，不需要手动修改。0.3.4 继续修复明确授权的 ICMP 资源因缺少端口字段被丢弃的问题；连接日志的 `icmp_rules` 表示解析时加载的 IPv4 ICMP 或全协议规则数量，不代表每个内网地址都允许 `ping`。0.3.5 修复兼容隧道的 `ping` 回归：若网关没有列出显式 IPv4 ICMP 或全协议规则，客户端只将发往现有 TCP/UDP 资源地址的标准 ICMP Echo Request 交给网关处理。连接日志中的 `legacy_ping_compat` 标记该模式。TCP/UDP 仍按协议和端口匹配，显式 ICMP 规则仍优先，网关和目标主机仍需允许 `ping`。

**从 Server 0.3.0 升级到 0.3.1 或更新版本时凭据格式改变**，需在可断线时重新配置一次：

```bash
sudo link-vpn-server stop
sudo link-vpn-server configure
sudo link-vpn-server start
```

重新配置成功后才替换旧连接文件；未完成时启动会提示格式升级，不会把旧密文当作明文读取。之后的同格式升级可直接 `sudo link-vpn-server restart`。不要删除可能被其他服务使用的 systemd 主密钥。

卸载使用 `sudo apt remove link-vpn-server`，会停止后台服务。移除或 purge 都保留加密配置，以免误删；不再需要时由管理员自行删除 `/etc/link-vpn-server`。

构建服务器安装包和完整对应源码包：

```bash
python3 packaging/build_server.py --output dist/server
```

构建需要 Go 1.26+、Python 3.10+ 和 `dpkg-deb`；运行测试还需 `python3-cryptography`。安装包内含纯 Go 核心，目标服务器无需安装 Go。源码沿用 AGPL-3.0，第三方归属见 `THIRD_PARTY_NOTICES.md`。同时提供的 `SHA256SUMS` 用于传输后校验，不是发布者签名。
