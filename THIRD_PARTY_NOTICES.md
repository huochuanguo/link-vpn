# 第三方来源与授权

Link VPN 的协议实现基于 ZJU-Connect v1.3.1：

- 上游项目：https://github.com/Mythologyli/zju-connect
- 上游许可证：GNU Affero General Public License v3.0（AGPL-3.0）
- 完整源码及原有版权声明保留在 `core/`，许可证全文见 `LICENSE`。

本分发包含独立的 GTK 界面、服务器配置与密钥环管理、证书指纹验证补丁、受限的系统权限助手，以及 `core/cmd/link-core` 入口。该入口采用显式服务器配置和受控 TUN 路由，不使用上游原命令行入口。

Server 版本另包含无图形依赖的命令行管理工具、AES-256-GCM 加密凭据、systemd 后台运行入口，以及 Debian 安装包构建脚本；沿用相同协议核心及许可证。

Windows 版本另包含 C# WPF 界面与承载数据面的 Windows 服务入口。界面以自包含目录方式发布，随安装包捆绑 .NET 运行时（Microsoft 公共许可证 MIT），目标机器无需另行安装；服务与界面通过本机命名管道通信。

Windows 版的虚拟网卡使用 wintun（WireGuard 项目的 TUN 驱动）：

- 上游项目：https://www.wintun.net （源码 https://git.zx2c4.com/wintun ，GPL-2.0）
- 本分发不修改 wintun 源码，仅捆绑官方渠道（wintun.net/builds）取得的未经修改的预编译 `wintun.dll` 0.14.1，并在构建脚本中固定其 SHA-256 校验。
- 随附的预编译二进制许可文本（`wintun-prebuilt-binaries-license.txt`）第 3.d 条允许将其与其他软件一起分发，条件是该软件仅通过 Permitted API（`wintun.h` 接口）使用 wintun；本客户端经 MIT 许可的 Go 封装 `golang.zx2c4.com/wintun` 只调用该 API，许可文本随安装包分发。
- 加载方式：Go 封装在运行时从可执行文件同目录懒加载 `wintun.dll`；证书探测（`--probe`）不触发加载。

Link VPN 与协议服务商、上游项目作者或用户连接的单位不存在官方隶属关系。界面中的产品名称不替代或删除上游版权归属。再次分发、修改或提供网络服务时，请遵守 AGPL-3.0 的相应源码与授权义务。

Go 依赖及固定版本见 `core/go.mod`、`core/go.sum`；依赖项仍各自适用其许可证。GTK、libadwaita 和 GNOME Secret Service 由系统提供。

Server 版的 Python 加密使用 Ubuntu 软件源提供的 `python3-cryptography`（其项目采用 Apache-2.0 或 BSD 许可），不在源码归档中捆绑该库；包版本由目标系统维护。核心解密使用 Go 标准库。
