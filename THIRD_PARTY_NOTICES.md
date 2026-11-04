# 第三方来源与授权

Link VPN 的协议实现基于 ZJU-Connect v1.3.1：

- 上游项目：https://github.com/Mythologyli/zju-connect
- 上游许可证：GNU Affero General Public License v3.0（AGPL-3.0）
- 完整源码及原有版权声明保留在 `core/`，许可证全文见 `LICENSE`。

本分发包含独立的 GTK 界面、服务器配置与密钥环管理、证书指纹验证补丁、受限的系统权限助手，以及 `core/cmd/link-core` 入口。该入口采用显式服务器配置和受控 TUN 路由，不使用上游原命令行入口。

Link VPN 与协议服务商、上游项目作者或用户连接的单位不存在官方隶属关系。界面中的产品名称不替代或删除上游版权归属。再次分发、修改或提供网络服务时，请遵守 AGPL-3.0 的相应源码与授权义务。

Go 依赖及固定版本见 `core/go.mod`、`core/go.sum`；依赖项仍各自适用其许可证。GTK、libadwaita 和 GNOME Secret Service 由系统提供。
