# Splicore

[English](README.md) · [下载](https://github.com/ike-sh/Splicore/releases/latest) · [使用文档](docs/README.md)

Splicore 是用 Go 编写的独立代理核心。一个可执行文件同时提供服务端、客户端、路由、DNS、命令行和本地控制 API。凭据加密存储在 SQLite 中，运行时无需其他代理核心。

## 下载和验证

支持平台为 **Linux amd64**。从[同一个 GitHub Release](https://github.com/ike-sh/Splicore/releases/latest) 下载 `splicore-<version>-linux-amd64.tar.gz` 和 `SHA256SUMS`。版本号包含开头的 `v`。在只放有这两个文件的目录中执行校验。

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

确认压缩包对应的结果为 `OK` 后再解压。压缩包内含主程序、配置示例、许可证和运行指南。对应的源码包包含第三方依赖和离线构建说明。

## 快速开始

首次使用时，以运行 Splicore 的用户身份在解压目录执行以下命令。请选择支持 POSIX 权限的本地文件系统。已有安装请保留原主密钥，按[升级指南](docs/UPGRADE.md)操作。

```sh
./splicore version
./splicore help

umask 077
data_dir="$HOME/.local/state/splicore"
install -d -m 700 "$data_dir"
cat > "$data_dir/bootstrap.yaml" <<EOF
schema: 1
state_directory: $data_dir/state
key_file: $data_dir/keys/master.key
api:
  unix_socket: $data_dir/ctl/core.sock
EOF

./splicore key init --file "$data_dir/keys/master.key"
./splicore check --config "$data_dir/bootstrap.yaml"
./splicore run --config "$data_dir/bootstrap.yaml"
```

`run` 在前台运行。可以在另一个终端查询状态或请求正常停止。

```sh
./splicore status --config "$HOME/.local/state/splicore/bootstrap.yaml"
./splicore stop --config "$HOME/.local/state/splicore/bootstrap.yaml"
```

引导配置文件指定进程使用的路径。空数据库不会自动开启代理监听端口。通过命令行或本地 API 配置服务，具体步骤见 [Linux 运行指南](docs/releases/RUNNING_linux.md)中的回环示例。备份时请一起保存主密钥、数据库和对应的提交见证文件。

## 功能

- **代理协议和端点**包括 VLESS、VMess、Shadowsocks、SS2022、Trojan、Hysteria2、TUIC、Mieru、Snell、AnyTLS、TrustTunnel、NaiveProxy 和标准用户态 WireGuard。
- **受管 SOCKS5** 默认监听回环地址并要求用户名和密码，支持 TCP CONNECT 和按需开启的 UDP ASSOCIATE，目标可使用 IPv4、IPv6 或域名。[配置示例](docs/CLI.md#managed-socks5-and-a-local-client)
- **受管 HTTP 代理**支持 CONNECT、普通 HTTP 转发、Basic 认证、多账户管理、分账户统计和 SQLite 重启恢复。Basic 认证本身不加密凭据，请限制代理入口的可访问范围。[配置示例](docs/CLI.md#managed-http-proxy)
- **传输方式**包括 TLS、REALITY、WebSocket、HTTPUpgrade、gRPC、XHTTP、HTTP/H2/QUIC 流传输及现代 mKCP。
- **客户端网络**支持本地 SOCKS5、HTTP、Mixed 和可选 TUN 入口，提供路由、DNS 及订阅管理。使用 TUN 需要内核设备和相应的网络权限。
- **运维管理**可通过命令行和本地 API 管理资源与进程生命周期。

各协议支持的组合和限制见[能力矩阵](docs/architecture/CAPABILITY_MATRIX.md)与[入站和出站说明](docs/architecture/INBOUND_OUTBOUND_MATRIX.md)。

## 从源码构建

在 Linux amd64 上安装 Go 1.26.3 或更高版本，执行 `make build`。默认构建使用 `CGO_ENABLED=0` 和 `with_quic,with_utls,with_gvisor`。输出位置和选项见[安装与构建指南](docs/INSTALLATION.md)。

## 文档

- [配置](docs/CONFIGURATION.md)、[命令行](docs/CLI.md)和[本地 API](docs/api/README.md)
- [架构](docs/ARCHITECTURE.md)、[运维](docs/OPERATIONS.md)和[备份](docs/UPGRADE.md)
- [GitHub Releases](https://github.com/ike-sh/Splicore/releases)
- [安全政策](SECURITY.md)、[许可证](LICENSE)、[版权说明](NOTICE.md)和[第三方许可](THIRD_PARTY_NOTICES.md)

Splicore 不隶属于 SagerNet，也未获得其背书。
