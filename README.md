# Splicore

[简体中文](README_CN.md) · [Download](https://github.com/ike-sh/Splicore/releases/latest) · [Documentation](docs/README.md)

Splicore is a standalone Go proxy core. One executable provides server and
client functions, routing, DNS, a CLI and a local control API. It stores
credentials in encrypted form in SQLite. No external proxy core is required.

## Download and verify

The supported platform is **Linux amd64**. From the [same GitHub release](https://github.com/ike-sh/Splicore/releases/latest),
download `splicore-<version>-linux-amd64.tar.gz` and `SHA256SUMS`. The version
includes the leading `v`. In a directory containing just those two files, run

```sh
sha256sum --ignore-missing -c SHA256SUMS
```

Check that the archive is listed as `OK` before extracting it. Each package
includes the executable, examples, licenses and a run guide. The corresponding
source archive contains vendored dependencies and offline build instructions.

## Quick start

Run these commands in the extracted directory as the account that will run
Splicore. Use a private directory on a filesystem that enforces POSIX permissions.
For an existing installation, keep the original key and follow the
[upgrade guide](docs/UPGRADE.md).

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

The process runs in the foreground. In a second terminal, check its status
or request a graceful stop.

```sh
./splicore status --config "$HOME/.local/state/splicore/bootstrap.yaml"
./splicore stop --config "$HOME/.local/state/splicore/bootstrap.yaml"
```

The bootstrap file sets process paths. An empty database opens no proxy
listeners. Use the CLI or local API to configure services.
The [Linux run guide](docs/releases/RUNNING_linux.md) walks through the bundled
loopback example. Keep the master key, database and matching commit witness
together when backing up state.

## Capabilities

- **Proxy protocols and endpoints.** VLESS, VMess, Shadowsocks and SS2022,
  Trojan, Hysteria2, TUIC, Mieru, Snell, AnyTLS, TrustTunnel, NaiveProxy, and
  standard userspace WireGuard are available within their documented profiles.
- **Managed SOCKS5.** The loopback-default server requires username/password
  authentication. It supports TCP CONNECT and opt-in UDP ASSOCIATE to IPv4,
  IPv6 and domain targets. [Server and client examples](docs/CLI.md#managed-socks5-and-a-local-client)
- **Managed HTTP Proxy.** The `http/1.1/base` server requires Basic proxy
  authentication and supports CONNECT and absolute-form HTTP forwarding with
  managed accounts, per-binding statistics and SQLite recovery. [Server and client examples](docs/CLI.md#managed-http-proxy)
- **Transports.** Supported combinations include TLS and REALITY, WebSocket,
  HTTPUpgrade, gRPC, XHTTP, HTTP/H2/QUIC stream carriers, and modern mKCP.
- **Client networking.** Local SOCKS5, HTTP, Mixed, and optional TUN ingress
  feed managed routing, DNS, and provider policies.
- **Management.** The CLI and local API manage runtime resources and lifecycle.
  SQLite persists state with encrypted credentials.

The [Capability Matrix](docs/architecture/CAPABILITY_MATRIX.md) defines supported
profiles, dependencies, and limits. The direction audit records runtime
traffic, lifecycle, independent peer coverage and remaining gaps for each
profile. [Inbound and outbound audit](docs/architecture/INBOUND_OUTBOUND_MATRIX.md)

## Build from source

On Linux amd64 with Go 1.26.3 or newer, run `make build`. The default build
uses `CGO_ENABLED=0` and `with_quic,with_utls,with_gvisor`. See
[installation and source builds](docs/INSTALLATION.md) for the output path and options.

## Documentation

- [Configuration](docs/CONFIGURATION.md), [CLI](docs/CLI.md) and [local API](docs/api/README.md)
- [Architecture](docs/ARCHITECTURE.md), [operations](docs/OPERATIONS.md) and [backups](docs/UPGRADE.md)
- [GitHub Releases](https://github.com/ike-sh/Splicore/releases)
- [Security policy](SECURITY.md), [license](LICENSE) and [third-party notices](THIRD_PARTY_NOTICES.md)
