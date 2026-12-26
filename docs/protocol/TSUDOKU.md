# Native tsudoku

The experimental `tsudoku` module implements the [tsudoku/1 wire protocol](https://github.com/SUDOKU-ASCII/tsudoku/blob/853aaf6ea9e3bf03cf75402841efc94bb65f7e95/docs/protocol.md)
from upstream v2.0.0. Splicore owns the listeners, DNS, route selection, protected
sockets, encrypted credentials and shutdown. VLESS FinalMask Sudoku keeps its
existing configuration and behavior. See [source provenance](../../protocol/tsudoku/ORIGIN.md).

## Provisioning

Use separate identities for the server and each client. Both commands emit secrets.
Protect their output and keep it out of logs, command arguments and version control.

```sh
umask 077
splicore tsudoku keygen > server-identity.json
```

Run the following on the client with the server's `public_key` as `SERVER_PUBLIC_KEY`.

```sh
umask 077
splicore tsudoku client --server vpn.example.org:443 --server-key "$SERVER_PUBLIC_KEY" --udp on --name phone > client-identity.json
```

Give the server only the client's `credential` field. It contains an eight-byte
user ID and the public key. Keep the private key and `uri` on the client.
The server cannot recreate a client link from a registered public credential.

A server creation document for the default dual listener looks like this.

```json
{
  "schema": 1,
  "name": "tsudoku",
  "listener": {"host": "0.0.0.0", "port": 443},
  "display_endpoint": {"host": "vpn.example.org", "port": 443},
  "private_key": "<server private_key>",
  "settings": {"udp": "on", "max_sessions": 128, "max_streams": 128},
  "users": [{"account_name": "phone", "key": "<client credential>"}]
}
```

Replace the placeholders in a private file. Plan and apply against the server Core.

```sh
splicore inbound validate --protocol tsudoku --file server.json
splicore inbound plan --config "$SERVER_CONFIG" --protocol tsudoku --file server.json > server.plan
splicore inbound apply --config "$SERVER_CONFIG" --protocol tsudoku --file server.json --plan server.plan
```

The authenticated creation API uses `POST /api/v1/creation/tsudoku/validate`,
`/plan` and `/apply` with the standard revision and digest contract.
The server accepts 1–16 distinct user credentials per creation. Binding changes
restart the inbound and disconnect its sessions. Statistics count authenticated
payload bytes and logical streams per binding for the running generation.

On the client, save only the raw `uri` string to a private file and import it
through the normal node workflow. Select the generated outbound in a route or
local binding.

```sh
splicore node import-uri --config "$CLIENT_CONFIG" --file client.uri --generate-outbounds > client.plan
splicore node apply --config "$CLIENT_CONFIG" --plan client.plan
```

## Transport and limits

| Mode | TCP payload | UDP payload | Server sockets |
| --- | --- | --- | --- |
| `on` (default) | tsumux over TCP | native UDP with QUIC | TCP and UDP on one port |
| `off` | tsumux over TCP | tsumux datagrams | TCP |
| `force` | QUIC streams | QUIC streams | UDP |

The link importer accepts `sudoku://` and `tsudoku://`. The canonical client
options use `server_key`, `udp_mode`, `conns` (1–16, default 2), `low_entropy`,
`padding_rate` (0–1) and an optional `httpht` URL. The credential kind is
`private_key`. The outer transport is `tcp` for `on` and `off`, `udp` for
`force`. Outer security is `none` because authentication belongs to tsudoku.
The URI carries a private key and requires explicit secret export.

Set server `httpht` to `true` to accept HTTPHT on the same TCP port. A client
with `--httpht http://vpn.example.org:443/path` carries both payload types
inside HTTPHT. HTTPS requires a trusted TLS frontend. HTTPHT with `force`
requires an HTTPS URL and an HTTP/3 frontend that forwards requests to the TCP
origin. There is no native H3 origin listener. HTTP redirects are disabled.
The optional server `fallback` accepts a fixed host and port or HTTP(S) URL.
Failed handshakes otherwise close. Only use a fallback intended for public access.

The UDP message limit is 16 KiB including the SOCKS address. Each association
uses connected, routed sockets for up to 128 destinations. Replies come from
those destinations only. The runtime uses Splicore's quic-go and congestion
control. It does not reproduce the upstream client's exact network fingerprint.
Splicore owns routing, DNS and policy. Embedded PAC rules, standalone dashboards,
reverse exposure, upstream usage files, bandwidth and monthly quota enforcement
are outside this profile. Unsupported link options fail validation.

Linux amd64 qualification checks each transport in both directions against the
[digest-pinned upstream binary](../../scripts/dev/fetch-restoration-references.py).
The peer runs in tests only. The reference client always bypasses loopback
targets, so the fixture maps documentation addresses to local echo servers
inside Core routing and requires authenticated TCP and UDP counters.
