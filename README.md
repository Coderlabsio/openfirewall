# OpenFirewall

An allowlist application firewall that runs as a reverse proxy. It sits between whatever is in
front (the Internet, a CDN, Traefik, nginx, a load balancer) and any HTTP backend, whatever
language it is written in. A request that is not declared never reaches the backend.

It ships as a single static binary and as a small Docker image, with the same CLI and config.

## What it does

| Area | Behaviour |
|---|---|
| Config | `openfirewall.yml` plus `include` globs of site files. `${ENV:NAME}` and `${FILE:path}` are expanded after YAML parsing. Unknown fields are rejected, and every rule violation is reported at once. A JSON Schema comes from `openfirewall schema`. |
| Listeners | TLS (rustls; SNI selects each site's certificate; ALPN h2 and http/1.1; minimum TLS 1.2 or 1.3) or plain HTTP. Plain HTTP on a public address is refused unless `client_ip.trusted_proxies` is set. |
| Client IP | `trusted_proxies` (`preset: cloudflare`, CIDRs). Sources: `cf-connecting-ip`, `true-client-ip`, `x-real-ip`, `x-forwarded-for` and `forwarded`, read from the rightmost untrusted hop. `on_untrusted: use_peer_addr \| reject`. |
| Host router | Exact hosts and one-label wildcards (`*.example.com`) with exclusions. Exact matches win, and a host declared twice is an error. |
| Upstreams | HTTP/1.1 over TCP or a unix socket, round robin, connect/response-header/idle timeouts, `host_header: preserve \| upstream \| <value>`. Path and query are forwarded byte for byte. |
| Headers | Hop-by-hop headers are removed in both directions. Client-sent `X-Forwarded-*`, `Forwarded`, `X-Real-IP` and `X-Request-Id` are replaced. Every response carries `X-Request-Id`. |
| Denials | Empty body. Unknown host `421`. Protocol upgrades (WebSocket) and `CONNECT` `404`, never forwarded. Untrusted peer under `reject` `403`. Upstream down `502`, upstream timeout `504`. |
| Logs | One JSON line per request (`target: access`) with decision, reason and reason class. Query strings, bodies, cookies and credentials are never logged. |
| Reload | On file changes (500 ms debounce) and on `SIGHUP`. A bad config keeps the running one, and in-flight requests finish on the config they started with. `SIGTERM` drains connections for up to 30 s. |

## Usage

```sh
openfirewall check  --config /etc/openfirewall     # file or directory; env OPENFIREWALL_CONFIG
openfirewall run    --config /etc/openfirewall
openfirewall schema --file global|sites > openfirewall.schema.json
```

With Docker, the config is mounted at `/config`:

```sh
docker build -t openfirewall .
docker run --rm -v "$PWD/my-config:/config:ro" -p 8443:8443 openfirewall
```

A minimal config:

```yaml
# openfirewall.yml
version: 1
listeners:
  - name: public
    bind: ["0.0.0.0:443"]
    tls: { min_version: "1.2" }
upstreams:
  app:
    targets: [{ url: "http://app:3000" }]
include: ["sites/*.yml"]
```

```yaml
# sites/api.yml   (paths are relative to this file)
version: 1
sites:
  - name: api
    hosts: ["api.example.com"]
    tls: { cert_file: ../certs/api.pem, key_file: ../certs/api.key }
    upstream: app
```

## Examples

Each example in [`examples/`](examples/) runs with `docker compose` and builds the image from
this repository.

### `todo-api/`: the demo backend

A small JSON API (Python standard library only) with `GET/POST /todos`,
`GET/DELETE /todos/{id}`, `GET /health` and `GET /whoami`. The last one echoes the forwarding
headers the API received, so you can see what OpenFirewall sent. [`openapi.yml`](examples/todo-api/openapi.yml)
is its OpenAPI 3.1 contract.

> **Note:** the OpenAPI route allowlist is not enforced yet. Today the examples show host
> routing, client IP handling, TLS and header rewriting. Once the allowlist lands, this same
> spec will let only its five operations through.

### `behind-proxy/`: an existing proxy in front

```
curl ──► nginx :8080 (edge) ──► OpenFirewall :8080 ──► todo-api (internal network)
```

TLS ends at the edge proxy, which stands in for Traefik, HAProxy or a cloud load balancer.
OpenFirewall trusts only that proxy's address and rejects everyone else. The API sits on an
internal network that only OpenFirewall can reach.

```sh
cd examples/behind-proxy
docker compose up -d --build

curl -X POST http://api.localhost:8080/todos -H 'Content-Type: application/json' -d '{"title":"try openfirewall"}'
curl http://api.localhost:8080/todos
curl http://api.localhost:8080/whoami -H 'X-Forwarded-For: 6.6.6.6'   # spoofed hop is ignored
curl -i -H 'Host: admin.localhost' http://127.0.0.1:8080/               # 421, unknown host

# Skipping the edge proxy is refused (403, reason ip_denied):
docker run --rm --network openfirewall-behind-proxy_front alpine:3 \
  wget -S -O- --header 'Host: api.localhost' http://172.30.0.20:8080/todos

docker compose logs openfirewall      # one JSON line per request
docker compose down
```

### `tls-edge/`: OpenFirewall as the TLS edge

```
curl ──TLS──► OpenFirewall :8443 ──► todo-api   (api.localhost)
                                 └─► nginx site (www.localhost)
```

OpenFirewall terminates TLS and picks each site's certificate by SNI. Both backends sit on an
internal network.

```sh
cd examples/tls-edge
./gen-certs.sh                         # self-signed demo certificates
docker compose up -d --build

curl --cacert openfirewall/certs/api.localhost.pem https://api.localhost:8443/whoami   # h2, X-Forwarded-Proto: https
curl --cacert openfirewall/certs/www.localhost.pem https://www.localhost:8443/
curl -k --resolve admin.localhost:8443:127.0.0.1 https://admin.localhost:8443/          # handshake refused: unknown SNI
curl -i --http1.1 --cacert openfirewall/certs/api.localhost.pem \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' https://api.localhost:8443/todos  # 404, upgrade_not_allowed

docker compose down
```

### `reference/`: annotated configuration

Every config option with comments, split into a main file and a site file. It uses
`${ENV:APP_PORT}`. Check it with:

```sh
APP_PORT=3000 openfirewall check --config examples/reference
```

## Development

Rust stable (pinned in `rust-toolchain.toml`). Coding rules are in [`AGENTS.md`](AGENTS.md).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
```

| Crate | Role |
|---|---|
| `core` | `Decision`, `Reason`, `ReasonClass`, `SiteId`, `HostName` |
| `config` | YAML model, loader, expansion, validation, schema |
| `http` | Pure header logic: XFF/Forwarded parsing, hop-by-hop, forwarding headers, upgrade detection |
| `policy` | `compile(Config) -> Snapshot`: host router, client IP resolver, request admission |
| `telemetry` | Subscriber setup and the access log line |
| `proxy` | Listeners, TLS/SNI, upstream clients, request handling, reload, signals |
| `cli` | The `openfirewall` binary |
| `tests` | Integration tests: real listeners, stub backends, TLS, reload |

## Current limitations

- The OpenAPI allowlist, request validation and configurable deny pages are not implemented yet.
- Wildcards match exactly one label. Regex hosts and `priority` are not supported.
- `cloudflare` is the only trusted-proxy preset.
- Changes to listeners, logging or `max_connections` need a restart; reload logs a warning.
- The watcher covers directories of files known at startup. A first file in a new directory needs `SIGHUP`.
- `idle_timeout` limits HTTP/1.1 waits between requests. HTTP/2 connections only get keep-alive pings.
- No upstream retries or health checks.
