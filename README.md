# OpenFirewall (Rust workspace)

Allowlist application firewall that runs as a reverse proxy. See the technical plan (`docs/PLAN.md` in the planning workspace) for the
design and `AGENTS.md` for coding rules.

**Status: phase 0 (foundation).** Requests are routed by host and forwarded; the allowlist
(OpenAPI, site types, normalization, configurable deny pages) arrives in phase 1.

## What phase 0 does

| Area | Behaviour |
|---|---|
| Config | `openfirewall.yml` + `include` globs, `version: 1`, `${ENV:NAME}` / `${FILE:path}` expanded after YAML parsing, unknown fields rejected, all rule violations reported at once, JSON Schema (`openfirewall schema`). |
| Listeners | TLS (rustls, SNI picks the site certificate, ALPN h2/http1.1, min TLS 1.2/1.3) or plain HTTP. Plain HTTP on a public address is refused unless `client_ip.trusted_proxies` is set. |
| Client IP | `trusted_proxies` (`preset: cloudflare`, CIDRs), sources `cf-connecting-ip`, `true-client-ip`, `x-real-ip`, `x-forwarded-for`, `forwarded` (rightmost untrusted hop), `on_untrusted: use_peer_addr \| reject`. |
| Host router | Exact hosts and one-label wildcards with exclusions; exact wins; duplicates are errors. |
| Upstreams | HTTP/1.1 over TCP or unix socket, round robin, connect/response-header/idle timeouts, `host_header: preserve \| upstream \| <value>`. Path and query forwarded byte for byte. |
| Headers | Hop-by-hop removed both ways; client `X-Forwarded-*`, `Forwarded`, `X-Real-IP`, `X-Request-Id` replaced; `X-Request-Id` on every response. |
| Denials | Empty body. Unknown host `421`, upgrade/`CONNECT` `404` (never forwarded), untrusted peer under `reject` `403`, upstream down `502`, timeout `504`. |
| Logs | One JSON line per request (`target: access`) with reason and reason class; no query strings, bodies, cookies or credentials. |
| Reload | File watch (500 ms debounce) and `SIGHUP`; a bad config keeps the running one. In-flight requests finish on their snapshot. `SIGTERM` drains for up to 30 s. |

## Use

```sh
openfirewall check  --config /etc/openfirewall     # or a file path; env OPENFIREWALL_CONFIG
openfirewall run    --config /etc/openfirewall
openfirewall schema --file global|sites > openfirewall.schema.json
```

Docker (same CLI; config mounted at `/config`):

```sh
docker build -t openfirewall .
docker run -v "$PWD/examples/config:/config:ro" -e APP_PORT=3000 -p 8080:8080 openfirewall
```

`examples/config/` is a working topology C setup (`APP_PORT=3000 openfirewall check --config examples/config`).

## Develop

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
| `policy` | `compile(Config) -> Snapshot`; host router, client IP resolver, request admission |
| `telemetry` | Subscriber setup, access log line |
| `proxy` | Listeners, TLS/SNI, upstream clients, request handling, reload, signals |
| `cli` | `openfirewall` binary |
| `tests` | Integration tests: real listener, stub backends, TLS, reload |

## Known limits of this phase

- Certificate paths are relative to the file that declares the site.
- Wildcards match exactly one label; regex hosts and `priority` are not implemented yet.
- Only the `cloudflare` trusted-proxy preset ships so far.
- Listener, logging and `max_connections` changes need a restart (reload logs a warning).
- The watcher covers directories of files known at startup; a first file in a new directory needs `SIGHUP`.
- `idle_timeout` bounds HTTP/1.1 waits between requests; HTTP/2 connections only get keep-alive pings.
- No upstream retries or health checks (phase 2); no fuzz targets yet.
