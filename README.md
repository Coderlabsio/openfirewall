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
| Host router | Exact hosts and one-label wildcards (`*.example.com`) with exclusions. Exact matches win, and a host declared twice is an error. On TLS, a `Host` that belongs to another site than the SNI gets `421`. |
| Allowlist | Each site has a `policy`. `api`: the operations (paths and methods) of an OpenAPI 3.0/3.1 document, with local and relative `$ref`s (never remote), `servers` prefixes and implicit `HEAD`. `static`: `GET`/`HEAD` of allowed file extensions under asset prefixes, directory indexes, no query by default. `spa`: like `static`, plus any extensionless path. `rules`: hand-written `match: { path \| path_prefix, methods }` with `allow`/`deny`. Rules are checked first in every type; the first match wins. Dotfiles (`.env`, `.git/`) are never served by `static`/`spa`, except `/.well-known/`. |
| API validation | On `api` sites, each request is checked against its operation. Parameters (path, query, header, cookie) are decoded by their `style`/`explode` and validated by their schema. Repeated non-array parameters and object keys (parameter pollution), repeated cookies and more than 256 cookies are refused. Undeclared query parameters are refused, allowed or stripped (`unknown_query_params`). Bodies: the media type must be declared (exact, `type/*`, `*/*`). JSON (strict: duplicate keys refused) and `application/x-www-form-urlencoded` are validated against their schema, OpenAPI 3.0 dialect (`nullable`) included. `multipart/form-data` is parsed while streaming: part headers, file names, `encoding.contentType` and simple fields are checked. Declared security is checked for presence (`apiKey`, `http` bearer/basic, `oauth2`/`openIdConnect` bearer). Schema `$ref`s are bundled locally and regexes run in linear time. |
| Limits | `limits.body_bytes` and `request_timeout` globally, per site, per rule (a rule with no `action` only sets limits) and per operation (`x-openfirewall: { limits, rate_limit, mode, buffer }`). A `Content-Length` over the limit is refused before any byte is read. `request_timeout` bounds the whole exchange. Without it, `timeouts.response_headers` counts from the end of the body and also bounds each pause in the body. A body is checked while streaming, and the upstream request is aborted on the first violation. A JSON body is checked whole before anything is forwarded. `buffer: full` does the same for any body. |
| Rate limits | GCRA per key (`client_ip`, `header:<name>` or both), `rate: 10/s \| 30/min \| 1000/h`, `burst`. IPv6 clients are limited per /64. Under a flood of new keys, the keys nearest to a full bucket are forgotten first, never the busiest. Set on rules or operations. Answers `429` with `Retry-After`. Counters live in memory and reset on reload. |
| Presets | `presets: [laravel, rails, symfony, django, express, spring, aspnet, fastapi, php]` deny known debug and admin paths (`/telescope`, `/_profiler`, `/actuator`, `/__debug__`, `*.php`, backup files…), also behind `;params`. They also deny method overrides in headers, in the query (an unparsable query is refused) and as a form or multipart field, unless the path or field is declared. |
| Normalization | The path is checked, never rewritten, so what was validated is byte for byte what is forwarded. Refused: `.`/`..` segments (also encoded, also `..;`), `//`, encoded `/` `\` NUL and control characters, double encoding, invalid UTF-8, targets over `limits.uri_bytes`. |
| Anti-smuggling | `Content-Length` with `Transfer-Encoding`, repeated or listed `Content-Length`, any transfer coding but a single `chunked`, repeated `Host`, `Host` ≠ `:authority`: `400` and the connection closes. HTTP/1.1 requests with `Transfer-Encoding` always close the connection after the response. |
| Modes | `enforce` or `monitor`, globally (`defaults.mode`) or per site. In `monitor`, undeclared requests are forwarded and logged as `would_deny`. Protocol checks (smuggling, upgrades, unknown host, untrusted peer) always enforce. |
| Upstreams | HTTP/1.1 or HTTP/2 (`protocol: http2`: h2c, or ALPN over TLS), over TCP, TLS (`https://` targets, verified against the system store or `tls.ca_file`, with `server_name`; `verify: false` is warned about) or a unix socket. Round robin or `first_healthy`. Active health checks (`health_check: { path, interval, timeout, unhealthy_after, healthy_after }`) take failing targets out until they recover. When every target is down, all are tried. Connect, response-header and idle timeouts. `host_header: preserve \| upstream \| <value>`. Path and query are forwarded byte for byte, except stripped query parameters. |
| Headers | Hop-by-hop headers are removed in both directions. Client-sent `X-Forwarded-*`, `Forwarded`, `X-Real-IP` and `X-Request-Id` are replaced. Every response carries `X-Request-Id`. `defaults.response_headers` and each site's `response_headers` strip and add response headers. By default they strip `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` and `X-Runtime`. |
| Denials | `404` with an empty body by default, whatever the reason, so the response is not an oracle. Configurable globally and per site, per reason class (`not_declared`, `invalid_request`, `too_large`, `unauthorized`, `forbidden`, `rate_limited`): status, headers and a body template with `{{status}}`, `{{status_text}}`, `{{request_id}}`, `{{host}}`, `{{timestamp}}` and, only with `expose_reason: true`, `{{reason}}`/`{{reason_class}}`. Values are escaped for HTML or JSON. Fixed: unknown host `421`, smuggling `400`, upstream down `502`, timeout `504`. Protocol upgrades (WebSocket) and `CONNECT` are never forwarded. |
| Logs | One JSON line per request (`target: access`) with decision (`allow`, `would_deny`, `deny`), reason, reason class, mode, and the matching `operation_id`/`path_template` or `rule`. Query strings, bodies, cookies and credentials are never logged. |
| Reload | On changes to config files, certificates, specs (and their `$ref`s) and templates (500 ms debounce), and on `SIGHUP`. A bad config keeps the running one, and in-flight requests finish on the config they started with. `SIGTERM` drains connections for up to 30 s. |

## Usage

```sh
openfirewall check  --config /etc/openfirewall     # file or directory; env OPENFIREWALL_CONFIG
openfirewall run    --config /etc/openfirewall
openfirewall routes --config /etc/openfirewall [--site api]   # what each site lets through
openfirewall test   --config /etc/openfirewall GET https://api.example.com/users/1?x=y
openfirewall test   --config /etc/openfirewall --site api -H 'Accept: application/json' DELETE /users/1
openfirewall test   --config /etc/openfirewall --site api -H 'Content-Type: application/json' \
                    -d '{"name":"x"}' POST /users      # or --data-file body.json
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
    policy:
      type: api
      openapi: { spec: ../specs/api.openapi.yml }
```

`openfirewall test` shows the decision, the reason, the matching operation or rule, and the
exact response a denied request would get:

```
$ openfirewall test --config examples/behind-proxy/openfirewall --peer 172.30.0.10 -H 'Host: api.localhost' PUT /todos
site       todo-api (api, enforce)
client     172.30.0.10
decision   deny
reason     method_not_allowed (not_declared)
response   404 Not Found
           content-type: application/json
           x-request-id: test

{"error": "Not Found", "request_id": "test"}
```

## Examples

Each example in [`examples/`](examples/) runs with `docker compose` and builds the image from
this repository.

### `todo-api/`: the demo backend

A small JSON API (Python standard library only) with `GET/POST /todos`,
`GET/DELETE /todos/{id}`, `GET /health` and `GET /whoami`. The last one echoes the forwarding
headers the API received, so you can see what OpenFirewall sent. [`openapi.yml`](examples/todo-api/openapi.yml)
is its OpenAPI 3.1 contract.

The examples mount this spec into OpenFirewall, so only its six operations (and `HEAD` for
each `GET`) reach the API, with parameters and bodies as the spec declares them. `createTodo`
carries `x-openfirewall` limits (4 KiB body, 30 requests a minute per client). Everything else
is denied without touching the backend. Each response says which replica answered
(`X-Replica`, from `REPLICA`) and sends `X-Powered-By`, which OpenFirewall strips.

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
curl -i http://api.localhost:8080/admin                                 # 404 + JSON page, path_not_declared
curl -i -X PUT http://api.localhost:8080/todos                          # 404 too, method_not_allowed
curl -i --path-as-is http://api.localhost:8080/todos/../admin           # 404, normalization_failed
curl -i -H 'Host: admin.localhost' http://127.0.0.1:8080/               # 421, unknown host

# Skipping the edge proxy is refused (403, reason ip_denied, set by responses.by_class.forbidden):
docker run --rm --network openfirewall-behind-proxy_front alpine:3 \
  wget -S -O- --header 'Host: api.localhost' http://172.30.0.20:8080/todos

docker compose logs openfirewall      # one JSON line per request
docker compose down
```

### `api-hardening/`: validation, rate limits and failover

```
curl ──► nginx :8080 (edge) ──► OpenFirewall ──► todo-api replica 1 (first_healthy)
                                             └──► todo-api replica 2 (when replica 1 fails its health check)
```

The todo API spec enforced down to the body. OpenFirewall trusts only the edge proxy and keys the
rate limit on the client address it appended, so a spoofed `X-Forwarded-For` cannot open a fresh
bucket. Deny pages show the reason here
(`expose_reason: true`) so you can see each check; keep that off in production.

```sh
cd examples/api-hardening
docker compose up -d --build

H='Host: api.localhost'; J='Content-Type: application/json'
curl -i -H "$H" -H "$J" -d '{"title":"milk"}' localhost:8080/todos                # 201, no Server/X-Powered-By
curl -H "$H" -H "$J" -d '{"title":"milk","admin":true}' localhost:8080/todos       # 400 body_schema_invalid
curl -H "$H" localhost:8080/todos/abc                                                # 400 param_invalid
curl -H "$H" 'localhost:8080/todos?debug=1'                                          # 400 param_unknown
curl -i -H "$H" localhost:8080/docs                                                  # 404, fastapi preset
for i in $(seq 12); do curl -s -o /dev/null -w '%{http_code} ' -H "$H" -H "$J" -d '{"title":"x"}' localhost:8080/todos; done
                                                    # 201 ×10 (burst), then 429 with Retry-After
                                                    # (also with a different X-Forwarded-For each time)

docker compose stop api-1                           # after ~4 s the health check takes it out
curl -si -H "$H" localhost:8080/health | grep -i x-replica   # api-2
docker compose start api-1                          # back to api-1 after two passing checks
docker compose down
```

### `tls-edge/`: OpenFirewall as the TLS edge

```
curl ──TLS──► OpenFirewall :8443 ──► todo-api   (api.localhost)
                                 └─► nginx site (www.localhost)
```

OpenFirewall terminates TLS and picks each site's certificate by SNI. Both backends sit on an
internal network. The API is an `api` site in `enforce`; the website is a `static` site in
`monitor`, the recommended way to start: nothing is blocked yet, and the access log shows
what `enforce` would deny.

```sh
cd examples/tls-edge
./gen-certs.sh                         # self-signed demo certificates
docker compose up -d --build

curl --cacert openfirewall/certs/api.localhost.pem https://api.localhost:8443/whoami   # h2, X-Forwarded-Proto: https
curl --cacert openfirewall/certs/www.localhost.pem https://www.localhost:8443/
curl --cacert openfirewall/certs/www.localhost.pem https://www.localhost:8443/.git/config  # monitor: forwarded, logged would_deny
curl -k --resolve admin.localhost:8443:127.0.0.1 https://admin.localhost:8443/          # handshake refused: unknown SNI
curl -i --http1.1 --cacert openfirewall/certs/api.localhost.pem \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' https://api.localhost:8443/todos  # 404, upgrade_not_allowed

docker compose down
```

### `reference/`: annotated configuration

Every config option with comments: a main file with deny pages, and a site file with one
site of each type (`api` with a spec, `spa` in monitor mode, `rules`). It uses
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
| `core` | `Decision`, `Reason`, `ReasonClass`, `Mode`, `SiteId`, `HostName` |
| `config` | YAML model, loader, expansion, validation, schema |
| `http` | Pure request logic: path normalization, framing and authority checks, XFF/Forwarded parsing, hop-by-hop, forwarding headers, upgrade detection |
| `openapi` | OpenAPI 3.0/3.1 loading with `$ref`s, path templates, route tree |
| `responses` | Deny responses per site and class, logic-free templates with escaping |
| `policy` | `compile(Config) -> Snapshot`: host router, client IP resolver, rules, site profiles, `evaluate` |
| `telemetry` | Subscriber setup and the access log line |
| `proxy` | Listeners, TLS/SNI, upstream clients, request handling, reload, signals |
| `cli` | The `openfirewall` binary |
| `tests` | Integration tests: real listeners, stub backends, TLS, reload |

## Current limitations

- Security is checked for presence only: credentials are not verified (no JWT or API key
  lookup). `mutualTLS` schemes are not checked. Operation-level `servers` and OpenAPI 3.2 are not
  supported. XML and other bodies are checked for media type and size only.
- Rate limit counters are per process and reset on reload. Requests without the header of a
  `header:` key share one bucket.
- Deny templates have no `auto` (choice by `Accept`) and no `mimic_upstream`; upstream error
  pages are fixed.
- Normalization has no options: encoded slashes and `;` dot segments are always refused.
- Wildcards match exactly one label. Regex hosts and `priority` are not supported.
- `cloudflare` is the only trusted-proxy preset.
- Changes to listeners, logging or `max_connections` need a restart; reload logs a warning.
- The watcher covers directories of files known at startup. A first file in a new directory needs `SIGHUP`.
- `idle_timeout` limits HTTP/1.1 waits between requests. HTTP/2 connections only get keep-alive pings.
- No upstream retries. Health checks are active only (no passive ejection).
