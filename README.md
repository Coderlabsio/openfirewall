# OpenFirewall

An allowlist application firewall that runs as a reverse proxy. It sits between whatever is in
front (the Internet, a CDN, Traefik, nginx, a load balancer) and any HTTP backend, whatever
language it is written in. A request that is not declared never reaches the backend.

It ships as a single static binary and as a small Docker image, with the same CLI and config.

## What it does

| Area | Behaviour |
|---|---|
| Config | `openfirewall.yml` plus `include` globs of site files. `${ENV:NAME}` and `${FILE:path}` are expanded after YAML parsing. Unknown fields are rejected, and every rule violation is reported at once. A JSON Schema comes from `openfirewall schema`. |
| Listeners | TLS (rustls; SNI selects each site's certificate; ALPN h2 and http/1.1; minimum TLS 1.2 or 1.3) or plain HTTP. Plain HTTP on a public address is refused unless `client_ip.trusted_proxies` is set. Client certificates (mTLS): `tls.client_auth: { mode: optional \| required, ca_file }`, e.g. a CDN's authenticated origin pulls. `proxy_protocol: true` reads a PROXY protocol v1/v2 header from a load balancer in `trusted_proxies` (others are disconnected); its source address is the client. A header without a client address (v1 `UNKNOWN`, v2 `AF_UNSPEC` or `AF_UNIX`) or with an undefined family closes the connection; v2 `LOCAL` (the balancer's own health checks) uses the balancer's address. On these connections the client's `X-Forwarded-*`, `Forwarded`, `CF-Connecting-IP` and `True-Client-IP` are not trusted: `X-Forwarded-Proto` is the listener's own scheme, so a balancer that ends TLS in front of a plain listener sends `http` (TLVs such as `PP2_TYPE_SSL` are not read). |
| Certificates | Reloaded when their files change. `certificates.expiry_warning` (default `14d`) logs certificates near expiry at load, on reload and every 6 hours, and the expiry is a metric. |
| Client IP | `trusted_proxies` (`preset: cloudflare`, CIDRs). Sources: `cf-connecting-ip`, `true-client-ip`, `x-real-ip`, `x-forwarded-for` and `forwarded`, read from the rightmost untrusted hop. `on_untrusted: use_peer_addr \| reject`. |
| Host router | Exact hosts and one-label wildcards (`*.example.com`) with exclusions. Exact matches win, and a host declared twice is an error. On TLS, a `Host` that belongs to another site than the SNI gets `421`. |
| Allowlist | Each site has a `policy`. `api`: the operations (paths and methods) of an OpenAPI 3.0/3.1 document, with local and relative `$ref`s (never remote), `servers` prefixes and implicit `HEAD`. `static`: `GET`/`HEAD` of allowed file extensions under asset prefixes, directory indexes, no query by default. `spa`: like `static`, plus any extensionless path. `rules`: hand-written `match: { path \| path_prefix, methods }` with `allow`/`deny`. `web`: a server-rendered app's pages and forms, `routes` with path templates (`/products/{slug}`), linear-time regexes per parameter, methods and the body each accepts (`content_types`, `max`), plus an optional OpenAPI part mounted under a prefix. `cms` with `preset: wordpress`: pages pass; `xmlrpc.php`, `wp-config.php`, `readme.html`, PHP under `uploads/` and `wp-includes/` (also with a `PATH_INFO` suffix, `/xmlrpc.php/x`), `author` enumeration outside the admin, the REST API and the comment/`admin-ajax`/`admin-post` forms, and the REST index are refused; REST namespaces are allowlisted, writes and `/wp/v2/users` need credentials (`_method`, `X-HTTP-Method-Override`, `/index.php/wp-json` and `rest_route` in a form body are covered); the admin area takes `allow_ips` and a rate limit. Parameter and form field names are compared as PHP registers them (`rest.route`, `rest_route[]` and `name='rest_route'` are `rest_route`). Credentials are checked for presence only (an `Authorization` header or a `wordpress_logged_in_*` cookie): WordPress verifies them, so a forged one reaches WordPress but not its data. `passthrough`: everything passes after the gates, for internal tools. Rules are checked first in every type; the first match wins. Dotfiles (`.env`, `.git/`) are never served by `static`/`spa`/`cms`, except `/.well-known/`. |
| Gates | `pre_rules` on any site run before everything else, in every mode: `action: deny` by client range (`client_ip_in`, `client_ip_not_in`), path and method (paths compare without case, without `;params` and up to a `.php` script, so `/WP-LOGIN.PHP/x;y` matches `/wp-login.php`); `require_header: { name, equals }` (compared in constant time; `${FILE:…}` for the secret; `strip_after_check` keeps it from the upstream); `require_client_cert: true`. A `passthrough` site without a gate covering every path is refused. |
| Maintenance | `maintenance: { enabled, allow_ips, retry_after }` per site: everyone else gets `503` with `Retry-After` (or the `maintenance` response class). Flip it and save; the reload applies it. |
| API validation | On `api` sites, each request is checked against its operation. Parameters (path, query, header, cookie) are decoded by their `style`/`explode` and validated by their schema. Repeated non-array parameters and object keys (parameter pollution), repeated cookies and more than 256 cookies are refused. Undeclared query parameters are refused, allowed or stripped (`unknown_query_params`). Bodies: the media type must be declared (exact, `type/*`, `*/*`). JSON (strict: duplicate keys refused) and `application/x-www-form-urlencoded` are validated against their schema, OpenAPI 3.0 dialect (`nullable`) included. `multipart/form-data` is parsed while streaming: part headers, file names, `encoding.contentType` and simple fields are checked. Declared security is checked for presence (`apiKey`, `http` bearer/basic, `oauth2`/`openIdConnect` bearer). Schema `$ref`s are bundled locally and regexes run in linear time. |
| Limits | `limits.body_bytes` and `request_timeout` globally, per site, per rule (a rule with no `action` only sets limits) and per operation (`x-openfirewall: { limits, rate_limit, mode, buffer }`). A `Content-Length` over the limit is refused before any byte is read. `request_timeout` bounds the whole exchange. Without it, `timeouts.response_headers` counts from the end of the body and also bounds each pause in the body. A body is checked while streaming, and the upstream request is aborted on the first violation. A JSON body is checked whole before anything is forwarded. `buffer: full` does the same for any body. |
| Rate limits | GCRA per key (`client_ip`, `header:<name>` or both), `rate: 10/s \| 30/min \| 1000/h`, `burst`. IPv6 clients are limited per /64. Under a flood of new keys, the keys nearest to a full bucket are forgotten first, never the busiest. Set on rules or operations. Answers `429` with `Retry-After`. Counters live in memory and reset on reload. |
| Presets | `presets: [laravel, rails, symfony, django, express, spring, aspnet, fastapi, php]` deny known debug and admin paths (`/telescope`, `/_profiler`, `/actuator`, `/__debug__`, `*.php`, backup files…), also behind `;params`. They also deny method overrides in headers, in the query (an unparsable query is refused) and as a form or multipart field, unless the path or field is declared. |
| Normalization | The path is checked, never rewritten, so what was validated is byte for byte what is forwarded. Refused: `.`/`..` segments (also encoded, also `..;`), `//`, encoded `/` `\` NUL and control characters, double encoding, invalid UTF-8, targets over `limits.uri_bytes`. |
| Anti-smuggling | `Content-Length` with `Transfer-Encoding`, repeated or listed `Content-Length`, any transfer coding but a single `chunked`, repeated `Host`, `Host` ≠ `:authority`: `400` and the connection closes. HTTP/1.1 requests with `Transfer-Encoding` always close the connection after the response. |
| Modes | `enforce` or `monitor`, globally (`defaults.mode`) or per site. In `monitor`, undeclared requests are forwarded and logged as `would_deny`. Protocol checks (smuggling, upgrades, unknown host, untrusted peer) always enforce. |
| Upstreams | HTTP/1.1 or HTTP/2 (`protocol: http2`: h2c, or ALPN over TLS), over TCP, TLS (`https://` targets, verified against the system store or `tls.ca_file`, with `server_name`; `verify: false` is warned about) or a unix socket. Round robin or `first_healthy`. Active health checks (`health_check: { path, interval, timeout, unhealthy_after, healthy_after }`) take failing targets out until they recover. When every target is down, all are tried. Connect, response-header and idle timeouts. Responses stream without buffering (server-sent events included): `timeouts.response_idle` (60 s) and `timeouts.event_stream_idle` (5 min, for `text/event-stream`) cut a body that stalls. `Expect: 100-continue` is answered only once the head passes; a denied request gets its answer without sending the body, and `Expect` is not forwarded. `host_header: preserve \| upstream \| <value>`. Path and query are forwarded byte for byte, except stripped query parameters. |
| Headers | Hop-by-hop headers are removed in both directions. Client-sent `X-Forwarded-*`, `Forwarded`, `X-Real-IP` and `X-Request-Id` are replaced. Every response carries `X-Request-Id`. `defaults.response_headers` and each site's `response_headers` strip and add response headers. By default they strip `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator` and `X-Runtime`. |
| Denials | `404` with an empty body by default, whatever the reason, so the response is not an oracle. Configurable globally and per site, per reason class (`not_declared`, `invalid_request`, `too_large`, `unauthorized`, `forbidden`, `rate_limited`, `upstream_error`, `maintenance`): status, headers and a body template with `{{status}}`, `{{status_text}}`, `{{request_id}}`, `{{host}}`, `{{timestamp}}` and, only with `expose_reason: true`, `{{reason}}`/`{{reason_class}}`. Values are escaped for HTML or JSON. `upstream_error` (default empty `502`/`504`) and `maintenance` (default `503`) change only with a `by_class` entry, never with the catch-all `deny`. Fixed: unknown host `421`, smuggling `400`. Protocol upgrades (WebSocket) and `CONNECT` are never forwarded. |
| Metrics | `admin: { bind }` serves `/metrics` (Prometheus: requests by site, decision and reason; request duration histogram; upstream answers and failures; target health; certificate expiry; open connections; reloads), `/health` and `/ready`. |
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
openfirewall init ./my-config --type api|spa|static|web|wordpress|passthrough \
                  --host app.example.com --upstream http://127.0.0.1:3000 [--openapi api.yml]
```

`init` writes a starter configuration (it never overwrites) in `monitor` mode, with the admin
endpoint on `127.0.0.1:9900`, and checks that it loads.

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

Each example in [`examples/`](examples/) runs with `docker compose`, builds the image from this
repository and has its own README explaining every file and option, with commands to try.

| Example | What it shows |
|---|---|
| [`behind-proxy/`](examples/behind-proxy/) | An existing proxy (nginx) in front: trust only that proxy, `api` policy from OpenAPI, backend on an internal network |
| [`api-hardening/`](examples/api-hardening/) | Parameter and body validation, per-operation limits, rate limits, a framework preset, header rewriting, health-checked failover |
| [`tls-edge/`](examples/tls-edge/) | OpenFirewall terminating TLS with one certificate per site (SNI), an `api` site and a `static` site in `monitor` mode |
| [`wordpress/`](examples/wordpress/) | A real WordPress behind the `cms` policy: admin by IP, REST allowlist, maintenance mode, metrics |
| [`reference/`](examples/reference/) | An annotated config with nearly every option and one site of each policy type |
| [`todo-api/`](examples/todo-api/) | The demo backend and its OpenAPI contract, used by the first three |

```sh
cd examples/behind-proxy
docker compose up -d --build
curl http://api.localhost:8080/todos          # declared: reaches the API
curl -i http://api.localhost:8080/admin       # not declared: 404, never reaches the API
docker compose logs openfirewall              # one JSON line per request
docker compose down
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
| `http` | Pure request logic: path normalization, framing and authority checks, XFF/Forwarded parsing, PROXY protocol headers, hop-by-hop, forwarding headers, query/cookie/media type/multipart parsing, upgrade detection |
| `openapi` | OpenAPI 3.0/3.1 loading with `$ref`s, path templates, route tree |
| `responses` | Deny responses per site and class, logic-free templates with escaping |
| `policy` | `compile(Config) -> Snapshot`: host router, client IP resolver, gates, rules, site profiles (`api`, `static`, `spa`, `web`, `cms`, `passthrough`), rate limits, presets, `evaluate` |
| `telemetry` | Subscriber setup and the access log line |
| `proxy` | Listeners, TLS/SNI/mTLS, PROXY protocol, upstream clients, request handling, metrics and admin endpoint, reload, signals |
| `cli` | The `openfirewall` binary |
| `tests` | Integration tests: real listeners, stub backends, TLS, reload |

## Current limitations

- Security is checked for presence only: credentials are not verified (no JWT or API key
  lookup). `mutualTLS` schemes are not checked. Operation-level `servers` and OpenAPI 3.2 are not
  supported. XML and other bodies are checked for media type and size only.
- Rate limit counters are per process and reset on reload. Requests without the header of a
  `header:` key share one bucket.
- Deny templates have no `auto` (choice by `Accept`) and no `mimic_upstream`.
- `cms` knows WordPress only. Plugins that call their own PHP files under `wp-content/plugins/`
  directly are allowed; `admin-ajax.php` and `admin-post.php` stay public, as WordPress needs.
- Client CA files (`client_auth.ca_file`) and `proxy_protocol` are read at startup.
- Normalization has no options: encoded slashes and `;` dot segments are always refused.
- Wildcards match exactly one label. Regex hosts and `priority` are not supported.
- `cloudflare` is the only trusted-proxy preset.
- Changes to listeners, logging, `admin` or `max_connections` need a restart; reload logs a warning.
- `/metrics` has no authentication: bind `admin` to a loopback or internal address (`check` warns otherwise).
- The watcher covers directories of files known at startup. A first file in a new directory needs `SIGHUP`.
- `idle_timeout` limits HTTP/1.1 waits between requests. HTTP/2 connections only get keep-alive pings.
- No upstream retries. Health checks are active only (no passive ejection).
