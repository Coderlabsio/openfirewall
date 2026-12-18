# behind-proxy: an existing proxy in front

```
curl ──► nginx :8080 (edge) ──► OpenFirewall :8080 ──► todo-api :8000
         network "front"         "front" + "back"       network "back" (internal)
         172.30.0.10             172.30.0.20
```

This is the most common way to add OpenFirewall to an existing setup. You already have
something in front (Traefik, HAProxy, nginx, a cloud load balancer) that terminates TLS. You
put OpenFirewall between it and the backend, and from then on only the requests declared in
the API's OpenAPI contract reach the backend.

What it shows:

- **Allowlist from OpenAPI.** Only the six operations in
  [`../todo-api/openapi.yml`](../todo-api/openapi.yml), plus `HEAD` for each `GET`, get through.
  Anything else is denied before it reaches the API.
- **Trusting only the proxy in front.** OpenFirewall reads the client address from
  `X-Forwarded-For` only when the request comes from the edge proxy. Any other client that
  reaches port 8080 directly gets `403`.
- **No way around it.** The API is on an `internal` Docker network that only OpenFirewall
  joins, so OpenFirewall is the only path to it.

## Files

| File | What it is | Why it is there |
|---|---|---|
| `compose.yml` | Three services: `edge` (nginx), `openfirewall` and `api` | Builds the topology above. `edge` is the only service with a published port (`127.0.0.1:8080`). Fixed IPs on `front` so the config can trust the edge by address |
| `nginx.conf` | The edge proxy | Stands in for your real proxy. It forwards `Host` and appends the real client to `X-Forwarded-For`, as most proxies do |
| `openfirewall/openfirewall.yml` | Global config: listener, trusted proxy, upstream, deny pages, logs | Settings shared by every site |
| `openfirewall/sites/todo.yml` | The `todo-api` site | Which host it answers, which upstream it uses and which policy applies (`api`, from the OpenAPI spec) |
| `openfirewall/pages/deny.json` | Body template for denied requests | Gives an API client JSON instead of an empty body |
| `../todo-api/` | The demo backend and its contract | Shared by every example. See [`../todo-api/README.md`](../todo-api/README.md) |

## The configuration, piece by piece

### `openfirewall.yml`

```yaml
listeners:
  - name: internal
    bind: ["0.0.0.0:8080"]
    tls: off                        # TLS ends at the edge proxy
```

Plain HTTP, because the edge already terminated TLS. OpenFirewall refuses plain HTTP on a
public address unless `client_ip.trusted_proxies` is set, which it is below.

```yaml
client_ip:
  trusted_proxies:
    - cidr: 172.30.0.10/32          # only the edge proxy
  sources: [x-forwarded-for]
  on_untrusted: reject              # anything else that reaches port 8080 gets 403
```

This is the core of the setup:

- `trusted_proxies` lists who may set the client address. Here that is the edge's fixed IP
  and nothing else.
- `sources` says where to read the client address. `X-Forwarded-For` is read from the right:
  the client is the rightmost hop not in `trusted_proxies`. A client that sends its own
  `X-Forwarded-For: 6.6.6.6` only adds a hop on the left, so the spoofed value is ignored.
- `on_untrusted: reject` refuses connections from any other peer (`ip_denied`, class
  `forbidden`). The other option, `use_peer_addr`, would accept them and use the TCP address.

```yaml
upstreams:
  todo:
    targets:
      - url: http://api:8000
    timeouts: { connect: 2s, response_headers: 30s }
```

The backend, under a name that sites refer to (`upstream: todo`).

```yaml
responses:
  templates:
    json: { file: pages/deny.json, content_type: application/json }
  by_class:
    forbidden: { status: 403 }
```

By default every denial is an empty `404`, whatever the reason, so a scanner cannot tell an
undeclared path from a forbidden one. This file declares a JSON template that sites can use,
and makes requests that skip the proxy a visible `403`.

```yaml
logging:
  format: json
  decisions: all
```

One JSON line per request, allowed or denied, with the reason.

### `sites/todo.yml`

```yaml
sites:
  - name: todo-api
    hosts: ["api.localhost"]
    upstream: todo
    policy:
      type: api
      openapi: { spec: ../../../todo-api/openapi.yml }
```

- `hosts`: the `Host` values this site answers. Any other host gets `421`.
- `policy.type: api`: the allowlist is the set of operations in the spec. Each request is
  also validated against its operation: path, query and header parameters, and the JSON body
  against its schema.
- `spec` is relative to this file. In the container that resolves to
  `/todo-api/openapi.yml`, which `compose.yml` mounts there.

```yaml
    responses:
      deny: { status: 404, template: json }
      by_class:
        invalid_request: { status: 400, template: json, expose_reason: true }
        too_large: { status: 413, template: json }
        rate_limited: { status: 429, template: json }
```

This site answers denials in JSON. An undeclared path or method stays a `404`. A declared
operation called with bad input gets a `400`, which tells a legitimate client to fix the
request. `expose_reason` lets a template include `{{reason}}`. This example's `deny.json`
does not, so the reason appears only in the access log (see `api-hardening/` for a template
that shows it).

## Run it

```sh
cd examples/behind-proxy
docker compose up -d --build
```

The first build compiles OpenFirewall, which takes a few minutes. `*.localhost` resolves to
`127.0.0.1` on most systems. If it does not on yours, use `-H 'Host: api.localhost'
http://127.0.0.1:8080/...`.

## Try it

Declared in the spec, so they reach the API:

```sh
curl -X POST http://api.localhost:8080/todos \
  -H 'Content-Type: application/json' -d '{"title":"try openfirewall"}'     # 201
curl http://api.localhost:8080/todos                                         # 200, the list
curl http://api.localhost:8080/whoami -H 'X-Forwarded-For: 6.6.6.6'
```

`/whoami` echoes the headers the API received. `X-Forwarded-For` and `X-Real-IP` hold your
real address (`172.30.0.1`, the Docker gateway), not `6.6.6.6`. `X-Request-Id` is set by
OpenFirewall and is also in the response and the access log.

Denied, and the API never sees them:

| Command | Status | Reason (in the log) |
|---|---|---|
| `curl -i http://api.localhost:8080/admin` | 404 | `path_not_declared` |
| `curl -i -X PUT http://api.localhost:8080/todos` | 404 | `method_not_allowed` |
| `curl -i http://api.localhost:8080/todos/abc` | 400 | `param_invalid`: `id` must be an integer |
| `curl -i -H 'Content-Type: application/json' -d '{"title":"x","admin":true}' http://api.localhost:8080/todos` | 400 | `body_schema_invalid`: `admin` is not in the schema |
| `curl -i --path-as-is http://api.localhost:8080/todos/../admin` | 400 | `normalization_failed`: `..` segments are refused, never rewritten |
| `curl -i -H 'Host: admin.localhost' http://127.0.0.1:8080/` | 421 | unknown host |

Going around the edge proxy (a container on the `front` network calling OpenFirewall
directly):

```sh
docker run --rm --network openfirewall-behind-proxy_front alpine:3 \
  wget -S -O- --header 'Host: api.localhost' http://172.30.0.20:8080/todos
# HTTP/1.1 403 Forbidden   (reason ip_denied)
```

The `Server` header you see in responses comes from the edge nginx. OpenFirewall strips the
API's own `Server` and `X-Powered-By`.

## Read the decisions

```sh
docker compose logs -f openfirewall
```

Each line holds `decision` (`allow` or `deny`), `reason`, `reason_class`, `client_ip` (the
real client), `peer_ip` (the edge), and `operation_id` for allowed requests. Query strings,
bodies, cookies and credentials are never logged.

## Inspect the config without sending traffic

The same image has `check`, `routes` and `test`. Mount the same two paths as `compose.yml`:

```sh
of() {
  docker run --rm -v "$PWD/openfirewall:/config:ro" \
    -v "$PWD/../todo-api/openapi.yml:/todo-api/openapi.yml:ro" openfirewall:local "$@"
}

of check                                   # validates the config, lists warnings
of routes                                  # what each site lets through
of test --peer 172.30.0.10 -H 'Host: api.localhost' PUT /todos
of test --peer 172.30.0.10 -H 'Host: api.localhost' \
  -H 'Content-Type: application/json' -d '{"title":"x","admin":true}' POST /todos
of test --peer 172.30.0.99 -H 'Host: api.localhost' GET /todos   # not the edge: 403
```

`--peer` sets the address the request comes from. Use `172.30.0.10` to pretend the request
came through the edge.

## Clean up

```sh
docker compose down
```

## Using this in your own setup

1. Replace `172.30.0.10/32` with the address or range of your proxy. For Cloudflare, use
   `- preset: cloudflare` and add `cf-connecting-ip` to `sources`.
2. Point `upstreams.todo.targets` at your backend and `spec` at your OpenAPI file.
3. Set `mode: monitor` on the site first. Undeclared requests are then forwarded and logged
   as `would_deny`, so you can fix the spec before switching to `enforce`.
4. Make sure the backend is reachable only from OpenFirewall (a private network, a security
   group or a firewall rule). Otherwise a client can skip it.
