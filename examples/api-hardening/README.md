# api-hardening: validation, rate limits and failover

```
curl ──► nginx :8080 (edge) ──► OpenFirewall ──► api-1 (used while it is healthy)
         172.31.0.10            172.31.0.20  └─► api-2 (when api-1 fails its health check)
```

It starts from [`behind-proxy/`](../behind-proxy/) and adds the options you would turn on for
an API in production:

- **Strict request validation.** Parameters, query and JSON body are checked against the
  OpenAPI spec, and undeclared query parameters are refused.
- **Per-operation limits and rate limits**, taken from `x-openfirewall` in the spec.
- **A framework preset** (`fastapi`) that denies the framework's own paths, such as `/docs`.
- **Response header rewriting.** Technology headers are removed and security headers added.
- **Two replicas with active health checks.** A failing replica is taken out and comes back
  once it recovers.

The deny pages here show the reason (`expose_reason: true`) so you can see which check
refused each request. Keep that off in production.

## Files

| File | What it is | Why it is there |
|---|---|---|
| `compose.yml` | `edge`, `openfirewall` and two API replicas (`api-1`, `api-2`) | Two replicas to show failover. Each sets `REPLICA`, which the API returns in `X-Replica` |
| `nginx.conf` | The edge proxy | Appends the real client to `X-Forwarded-For`, which the rate limit is keyed on |
| `openfirewall/openfirewall.yml` | Listener, trusted proxy, upstream with health check, defaults, deny pages | Global settings |
| `openfirewall/sites/todo-api.yml` | The site: spec, preset, headers, status per reason | Settings for this API |
| `openfirewall/pages/deny.json` | Deny body with `{{reason}}` | Shows why a request was refused |
| `../todo-api/openapi.yml` | The contract, with `x-openfirewall` on `createTodo` | Limits that belong to an operation live next to it |

## The configuration, piece by piece

### Who the client is

```yaml
client_ip:
  trusted_proxies:
    - cidr: 172.31.0.10/32
  sources: [x-forwarded-for]
  on_untrusted: reject
```

As in `behind-proxy/`. It matters even more here, because the rate limit is keyed on the
client address. If that address were read from a header the client controls, every request
with a new `X-Forwarded-For` would get a fresh bucket. OpenFirewall takes the rightmost hop
the trusted edge appended, so a spoofed header changes nothing.

### Two replicas and failover

```yaml
upstreams:
  todo:
    targets:
      - url: http://api-1:8000
      - url: http://api-2:8000
    balance: first_healthy
    health_check: { path: /health, interval: 2s, timeout: 1s, unhealthy_after: 2, healthy_after: 2 }
    timeouts: { connect: 2s, response_headers: 10s }
```

- `balance: first_healthy` sends everything to the first healthy target, so `api-2` is a
  standby. `round_robin` would spread the load across both.
- `health_check` calls `GET /health` every 2 s. After 2 failures a target is taken out, and
  after 2 passing checks it comes back. If every target is down, OpenFirewall tries them all
  anyway rather than failing every request.

### Defaults for every site

```yaml
defaults:
  limits:
    body_bytes: 64KiB
  response_headers:
    add: { X-Content-Type-Options: nosniff }
```

- `body_bytes`: no request body above 64 KiB, unless a site, rule or operation sets another
  limit. A `Content-Length` over the limit is refused before any byte is read.
- `response_headers`: `Server`, `X-Powered-By` and similar headers are stripped by default.
  This adds `nosniff` to every response.

### The site

```yaml
    presets: [fastapi]
    policy:
      type: api
      openapi:
        spec: ../../../todo-api/openapi.yml
        unknown_query_params: reject
```

- `presets: [fastapi]` denies the framework's known debug and documentation paths (`/docs`,
  `/redoc`, `/openapi.json`) and method overrides. It is a second layer: if someone later
  adds a catch-all route to the spec, those paths are still closed.
- `unknown_query_params: reject` refuses any query parameter the operation does not declare
  (`?debug=1`). `allow` would forward them, and `strip` forwards the request without them.

```yaml
    response_headers:
      add: { Cache-Control: no-store }
    responses:
      by_class:
        invalid_request: { status: 400, template: json, expose_reason: true }
        too_large: { status: 413, template: json, expose_reason: true }
        rate_limited: { status: 429, template: json, expose_reason: true }
```

Each class of denial gets its own status, so a client knows whether to fix the request, send
less, or wait. Undeclared paths keep the global `404`.

### Limits that belong to one operation

In [`../todo-api/openapi.yml`](../todo-api/openapi.yml):

```yaml
  /todos:
    post:
      operationId: createTodo
      x-openfirewall:
        limits: { body_bytes: 4KiB }
        rate_limit: { key: client_ip, rate: 30/min, burst: 10 }
```

Creating a todo accepts a body of at most 4 KiB and allows 30 requests a minute per client,
with a burst of 10. Once the burst is used up the answer is `429` with `Retry-After`.

## Run it

```sh
cd examples/api-hardening
docker compose up -d --build
```

It uses port 8080, like `behind-proxy/`. Stop one before starting the other.

## Try it

```sh
H='Host: api.localhost'; J='Content-Type: application/json'
```

| Command | Result |
|---|---|
| `curl -i -H "$H" -H "$J" -d '{"title":"milk"}' localhost:8080/todos` | `201`. No `Server` or `X-Powered-By` from the API; `X-Content-Type-Options` and `Cache-Control` added |
| `curl -H "$H" -H "$J" -d '{"title":"milk","admin":true}' localhost:8080/todos` | `400` `body_schema_invalid`: `additionalProperties: false` |
| `curl -H "$H" localhost:8080/todos/abc` | `400` `param_invalid`: `id` is an integer ≥ 1 |
| `curl -H "$H" 'localhost:8080/todos?debug=1'` | `400` `param_unknown` |
| `curl -i -H "$H" localhost:8080/docs` | `404` |
| `head -c 5000 /dev/zero \| tr '\0' a \| sed 's/.*/{"title":"&"}/' \| curl -H "$H" -H "$J" --data-binary @- localhost:8080/todos` | `413` `body_too_large`: over the 4 KiB of `createTodo` |

Rate limit:

```sh
for i in $(seq 12); do
  curl -s -o /dev/null -w '%{http_code} ' -H "$H" -H "$J" -d '{"title":"x"}' localhost:8080/todos
done
# 201 ×10 (the burst), then 429 with Retry-After
```

Add `-H "X-Forwarded-For: 10.0.0.$i"` inside the loop: the result is the same, because the
key comes from the hop the edge appended.

Failover:

```sh
curl -si -H "$H" localhost:8080/health | grep -i x-replica   # api-1
docker compose stop api-1                                    # out after ~4 s (2 checks × 2 s)
curl -si -H "$H" localhost:8080/health | grep -i x-replica   # api-2
docker compose start api-1                                   # back after two passing checks
```

## Inspect without traffic

```sh
of() {
  docker run --rm -v "$PWD/openfirewall:/config:ro" \
    -v "$PWD/../todo-api/openapi.yml:/todo-api/openapi.yml:ro" openfirewall:local "$@"
}

of routes
of test --peer 172.31.0.10 -H 'Host: api.localhost' 'GET' '/todos?debug=1'
```

`openfirewall test` does not apply rate limits (they depend on earlier requests) or health
checks.

## Clean up

```sh
docker compose down
```

The data is in memory, so it is gone too.
