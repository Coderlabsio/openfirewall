# wordpress: a real WordPress with its attack surface closed

```
curl ──► OpenFirewall :8080 ──► WordPress (Apache + PHP) ──► MariaDB
         metrics :9900          network "back" (internal)
         172.30.0.20
```

A stock WordPress install exposes much more than its pages: `xmlrpc.php`, user enumeration
through `?author=` and the REST API, PHP files under `uploads/`, `readme.html` with the
version, an admin login open to the world. This example puts OpenFirewall in front of an
unmodified WordPress with the `cms` policy and its `wordpress` preset. The pages work, and
those paths are closed.

What it shows:

- **The `cms` policy with `preset: wordpress`.**
- **An admin area restricted by IP and rate limited.**
- **REST API namespaces allowlisted**, with writes and `/wp/v2/users` requiring credentials.
- **Maintenance mode** switched on by editing a file. No restart is needed.
- **The admin endpoint**: Prometheus metrics, `/health` and `/ready`.

## Files

| File | What it is | Why it is there |
|---|---|---|
| `compose.yml` | `openfirewall`, `wordpress` (official image) and `db` (MariaDB) | Only OpenFirewall publishes ports: `8080` (site) and `9900` (metrics), both on `127.0.0.1` |
| `openfirewall/openfirewall.yml` | Listener, upstream, body limit, HTML deny page, admin endpoint | Global settings |
| `openfirewall/sites/blog.yml` | The `blog` site: `cms` policy, admin, REST, maintenance | Everything specific to WordPress |
| `openfirewall/pages/deny.html` | HTML page for denials | A site for people gets an HTML page, not JSON |

## The configuration, piece by piece

### `openfirewall.yml`

```yaml
listeners:
  - name: public
    bind: ["172.30.0.20:8080"]
    tls: off
```

The listener binds the container's own address on `front`, not `0.0.0.0`. Plain HTTP on a
public address is refused without a trusted proxy, and this is a demo without TLS. In
production, terminate TLS here (see [`tls-edge/`](../tls-edge/)) or behind a proxy (see
[`behind-proxy/`](../behind-proxy/)).

There is no `client_ip` block, so the client is the TCP peer. Docker publishes the port
through its gateway, so requests from your machine come from `172.30.0.1`.

```yaml
upstreams:
  wordpress:
    targets: [{ url: "http://wordpress:80" }]
    host_header: preserve
```

`host_header: preserve` forwards the client's `Host`, because WordPress builds its links from
it.

```yaml
defaults:
  mode: enforce
  limits:
    body_bytes: 8MiB
```

8 MiB of body, for media uploads.

```yaml
responses:
  templates:
    html: { file: pages/deny.html, content_type: "text/html; charset=utf-8" }
  deny: { status: 404, template: html }
  by_class:
    rate_limited: { status: 429, template: html }
    upstream_error: { status: 503, template: html }
```

Every denial is a `404` page, except rate limits (`429`, with `Retry-After`) and a WordPress
that is down (`503`).

```yaml
admin: { bind: "172.30.0.20:9900" }
```

`/metrics`, `/health` and `/ready`. These have no authentication, so in production bind them
to loopback or an internal address.

### `sites/blog.yml`

```yaml
    policy:
      type: cms
      preset: wordpress
```

The preset lets pages, assets, `wp-login.php`, `admin-ajax.php` and the public REST API
through, and refuses, among others:

- `xmlrpc.php` (password brute force, pingback abuse);
- `wp-config.php`, `readme.html` and dotfiles;
- PHP files under `wp-content/uploads/` and `wp-includes/` (uploaded web shells);
- `?author=N` (user enumeration) and the REST index.

```yaml
      admin:
        allow_ips: [172.30.0.1/32]
        rate_limit: { key: client_ip, rate: 20/min, burst: 10 }
```

`/wp-admin/` and `/wp-login.php` are reachable only from your machine (the Docker gateway).
Anyone else gets `404`. The login is limited to 20 requests a minute, with a burst of 10.

```yaml
      rest_api:
        allowed_namespaces: [wp/v2, oembed/1.0]
```

Only core REST namespaces pass. Plugin namespaces are `404` unless you add them. Anonymous
clients may only read, and `/wp/v2/users` always requires credentials. This also covers the
alternate spellings: `?rest_route=`, `/index.php/wp-json`, `_method` and
`X-HTTP-Method-Override`.

```yaml
    maintenance: { enabled: false, allow_ips: [172.30.0.1/32], retry_after: 15m }
```

Set `enabled: true` and save. The reload applies it within a second: everyone except
`allow_ips` gets `503` with `Retry-After: 900`.

## Run it

```sh
cd examples/wordpress
docker compose up -d --build
```

Then finish the install at <http://localhost:8080/wp-admin/install.php>. It works because
your machine is in `allow_ips`.

It uses port 8080 and the subnet `172.30.0.0/24`, like `behind-proxy/`. Stop one before
starting the other.

## Try it

| Command | Result | Reason |
|---|---|---|
| `curl -I http://localhost:8080/` | `200` (or a redirect to the installer), no `Server` or `X-Powered-By` | |
| `curl -I -X POST http://localhost:8080/xmlrpc.php` | `404` | `path_not_declared` |
| `curl -I 'http://localhost:8080/?author=1'` | `404` | `param_unknown` (user enumeration) |
| `curl -I 'http://localhost:8080/?rest_route=/wp/v2/posts'` | `200` | public REST |
| `curl -I 'http://localhost:8080/?rest_route=/wp/v2/users'` | `404` | `security_missing` |
| `curl -I http://localhost:8080/wp-content/uploads/shell.php` | `404` | PHP under uploads |
| `curl -I http://localhost:8080/readme.html` | `404` | discloses the version |

Login rate limit:

```sh
for i in $(seq 12); do curl -so /dev/null -w '%{http_code} ' http://localhost:8080/wp-login.php; done
# 200 … then 429
```

Metrics:

```sh
curl -s http://127.0.0.1:9900/metrics | grep 'site="blog"'
```

Maintenance: set `enabled: true` in `openfirewall/sites/blog.yml` and save. Your machine
still sees the blog. To see the `503` page, take `172.30.0.1/32` out of the maintenance
`allow_ips`.

## Inspect without traffic

```sh
of() { docker run --rm -v "$PWD/openfirewall:/config:ro" openfirewall:local "$@"; }

of routes
of test --peer 203.0.113.5 -H 'Host: localhost' GET /wp-admin/     # deny, ip_denied
of test --peer 172.30.0.1  -H 'Host: localhost' GET /wp-admin/     # allow
```

## Clean up

```sh
docker compose down -v      # -v also removes the database volume
```
