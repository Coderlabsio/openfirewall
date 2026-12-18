# tls-edge: OpenFirewall as the TLS edge

```
curl ──TLS──► OpenFirewall :8443 ──► todo-api :8000    (api.localhost, site "todo-api")
                                 └─► nginx :80         (www.localhost, site "website")
              networks "front" + "back"   network "back" (internal)
```

Use this layout when there is no proxy in front and OpenFirewall faces clients directly. It
terminates TLS itself and serves two sites from the same port, each with its own certificate.

What it shows:

- **TLS with one certificate per site**, chosen by SNI. HTTP/2 and HTTP/1.1 are negotiated by
  ALPN, and the minimum version is TLS 1.2.
- **Two kinds of policy on one listener.** The API is an `api` site in `enforce` mode. The
  website is a `static` site in `monitor` mode.
- **Monitor mode**, the recommended way to start on an existing site. Nothing is blocked yet,
  and the access log shows every request `enforce` would deny (`would_deny`).

## Files

| File | What it is | Why it is there |
|---|---|---|
| `gen-certs.sh` | Creates self-signed certificates for `api.localhost` and `www.localhost` | Demo certificates only. The output folder is in `.gitignore` |
| `compose.yml` | `openfirewall`, `api` and `web` (nginx serving `web/`) | Only OpenFirewall publishes a port (`127.0.0.1:8443`). Both backends are on the internal network |
| `openfirewall/openfirewall.yml` | TLS listener, client IP from the TCP peer, connection limits | Global settings |
| `openfirewall/sites/api.yml` | `todo-api`: certificate, upstream, `api` policy | The API site |
| `openfirewall/sites/web.yml` | `website`: certificate, upstream, `static` policy, `monitor` | The website |
| `openfirewall/certs/` | Created by `gen-certs.sh` | Reloaded automatically when the files change |
| `web/index.html` | The static page | Content for the `website` site |

## The configuration, piece by piece

### `openfirewall.yml`

```yaml
listeners:
  - name: public
    bind: ["0.0.0.0:8443"]
    protocols: [h2, http/1.1]
    tls: { min_version: "1.2" }
```

The listener has TLS on but no certificate. Each site brings its own, and the SNI the client
sends picks it. Use port 443 in production (the container runs as non-root, so it needs
`CAP_NET_BIND_SERVICE`).

```yaml
client_ip:
  on_untrusted: use_peer_addr
```

There is no proxy in front, so the client address is the TCP peer. No forwarding headers are
trusted.

```yaml
defaults:
  limits:
    header_bytes: 16KiB
    max_connections: 1000
```

Facing the Internet directly, it is worth capping header size and open connections.

### `sites/api.yml`

```yaml
  - name: todo-api
    hosts: ["api.localhost"]
    tls: { cert_file: ../certs/api.localhost.pem, key_file: ../certs/api.localhost.key }
    upstream: http://api:8000
    policy:
      type: api
      openapi: { spec: ../../../todo-api/openapi.yml }
```

- `tls`: the certificate served when the SNI is `api.localhost`. If a client opens a
  connection for one site and sends a `Host` of another, it gets `421`.
- `upstream` can be a URL directly when you need no shared upstream settings.
- No `mode`, so the default `enforce` applies.

### `sites/web.yml`

```yaml
  - name: website
    hosts: ["www.localhost"]
    tls: { cert_file: ../certs/www.localhost.pem, key_file: ../certs/www.localhost.key }
    upstream: http://web:80
    mode: monitor
    policy:
      type: static
```

- `type: static` allows `GET` and `HEAD` of files with common web extensions (html, css, js,
  images, fonts), directory indexes, and no query string. Dotfiles (`.env`, `.git/`) are
  never allowed, except `/.well-known/`.
- `mode: monitor` forwards undeclared requests and logs them as `would_deny`. Read the log
  for a while, adjust the policy, then remove the line to enforce.

## Run it

```sh
cd examples/tls-edge
./gen-certs.sh                     # needs openssl
docker compose up -d --build
```

## Try it

```sh
curl --cacert openfirewall/certs/api.localhost.pem https://api.localhost:8443/whoami
```

`curl -v` shows `ALPN: server accepted h2`. The JSON shows `"X-Forwarded-Proto": "https"`.

| Command | Result |
|---|---|
| `curl --cacert openfirewall/certs/www.localhost.pem https://www.localhost:8443/` | The page |
| `curl --cacert openfirewall/certs/www.localhost.pem https://www.localhost:8443/.git/config` | nginx's `404`, because the request was forwarded. Logged as `would_deny` (monitor) |
| `curl --cacert openfirewall/certs/api.localhost.pem https://api.localhost:8443/admin` | `404` from OpenFirewall: the API site enforces |
| `curl -k --resolve admin.localhost:8443:127.0.0.1 https://admin.localhost:8443/` | Handshake refused: no site has that SNI |
| `curl -i --http1.1 --cacert openfirewall/certs/api.localhost.pem -H 'Connection: Upgrade' -H 'Upgrade: websocket' https://api.localhost:8443/todos` | `404` `upgrade_not_allowed`: upgrades are never forwarded |

```sh
docker compose logs openfirewall | grep would_deny
```

## Inspect without traffic

```sh
of() {
  docker run --rm -v "$PWD/openfirewall:/config:ro" \
    -v "$PWD/../todo-api/openapi.yml:/todo-api/openapi.yml:ro" openfirewall:local "$@"
}

of check          # also warns that "website" is in monitor mode
of test -H 'Host: www.localhost' GET /.git/config     # decision would_deny
```

## Clean up

```sh
docker compose down
```

## In production

Use real certificates (from Let's Encrypt, for example) at the paths in `tls`. OpenFirewall
reloads them when the files change and logs certificates that are near expiry
(`certificates.expiry_warning`, 14 days by default).
