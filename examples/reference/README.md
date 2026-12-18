# reference: every option, annotated

This is not a stack you run. It is a configuration that uses almost every OpenFirewall option,
with a comment on each, to read and copy from. It loads and passes `openfirewall check`.

## Files

| File | What it covers |
|---|---|
| `openfirewall.yml` | Global config: listeners (plain, TLS with mTLS, PROXY protocol, the last two commented), `client_ip`, an upstream with every timeout, balancing and health checks, an upstream over TLS (commented), `defaults` (mode, limits, response headers), deny responses and their precedence, certificate expiry warnings, `admin`, `logging` |
| `sites/example.yml` | One site of each policy type, described below |
| `specs/example-api.openapi.yml` | An OpenAPI 3.1 spec with `servers`, `security` and `x-openfirewall` (limits, rate limit, mode and buffering per operation) |
| `pages/deny.html`, `pages/deny.json` | Deny templates with every placeholder: `{{status}}`, `{{status_text}}`, `{{request_id}}`, `{{reason}}` |

## The sites in `sites/example.yml`

| Site | Policy | When to use it |
|---|---|---|
| `example-api` | `api` | An API with an OpenAPI 3.0/3.1 spec. Shows `servers: use` (a `/v1` prefix), `unknown_query_params`, `security: presence`, every `validate` switch, `rules` checked before the spec, a rule that only sets a rate limit, a framework preset, and JSON deny pages |
| `example-tenants` | `spa` | A single-page app on a wildcard host (`*.example.com` except `www`). Assets under given prefixes, plus any extensionless path for client-side routes. In `monitor` mode |
| `example-hooks` | `rules` | A few endpoints written by hand, such as a webhook receiver |
| `example-shop` | `web` | A server-rendered app: declared pages, path templates with a regex per parameter, forms with their content types and size, an OpenAPI part under `/api`, and maintenance mode |
| `example-blog` | `cms` | WordPress: admin by IP and rate limit, REST namespaces |
| `example-grafana` | `passthrough` | An internal tool where everything passes, but only behind gates (`pre_rules`): VPN range and a shared secret header removed before forwarding. `check` refuses a `passthrough` site without such a gate |

## Environment variables

The config uses `${ENV:APP_PORT}` (the upstream port) and `${ENV:EDGE_SECRET}` (the
`passthrough` gate's secret). Both are expanded after the YAML is parsed. `${FILE:path}`
works the same way for secrets stored in files.

## Check it

With the binary:

```sh
APP_PORT=3000 EDGE_SECRET=x openfirewall check  --config examples/reference
APP_PORT=3000 EDGE_SECRET=x openfirewall routes --config examples/reference
```

With Docker, from this folder:

```sh
docker run --rm -e APP_PORT=3000 -e EDGE_SECRET=x \
  -v "$PWD:/config:ro" openfirewall:local check
```

`check` warns about `example-tenants` being in monitor mode and about `expose_reason`. Both
are deliberate here.

## Editor support

```sh
openfirewall schema --file global > openfirewall.schema.json
openfirewall schema --file sites  > openfirewall-sites.schema.json
```

Point your editor's YAML extension at these JSON Schemas to get completion and errors as you
type.
