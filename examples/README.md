# Examples

Each folder, except `reference/` and `todo-api/`, is a complete stack that runs with
`docker compose` and builds the OpenFirewall image from this repository. Each has its own
README explaining every file and the reason for each option.

| Example | Topology | Start here if… |
|---|---|---|
| [`behind-proxy/`](behind-proxy/) | nginx (edge) → OpenFirewall → API | you already have a proxy or load balancer in front of your app |
| [`api-hardening/`](api-hardening/) | nginx → OpenFirewall → two API replicas | you want validation, rate limits, presets and failover for an API |
| [`tls-edge/`](tls-edge/) | OpenFirewall (TLS, SNI) → API + static site | OpenFirewall will face clients directly and terminate TLS |
| [`wordpress/`](wordpress/) | OpenFirewall → WordPress → MariaDB | you run WordPress |
| [`reference/`](reference/) | none: an annotated config | you are looking up an option |
| [`todo-api/`](todo-api/) | the demo backend | you want to know what the API used by the first three does |

## Before you start

- Docker with Compose v2 (`docker compose`).
- The first `docker compose up --build` compiles OpenFirewall, which takes a few minutes. Later
  runs use the cached `openfirewall:local` image.
- `behind-proxy/`, `api-hardening/` and `wordpress/` all publish port 8080 (and two of them
  use the subnet `172.30.0.0/24`). Run one at a time: `docker compose down` in one folder
  before `up` in another.
- `*.localhost` names resolve to `127.0.0.1` on most systems. If they don't on yours, send
  the host as a header: `curl -H 'Host: api.localhost' http://127.0.0.1:8080/...`.

## Three ways to see what happens

1. **The response.** Denials are a `404` with an empty body by default. The examples set
   other statuses and JSON or HTML bodies per class of denial so you can tell them apart.
2. **The access log.** `docker compose logs -f openfirewall` prints one JSON line per request
   with `decision`, `reason` and the matched operation or rule.
3. **Without traffic.** The image includes `openfirewall check`, `routes` and `test`, which
   load the same config and show what each site allows or what one request would get. Each
   README shows the `docker run` line to use.
