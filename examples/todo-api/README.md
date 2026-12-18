# todo-api: the demo backend

A small JSON API that the `behind-proxy/`, `api-hardening/` and `tls-edge/` examples put
behind OpenFirewall. It is not an example to run on its own.

## Files

| File | What it is |
|---|---|
| `app.py` | The API: Python standard library only, in-memory storage, port 8000 |
| `openapi.yml` | Its OpenAPI 3.1 contract. This file **is** the allowlist: OpenFirewall lets through only what it declares |

## Endpoints

| Method and path | operationId | Notes |
|---|---|---|
| `GET /health` | `health` | Used by the health checks in `api-hardening/` |
| `GET /todos` | `listTodos` | |
| `POST /todos` | `createTodo` | Body `{"title": string 1–200, "done"?: boolean}`, nothing else (`additionalProperties: false`). `x-openfirewall`: 4 KiB body, 30 requests a minute per client |
| `GET /todos/{id}` | `getTodo` | `id` is an integer ≥ 1 |
| `DELETE /todos/{id}` | `deleteTodo` | |
| `GET /whoami` | `whoami` | Returns the headers the API received (`Host`, `X-Real-IP`, `X-Forwarded-*`, `X-Request-Id`) to show what OpenFirewall sets |

OpenFirewall also allows `HEAD` for each `GET`.

## Why it is built this way

- **It is deliberately loose.** `app.py` does not check much itself (it ignores unknown
  fields and query parameters). The examples show OpenFirewall enforcing the contract in front
  of a backend that does not.
- **It sends headers that should not leak.** Every response has `X-Powered-By: Python` and
  `Server: todo-api/1.0 Python/…`. OpenFirewall strips both by default.
- **It says which replica answered.** `X-Replica` comes from the `REPLICA` environment
  variable, so you can watch failover in `api-hardening/`.

## How the examples mount it

Each example's `compose.yml` mounts this folder into the API container, and `openapi.yml`
into the OpenFirewall container at `/todo-api/openapi.yml`. Site files point at it with a
relative path (`../../../todo-api/openapi.yml`). That path resolves to this file in the
repository and to `/todo-api/openapi.yml` in the container. Edit the spec and save, and
OpenFirewall reloads it.
