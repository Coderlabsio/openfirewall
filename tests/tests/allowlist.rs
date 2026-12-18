//! The allowlist end to end: OpenAPI, SPA in monitor mode, deny pages and anti-smuggling.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send, send_raw};
use openfirewall_integration::fixture::{Fixture, addr};

const SPEC: &str = r"
openapi: 3.1.0
info: { title: todo, version: '1' }
paths:
  /todos:
    get: { operationId: listTodos }
  /todos/{id}:
    get:
      operationId: getTodo
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
        - { name: expand, in: query, schema: { type: integer } }
";

fn config(backend: std::net::SocketAddr) -> String {
    format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
responses:
  templates:
    json: {{ file: pages/deny.json, content_type: application/json }}
sites:
  - name: api
    hosts: [api.test]
    upstream: "http://{backend}"
    policy: {{ type: api, openapi: {{ spec: specs/todo.yml }} }}
    responses:
      deny: {{ status: 404, template: json }}
  - name: web
    hosts: [www.test]
    upstream: "http://{backend}"
    mode: monitor
    policy: {{ type: spa, options: {{ asset_prefixes: [/assets/] }} }}
"#
    )
}

async fn start(backend: &Backend) -> (Fixture, openfirewall_proxy::Server) {
    let fixture = Fixture::new(&config(backend.addr));
    fixture.write("specs/todo.yml", SPEC);
    fixture.write(
        "pages/deny.json",
        r#"{"error":"not found","request_id":"{{request_id}}"}"#,
    );
    let server = fixture.start().await;
    (fixture, server)
}

#[tokio::test]
async fn declared_operations_pass_and_the_rest_never_reach_the_backend() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend).await;
    let get = |path: &'static str| send(addr(&server), request("GET", path, &[("host", "api.test")]));

    let reply = get("/todos/7?expand=1").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["uri"], "/todos/7?expand=1");
    assert_eq!(backend.hits(), 1);

    for path in ["/admin", "/todos/7/secret", "/todos/%2e%2e/admin", "/todos//7"] {
        let reply = get(path).await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{path}");
        assert_eq!(reply.headers["content-type"], "application/json");
        let body: serde_json::Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(
            body["request_id"],
            reply.headers["x-request-id"].to_str().unwrap(),
            "{path}"
        );
    }
    let delete = send(
        addr(&server),
        request("DELETE", "/todos/7", &[("host", "api.test")]),
    )
    .await;
    assert_eq!(
        delete.status,
        StatusCode::NOT_FOUND,
        "method_not_allowed looks like any 404"
    );
    assert_eq!(backend.hits(), 1, "denied requests are never forwarded");
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn monitor_mode_forwards_undeclared_requests() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend).await;
    for (method, path) in [("GET", "/dashboard"), ("GET", "/.env"), ("POST", "/login")] {
        let reply = send(addr(&server), request(method, path, &[("host", "www.test")])).await;
        assert_eq!(reply.status, StatusCode::OK, "{method} {path}");
    }
    assert_eq!(backend.hits(), 3);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn ambiguous_framing_is_refused_even_in_monitor_mode() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend).await;
    for raw in [
        &b"GET / HTTP/1.1\r\nHost: www.test\r\nHost: api.test\r\n\r\n"[..],
        b"POST / HTTP/1.1\r\nHost: www.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n",
        b"POST / HTTP/1.1\r\nHost: www.test\r\nContent-Length: 1, 1\r\n\r\nx",
    ] {
        let answer = send_raw(addr(&server), raw).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    }
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn length_with_chunked_is_read_as_chunked_and_closes_the_connection() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend).await;
    // A second request hides behind a body the front proxy would size by Content-Length.
    let raw = b"POST /login HTTP/1.1\r\nHost: www.test\r\nContent-Length: 46\r\n\
                Transfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /hidden HTTP/1.1\r\nHost: www.test\r\n\r\n";
    let answer = send_raw(addr(&server), raw).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(
        answer.to_ascii_lowercase().contains("connection: close"),
        "{answer}"
    );
    assert!(
        !answer.contains("content-length\":"),
        "upstream sees no Content-Length: {answer}"
    );
    assert_eq!(
        answer.matches("HTTP/1.1").count(),
        1,
        "the hidden request is never served"
    );
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}
