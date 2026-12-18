//! Phase 2 end to end: parameters, bodies, multipart, security, rate limits, header rewrite
//! and health checks.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::{Backend, closed_port};
use openfirewall_integration::client::{Reply, request, request_with_body, send};
use openfirewall_integration::fixture::{Fixture, addr};

const SPEC: &str = r"
openapi: 3.0.3
info: { title: todo, version: '1' }
components:
  securitySchemes:
    key: { type: apiKey, in: header, name: X-Api-Key }
paths:
  /todos:
    post:
      operationId: createTodo
      security: [{ key: [] }]
      x-openfirewall: { limits: { body_bytes: 200 } }
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              required: [title]
              additionalProperties: false
              properties: { title: { type: string, maxLength: 20 }, note: { type: string, nullable: true } }
  /todos/{id}:
    get:
      operationId: getTodo
      x-openfirewall: { rate_limit: { key: client_ip, rate: 1/min, burst: 2 } }
      parameters:
        - { name: id, in: path, required: true, schema: { type: integer } }
        - { name: limit, in: query, schema: { type: integer, maximum: 50 } }
  /upload:
    post:
      operationId: upload
      requestBody:
        content:
          multipart/form-data:
            schema:
              type: object
              required: [name]
              properties: { name: { type: string, maxLength: 10 }, file: { type: string, format: binary } }
";

fn config(backend: std::net::SocketAddr, strip_query: bool) -> String {
    let unknown = if strip_query { "strip" } else { "reject" };
    format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
responses:
  by_class:
    invalid_request: {{ status: 400 }}
    too_large: {{ status: 413 }}
    unauthorized: {{ status: 401 }}
    rate_limited: {{ status: 429 }}
sites:
  - name: api
    hosts: [api.test]
    upstream: "http://{backend}"
    presets: [laravel]
    response_headers: {{ add: {{ X-Frame-Options: DENY }} }}
    policy: {{ type: api, openapi: {{ spec: spec.yml, unknown_query_params: {unknown} }} }}
"#
    )
}

async fn start(backend: &Backend, strip_query: bool) -> (Fixture, openfirewall_proxy::Server) {
    let fixture = Fixture::new(&config(backend.addr, strip_query));
    fixture.write("spec.yml", SPEC);
    let server = fixture.start().await;
    (fixture, server)
}

type Header = (&'static str, &'static str);

const JSON: (&str, &str) = ("content-type", "application/json");
const HOST: (&str, &str) = ("host", "api.test");
const KEY: (&str, &str) = ("x-api-key", "k");

async fn post(
    server: &openfirewall_proxy::Server,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Reply {
    send(
        addr(server),
        request_with_body("POST", path, headers, body.to_owned()),
    )
    .await
}

#[tokio::test]
async fn parameters_and_headers() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend, false).await;
    let get = |path: &'static str| send(addr(&server), request("GET", path, &[HOST]));

    let reply = get("/todos/7?limit=5").await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply.headers.get("server").is_none(),
        "technology header stripped"
    );
    assert_eq!(reply.headers["x-frame-options"], "DENY");

    for (path, status) in [
        ("/todos/abc", StatusCode::BAD_REQUEST),
        ("/todos/7?limit=500", StatusCode::BAD_REQUEST),
        ("/todos/7?limit=1&limit=2", StatusCode::BAD_REQUEST),
        ("/todos/7?debug=1", StatusCode::BAD_REQUEST),
        ("/telescope/requests", StatusCode::NOT_FOUND),
    ] {
        let reply = get(path).await;
        assert_eq!(reply.status, status, "{path}");
        assert_eq!(reply.headers["x-frame-options"], "DENY", "{path}");
    }
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn unknown_query_parameters_can_be_stripped() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend, true).await;
    let reply = send(
        addr(&server),
        request("GET", "/todos/7?debug=1&limit=3&x", &[HOST]),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["uri"], "/todos/7?limit=3");
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn json_bodies_and_security() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend, false).await;

    let reply = post(
        &server,
        "/todos",
        &[HOST, JSON, KEY],
        r#"{"title":"milk","note":null}"#,
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["body"], r#"{"title":"milk","note":null}"#);

    let cases: [(&[Header], &str, StatusCode); 7] = [
        (&[HOST, JSON], r#"{"title":"milk"}"#, StatusCode::UNAUTHORIZED),
        (&[HOST, JSON, KEY], r#"{"title":1}"#, StatusCode::BAD_REQUEST),
        (
            &[HOST, JSON, KEY],
            r#"{"title":"a","admin":true}"#,
            StatusCode::BAD_REQUEST,
        ),
        (
            &[HOST, JSON, KEY],
            r#"{"title":"a","title":"b"}"#,
            StatusCode::BAD_REQUEST,
        ),
        (&[HOST, JSON, KEY], "", StatusCode::BAD_REQUEST),
        (
            &[HOST, ("content-type", "text/plain"), KEY],
            "hi",
            StatusCode::BAD_REQUEST,
        ),
        (
            &[HOST, JSON, KEY],
            &format!(r#"{{"title":"{}"}}"#, "x".repeat(300)),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ];
    for (headers, body, status) in cases {
        let reply = post(&server, "/todos", headers, body).await;
        assert_eq!(reply.status, status, "{body:.40}");
    }
    let reply = post(
        &server,
        "/todos?_method=DELETE",
        &[HOST, JSON, KEY],
        r#"{"title":"a"}"#,
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "method override");
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn multipart_bodies() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend, false).await;
    let form = |name: &str| {
        format!(
            "--b\r\ncontent-disposition: form-data; name=\"name\"\r\n\r\n{name}\r\n\
             --b\r\ncontent-disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n\
             content-type: text/plain\r\n\r\nhello\r\n--b--\r\n"
        )
    };
    let headers = [HOST, ("content-type", "multipart/form-data; boundary=b")];

    let reply = post(&server, "/upload", &headers, &form("cat")).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(reply.echo()["body"].as_str().unwrap().contains("hello"));

    let reply = post(&server, "/upload", &headers, &form("much-too-long-name")).await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = post(
        &server,
        "/upload",
        &headers,
        "--b\r\ncontent-disposition: form-data; name=\"name\"\r\n\r\ncat",
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "truncated");
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn rate_limit_answers_429_with_retry_after() {
    let backend = Backend::start("app").await;
    let (_fixture, server) = start(&backend, false).await;
    let get = || send(addr(&server), request("GET", "/todos/1", &[HOST]));

    assert_eq!(get().await.status, StatusCode::OK);
    assert_eq!(get().await.status, StatusCode::OK);
    let reply = get().await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = reply.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&retry), "{retry}");
    assert_eq!(backend.hits(), 2);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn health_checks_take_dead_targets_out() {
    let (live, dead) = (Backend::start("live").await, closed_port().await);
    let fixture = Fixture::new(&format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
upstreams:
  app:
    targets: [{{ url: "http://{dead}" }}, {{ url: "http://{}" }}]
    health_check: {{ path: /health, interval: 1s, timeout: 500ms, unhealthy_after: 1 }}
sites:
  - name: www
    hosts: [www.test]
    upstream: app
    policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }}
"#,
        live.addr
    ));
    let server = fixture.start().await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..4 {
        let reply = send(addr(&server), request("GET", "/", &[("host", "www.test")])).await;
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.echo()["backend"], "live");
    }
    server.shutdown(Duration::from_secs(1)).await;
}
