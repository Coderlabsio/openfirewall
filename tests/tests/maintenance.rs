//! Maintenance mode and configured upstream error pages.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::{Backend, closed_port};
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

#[tokio::test]
async fn maintenance_answers_503_except_for_allowed_clients() {
    let backend = Backend::start("app").await;
    let main = |allow: &str| {
        format!(
            r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
responses:
  templates:
    down: {{ file: down.html, content_type: text/html; charset=utf-8 }}
  deny: {{ status: 404 }}
sites:
  - name: app
    hosts: [app.test]
    upstream: "http://{}"
    mode: monitor
    policy: {{ type: spa }}
    maintenance: {{ enabled: true, allow_ips: [{allow}], retry_after: 10m }}
    responses:
      by_class:
        maintenance: {{ status: 503, template: down }}
"#,
            backend.addr
        )
    };
    let fixture = Fixture::new(&main("192.0.2.0/24"));
    fixture.write("down.html", "<p>back soon ({{request_id}})</p>");
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/", &[("host", "app.test")])).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reply.headers["retry-after"], "600");
    assert!(String::from_utf8_lossy(&reply.body).contains("back soon"));
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;

    let fixture = Fixture::new(&main("127.0.0.1/32"));
    fixture.write("down.html", "-");
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/", &[("host", "app.test")])).await;
    assert_eq!(reply.status, StatusCode::OK);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn upstream_errors_use_the_configured_page_but_never_the_catch_all() {
    let dead = closed_port().await;
    let main = |by_class: &str| {
        format!(
            r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
responses:
  templates:
    oops: {{ file: oops.json, content_type: application/json }}
  deny: {{ status: 404, template: oops }}
  by_class: {{ {by_class} }}
sites:
  - name: app
    hosts: [app.test]
    upstream: "http://{dead}"
    policy: {{ type: spa }}
"#
        )
    };
    let fixture = Fixture::new(&main(""));
    fixture.write("oops.json", r#"{"request_id": "{{request_id}}"}"#);
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/", &[("host", "app.test")])).await;
    assert_eq!(
        reply.status,
        StatusCode::BAD_GATEWAY,
        "the 404 catch-all must not hide an outage"
    );
    assert!(reply.body.is_empty());
    server.shutdown(Duration::from_secs(1)).await;

    let fixture = Fixture::new(&main("upstream_error: { status: 503, template: oops }"));
    fixture.write("oops.json", r#"{"request_id": "{{request_id}}"}"#);
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/", &[("host", "app.test")])).await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(String::from_utf8_lossy(&reply.body).contains("request_id"));
    server.shutdown(Duration::from_secs(1)).await;
}
