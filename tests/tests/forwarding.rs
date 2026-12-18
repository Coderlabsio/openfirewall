//! Host routing, header rewriting and deny responses over a plain listener.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

fn config(backend: std::net::SocketAddr) -> String {
    format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
upstreams:
  app: {{ targets: [{{ url: "http://{backend}" }}] }}
sites:
  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}
"#
    )
}

#[tokio::test]
async fn forwards_and_replaces_spoofed_forwarding_headers() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr));
    let server = fixture.start().await;

    let reply = send(
        addr(&server),
        request(
            "GET",
            "/users/1?q=a%2Fb",
            &[
                ("host", "api.test"),
                ("x-forwarded-for", "6.6.6.6"),
                ("x-real-ip", "6.6.6.6"),
                ("x-request-id", "chosen-by-client"),
                ("cf-connecting-ip", "6.6.6.6"),
                ("connection", "x-secret"),
                ("x-secret", "hop"),
            ],
        ),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    let echo = reply.echo();
    assert_eq!(
        echo["uri"], "/users/1?q=a%2Fb",
        "path and query forwarded byte for byte"
    );
    assert_eq!(reply.seen_header("host").as_deref(), Some("api.test"));
    assert_eq!(reply.seen_header("x-forwarded-for").as_deref(), Some("127.0.0.1"));
    assert_eq!(reply.seen_header("x-real-ip").as_deref(), Some("127.0.0.1"));
    assert_eq!(reply.seen_header("x-forwarded-proto").as_deref(), Some("http"));
    assert_eq!(reply.seen_header("x-forwarded-host").as_deref(), Some("api.test"));
    assert_eq!(reply.seen_header("cf-connecting-ip"), None);
    assert_eq!(
        reply.seen_header("x-secret"),
        None,
        "Connection-listed header must not be forwarded"
    );
    let request_id = reply.seen_header("x-request-id").unwrap();
    assert_ne!(request_id, "chosen-by-client");
    assert_eq!(reply.headers["x-request-id"], request_id.as_str());
    assert!(
        !reply.headers.contains_key("connection"),
        "hop-by-hop response header removed"
    );

    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn denies_unknown_hosts_and_upgrades_without_reaching_the_backend() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr));
    let server = fixture.start().await;

    let cases = [
        (
            request("GET", "/", &[("host", "other.test")]),
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (
            request("GET", "/", &[("host", "bad_host")]),
            StatusCode::MISDIRECTED_REQUEST,
        ),
        (
            request(
                "GET",
                "/ws",
                &[
                    ("host", "api.test"),
                    ("connection", "upgrade"),
                    ("upgrade", "websocket"),
                ],
            ),
            StatusCode::NOT_FOUND,
        ),
    ];
    for (request, status) in cases {
        let reply = send(addr(&server), request).await;
        assert_eq!(reply.status, status);
        assert!(reply.body.is_empty(), "deny responses reveal nothing");
        assert!(reply.headers.contains_key("x-request-id"));
    }
    assert_eq!(backend.hits(), 0);

    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn an_http10_upstream_answer_goes_out_as_http11() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await;
            let _ = stream
                .write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });
    let fixture = openfirewall_integration::fixture::Fixture::new(&format!(
        "version: 1\nlisteners:\n  - {{ name: internal, bind: [\"127.0.0.1:0\"], tls: off }}\nsites:\n  - {{ name: api, hosts: [api.test], upstream: 'http://{backend}', policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n"
    ));
    let server = fixture.start().await;
    let answer = openfirewall_integration::client::send_raw(
        openfirewall_integration::fixture::addr(&server),
        b"GET / HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    server.shutdown(std::time::Duration::from_secs(1)).await;
}
