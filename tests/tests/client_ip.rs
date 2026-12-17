//! Client address resolution behind a trusted proxy.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

fn config(backend: std::net::SocketAddr, trusted: &str, on_untrusted: &str) -> String {
    format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
client_ip:
  trusted_proxies: [{{ cidr: "{trusted}" }}]
  sources: [x-forwarded-for]
  on_untrusted: {on_untrusted}
sites:
  - {{ name: api, hosts: [api.test], upstream: "http://{backend}", policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}
"#
    )
}

#[tokio::test]
async fn trusted_proxy_headers_are_used() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr, "127.0.0.0/8", "use_peer_addr"));
    let server = fixture.start().await;

    let reply = send(
        addr(&server),
        request(
            "GET",
            "/",
            &[
                ("host", "api.test"),
                ("x-forwarded-for", "6.6.6.6, 203.0.113.9, 127.0.0.2"),
                ("x-forwarded-proto", "https"),
                ("cf-connecting-ip", "203.0.113.9"),
            ],
        ),
    )
    .await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.seen_header("x-forwarded-for").as_deref(),
        Some("203.0.113.9")
    );
    assert_eq!(reply.seen_header("x-forwarded-proto").as_deref(), Some("https"));
    assert_eq!(
        reply.seen_header("cf-connecting-ip").as_deref(),
        Some("203.0.113.9")
    );
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn untrusted_peers_are_rejected_when_configured() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&config(backend.addr, "10.0.0.0/8", "reject"));
    let server = fixture.start().await;

    let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;
    // Like every deny, `ip_denied` answers 404 unless responses say otherwise.
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    let forbidden = "responses: { by_class: { forbidden: { status: 403 } } }\n";
    fixture.write(
        "openfirewall.yml",
        &format!("{}{forbidden}", config(backend.addr, "10.0.0.0/8", "reject")),
    );
    server.reload().await.unwrap();
    let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;
}
