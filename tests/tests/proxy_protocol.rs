//! PROXY protocol listeners: the header's source address is the client.

use std::time::Duration;

use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::send_raw;
use openfirewall_integration::fixture::{Fixture, addr};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: app.test\r\nConnection: close\r\n\r\n";

fn main(backend: &Backend, trusted: &str) -> String {
    format!(
        r#"
version: 1
listeners:
  - {{ name: lb, bind: ["127.0.0.1:0"], tls: off, proxy_protocol: true }}
client_ip:
  trusted_proxies: [{{ cidr: {trusted} }}]
  on_untrusted: reject
sites:
  - name: app
    hosts: [app.test]
    upstream: "http://{}"
    policy: {{ type: spa }}
"#,
        backend.addr
    )
}

fn with_header(header: &[u8]) -> Vec<u8> {
    [header, REQUEST].concat()
}

#[tokio::test]
async fn the_proxy_header_names_the_client() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "127.0.0.0/8"));
    let server = fixture.start().await;

    let v1 = send_raw(
        addr(&server),
        &with_header(b"PROXY TCP4 198.51.100.7 10.0.0.1 5000 80\r\n"),
    )
    .await;
    assert!(v1.starts_with("HTTP/1.1 200"), "{v1}");
    assert!(
        v1.contains("198.51.100.7"),
        "the backend should see the proxied client: {v1}"
    );

    let mut v2 = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\x00\x0c".to_vec();
    v2.extend_from_slice(&[203, 0, 113, 9, 10, 0, 0, 1, 0x13, 0x88, 0, 80]);
    let reply = send_raw(addr(&server), &with_header(&v2)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains("203.0.113.9"), "{reply}");

    let missing = send_raw(addr(&server), REQUEST).await;
    assert!(
        missing.is_empty(),
        "a connection without the header must be closed: {missing}"
    );
    assert_eq!(backend.hits(), 2);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn an_untrusted_peer_cannot_send_a_proxy_header() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "10.0.0.0/8"));
    let server = fixture.start().await;
    let reply = send_raw(
        addr(&server),
        &with_header(b"PROXY TCP4 198.51.100.7 10.0.0.1 5000 80\r\n"),
    )
    .await;
    assert!(reply.is_empty(), "{reply}");
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_header_without_the_client_address_closes_the_connection() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "127.0.0.0/8"));
    let server = fixture.start().await;
    let unknown = send_raw(addr(&server), &with_header(b"PROXY UNKNOWN\r\n")).await;
    assert!(unknown.is_empty(), "{unknown}");
    // v2 PROXY command, AF_UNSPEC, no address block.
    let unspec = b"\r\n\r\n\0\r\nQUIT\n\x21\x00\x00\x00";
    let reply = send_raw(addr(&server), &with_header(unspec)).await;
    assert!(reply.is_empty(), "{reply}");
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn the_clients_forwarding_headers_are_not_trusted() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "127.0.0.0/8"));
    let server = fixture.start().await;
    let request = b"PROXY TCP4 198.51.100.7 10.0.0.1 5000 80\r\nGET / HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-Proto: https\r\nCF-Connecting-IP: 6.6.6.6\r\nConnection: close\r\n\r\n";
    let reply = send_raw(addr(&server), request).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.contains(r#""x-forwarded-proto":["http"]"#), "{reply}");
    assert!(!reply.contains("6.6.6.6"), "{reply}");
    assert!(!reply.contains("cf-connecting-ip"), "{reply}");
    server.shutdown(Duration::from_secs(1)).await;
}
