//! Client certificates: `client_auth` on the listener, `require_client_cert` gates on sites.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send_tls_as};
use openfirewall_integration::fixture::{Fixture, addr};

fn main(backend: &Backend, mode: &str) -> String {
    format!(
        r#"
version: 1
listeners:
  - name: public
    bind: ["127.0.0.1:0"]
    tls: {{ client_auth: {{ mode: {mode}, ca_file: clients.pem }} }}
sites:
  - name: public
    hosts: [www.test]
    upstream: "http://{b}"
    tls: {{ cert_file: www.pem, key_file: www.key }}
    policy: {{ type: spa }}
  - name: tools
    hosts: [tools.test]
    upstream: "http://{b}"
    tls: {{ cert_file: tools.pem, key_file: tools.key }}
    policy:
      type: passthrough
      pre_rules:
        - {{ name: cert, require_client_cert: true }}
"#,
        b = backend.addr
    )
}

#[tokio::test]
async fn optional_client_auth_with_a_site_gate() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "optional"));
    let www = fixture.write_cert("www", "www.test");
    let tools = fixture.write_cert("tools", "tools.test");
    let identity = fixture.write_client_ca("clients");
    let server = fixture.start().await;
    let get = |host: &str| request("GET", "/", &[("host", host)]);

    let anonymous = send_tls_as(addr(&server), "www.test", www, None, get("www.test"))
        .await
        .unwrap();
    assert_eq!(anonymous.status, StatusCode::OK);
    let refused = send_tls_as(
        addr(&server),
        "tools.test",
        tools.clone(),
        None,
        get("tools.test"),
    )
    .await
    .unwrap();
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    let with_cert = send_tls_as(
        addr(&server),
        "tools.test",
        tools,
        Some(identity),
        get("tools.test"),
    )
    .await
    .unwrap();
    assert_eq!(with_cert.status, StatusCode::OK);
    assert_eq!(backend.hits(), 2);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn required_client_auth_refuses_the_handshake() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&main(&backend, "required"));
    let www = fixture.write_cert("www", "www.test");
    fixture.write_cert("tools", "tools.test");
    let _identity = fixture.write_client_ca("clients");
    // A certificate from another CA does not verify either.
    let stranger = Fixture::new("").write_client_ca("other");
    let server = fixture.start().await;
    let target = addr(&server);
    for identity in [None, Some(stranger)] {
        let www = www.clone();
        // In TLS 1.3 the refusal alert arrives with the first response, so the exchange
        // fails (the helper panics) rather than the handshake.
        let exchange = tokio::spawn(async move {
            let get = request("GET", "/", &[("host", "www.test")]);
            send_tls_as(target, "www.test", www, identity, get).await
        })
        .await;
        let reached = matches!(exchange, Ok(Ok(reply)) if reply.status == StatusCode::OK);
        assert!(!reached, "the handshake should be refused");
    }
    assert_eq!(backend.hits(), 0);
    server.shutdown(Duration::from_secs(1)).await;
}
