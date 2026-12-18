//! Site gates end to end: the secret header is checked, then never forwarded.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

#[tokio::test]
async fn a_header_gate_is_checked_and_stripped() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
sites:
  - name: tools
    hosts: [tools.test]
    upstream: "http://{}"
    policy:
      type: passthrough
      pre_rules:
        - name: access
          require_header: {{ name: X-Access, equals: "${{FILE:secret}}" }}
          strip_after_check: true
"#,
        backend.addr
    ));
    fixture.write("secret", "open-sesame\n");
    let server = fixture.start().await;

    let reply = send(
        addr(&server),
        request(
            "GET",
            "/any/path",
            &[("host", "tools.test"), ("x-access", "open-sesame")],
        ),
    )
    .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.seen_header("x-access"),
        None,
        "the secret reaches the backend"
    );

    let reply = send(addr(&server), request("GET", "/", &[("host", "tools.test")])).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}
