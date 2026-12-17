//! TLS termination with per-site certificates chosen by SNI.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send_tls};
use openfirewall_integration::fixture::{Fixture, addr};

#[tokio::test]
async fn sni_selects_site_certificate() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new("");
    let root_a = fixture.write_cert("certs/a", "a.test");
    let root_b = fixture.write_cert("certs/b", "b.test");
    fixture.write(
        "openfirewall.yml",
        &format!(
            r#"
version: 1
listeners:
  - {{ name: public, bind: ["127.0.0.1:0"], protocols: [http/1.1] }}
sites:
  - name: a
    hosts: [a.test]
    tls: {{ cert_file: certs/a.pem, key_file: certs/a.key }}
    upstream: "http://{backend}"
    policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }}
  - name: b
    hosts: [b.test]
    tls: {{ cert_file: certs/b.pem, key_file: certs/b.key }}
    upstream: "http://{backend}"
    policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }}
  - {{ name: plain, hosts: [plain.test], upstream: "http://{backend}", policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}
"#,
            backend = backend.addr
        ),
    );
    let server = fixture.start().await;
    let addr = addr(&server);

    for (name, root) in [("a.test", &root_a), ("b.test", &root_b)] {
        let reply = send_tls(addr, name, root.clone(), request("GET", "/", &[("host", name)]))
            .await
            .unwrap();
        assert_eq!(reply.status, StatusCode::OK);
        assert_eq!(reply.seen_header("x-forwarded-proto").as_deref(), Some("https"));
    }
    // A certificate for another site does not validate, and unknown or certificate-less
    // names fail the handshake.
    assert!(
        send_tls(
            addr,
            "a.test",
            root_b.clone(),
            request("GET", "/", &[("host", "a.test")])
        )
        .await
        .is_err()
    );
    assert!(
        send_tls(addr, "other.test", root_a.clone(), request("GET", "/", &[]))
            .await
            .is_err()
    );
    assert!(
        send_tls(addr, "plain.test", root_a, request("GET", "/", &[]))
            .await
            .is_err()
    );

    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn bad_certificate_fails_startup() {
    let fixture = Fixture::new(
        "version: 1\nlisteners: [{ name: public, bind: ['127.0.0.1:0'] }]\nsites:\n  - name: a\n    \
         hosts: [a.test]\n    tls: { cert_file: missing.pem, key_file: missing.key }\n    upstream: http://127.0.0.1:1\n    \
         policy: { type: rules, rules: [{ name: all, match: { path_prefix: / }, action: allow }] }\n",
    );
    let error = openfirewall_proxy::Server::start(&fixture.path("openfirewall.yml"))
        .await
        .err()
        .unwrap();
    assert!(error.to_string().contains("missing.pem"), "{error}");
}
