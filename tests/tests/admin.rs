//! The admin endpoint: metrics, health and readiness.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::Backend;
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

#[tokio::test]
async fn metrics_count_decisions_by_site() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
admin: {{ bind: "127.0.0.1:0" }}
sites:
  - name: metrics-site
    hosts: [app.test]
    upstream: "http://{}"
    policy:
      type: rules
      rules:
        - {{ name: home, match: {{ path: / }}, action: allow }}
"#,
        backend.addr
    ));
    let server = fixture.start().await;
    let admin = server
        .local_addrs()
        .iter()
        .find(|(name, _)| name == "admin")
        .map(|(_, addr)| *addr)
        .unwrap();
    let host = [("host", "app.test")];
    assert_eq!(
        send(addr(&server), request("GET", "/", &host)).await.status,
        StatusCode::OK
    );
    for _ in 0..2 {
        send(addr(&server), request("GET", "/admin", &host)).await;
    }

    for path in ["/health", "/ready"] {
        assert_eq!(
            send(admin, request("GET", path, &[])).await.status,
            StatusCode::OK,
            "{path}"
        );
    }
    let page = send(admin, request("GET", "/metrics", &[])).await;
    assert_eq!(page.status, StatusCode::OK);
    let text = String::from_utf8_lossy(&page.body);
    for line in [
        r#"openfirewall_requests_total{site="metrics-site",decision="allow",reason=""} 1"#,
        r#"openfirewall_requests_total{site="metrics-site",decision="deny",reason="path_not_declared"} 2"#,
        r#"openfirewall_request_duration_seconds_count{site="metrics-site"} 3"#,
        "# TYPE openfirewall_connections_open gauge",
        "openfirewall_build_info{version=",
    ] {
        assert!(text.contains(line), "missing {line:?} in:\n{text}");
    }
    assert!(text.contains(r#"class="2xx"} "#), "{text}");
    assert_eq!(
        send(admin, request("GET", "/other", &[])).await.status,
        StatusCode::NOT_FOUND
    );
    server.shutdown(Duration::from_secs(1)).await;
}
