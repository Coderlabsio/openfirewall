//! Upstream targets: round robin, unix sockets, Host policy and failures.

use std::time::Duration;

use http::StatusCode;
use openfirewall_integration::backend::{Backend, closed_port, start_unix};
use openfirewall_integration::client::{request, send};
use openfirewall_integration::fixture::{Fixture, addr};

const LISTENER: &str = r#"
version: 1
listeners:
  - { name: internal, bind: ["127.0.0.1:0"], tls: off }
"#;

#[tokio::test]
async fn round_robin_and_host_header_upstream() {
    let (a, b) = (Backend::start("a").await, Backend::start("b").await);
    let fixture = Fixture::new(&format!(
        "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'http://{}' }}, {{ url: 'http://{}' }}]\n    \
         host_header: upstream\nsites:\n  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
        a.addr, b.addr
    ));
    let server = fixture.start().await;

    let mut seen = Vec::new();
    for _ in 0..4 {
        let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;
        let echo = reply.echo();
        let backend = echo["backend"].as_str().unwrap().to_owned();
        let expected_host = if backend == "a" { a.addr } else { b.addr };
        assert_eq!(reply.seen_header("host"), Some(expected_host.to_string()));
        seen.push(backend);
    }
    assert_eq!(seen, ["a", "b", "a", "b"]);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn unix_socket_target() {
    let fixture = Fixture::new("");
    let socket = fixture.path("app.sock");
    start_unix(&socket, "unix");
    fixture.write(
        "openfirewall.yml",
        &format!(
            "{LISTENER}sites:\n  - {{ name: api, hosts: [api.test], upstream: 'unix://{}', policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
            socket.display()
        ),
    );
    let server = fixture.start().await;

    let reply = send(addr(&server), request("GET", "/x", &[("host", "api.test")])).await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["backend"], "unix");
    assert_eq!(reply.seen_header("host").as_deref(), Some("api.test"));
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn unreachable_upstream_is_502() {
    let port = closed_port().await;
    let fixture = Fixture::new(&format!(
        "{LISTENER}sites:\n  - {{ name: api, hosts: [api.test], upstream: 'http://{port}', policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n"
    ));
    let server = fixture.start().await;

    let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;

    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert!(reply.body.is_empty());
    server.shutdown(Duration::from_secs(1)).await;
}
