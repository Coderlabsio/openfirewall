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

#[tokio::test]
async fn h2c_upstream() {
    let backend = Backend::start_h2c("h2").await;
    let fixture = Fixture::new(&format!(
        "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'http://{}' }}]\n    protocol: http2\nsites:\n  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
        backend.addr
    ));
    let server = fixture.start().await;

    let reply = send(addr(&server), request("GET", "/x?y=1", &[("host", "api.test")])).await;

    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["h2"], true);
    assert_eq!(reply.echo()["uri"], "http://api.test/x?y=1");
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn https_upstream_is_verified_against_its_ca() {
    let fixture = Fixture::new("");
    fixture.write_cert("backend", "backend.internal");
    let backend = Backend::start_tls("tls", &fixture.read("backend.pem"), &fixture.read("backend.key")).await;
    let site = "sites:\n  - { name: api, hosts: [api.test], upstream: app, policy: { type: rules, rules: [{ name: all, match: { path_prefix: / }, action: allow }] } }\n";
    let main = |server_name: &str| {
        format!(
            "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'https://{}' }}]\n    tls: {{ ca_file: backend.pem, server_name: {server_name} }}\n{site}",
            backend.addr
        )
    };
    fixture.write("openfirewall.yml", &main("backend.internal"));
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/x", &[("host", "api.test")])).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["backend"], "tls");
    server.shutdown(Duration::from_secs(1)).await;

    // A name the certificate does not carry: the handshake fails, nothing is sent.
    fixture.write("openfirewall.yml", &main("other.internal"));
    let server = fixture.start().await;
    let reply = send(addr(&server), request("GET", "/x", &[("host", "api.test")])).await;
    assert_eq!(reply.status, StatusCode::BAD_GATEWAY);
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_slow_upload_is_not_cut_by_the_response_header_timeout() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&format!(
        "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'http://{}' }}]\n    timeouts: {{ response_headers: 1s }}\nsites:\n  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
        backend.addr
    ));
    let server = fixture.start().await;

    // 2 s of upload in small chunks; the backend answers once it has the whole body.
    let mut stream = tokio::net::TcpStream::connect(addr(&server)).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: api.test\r\nContent-Length: 10\r\n\r\n")
        .await
        .unwrap();
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(400)).await;
        stream.write_all(b"xx").await.unwrap();
    }
    let mut answer = vec![0u8; 4096];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut answer))
        .await
        .unwrap()
        .unwrap();
    let answer = String::from_utf8_lossy(&answer[..read]);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_silent_upstream_times_out_with_504() {
    use openfirewall_integration::client::request_with_body;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            open.push(stream); // read nothing, answer nothing
        }
    });
    let fixture = Fixture::new(&format!(
        "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'http://{silent}' }}]\n    timeouts: {{ response_headers: 500ms }}\nsites:\n  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n"
    ));
    let server = fixture.start().await;

    let started = std::time::Instant::now();
    let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;
    assert_eq!(reply.status, StatusCode::GATEWAY_TIMEOUT);
    let reply = send(
        addr(&server),
        request_with_body("POST", "/", &[("host", "api.test")], "small body"),
    )
    .await;
    assert_eq!(reply.status, StatusCode::GATEWAY_TIMEOUT);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn health_checks_send_the_configured_host() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // A name-based virtual host: 200 only for its own name, 404 for anything else.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let picky = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let read = stream.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..read]).to_ascii_lowercase();
                let answer: &[u8] = if head.contains("\r\nhost: api.example.com\r\n") {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"backend\":\"picky\"}\n"
                } else {
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(answer).await;
            });
        }
    });
    let other = Backend::start("other").await;
    let fixture = Fixture::new(&format!(
        "{LISTENER}upstreams:\n  app:\n    targets: [{{ url: 'http://{picky}' }}, {{ url: 'http://{}' }}]\n    balance: first_healthy\n    host_header: api.example.com\n    health_check: {{ path: /health, interval: 1s, timeout: 500ms, unhealthy_after: 1 }}\nsites:\n  - {{ name: api, hosts: [api.test], upstream: app, policy: {{ type: rules, rules: [{{ name: all, match: {{ path_prefix: / }}, action: allow }}] }} }}\n",
        other.addr
    ));
    let server = fixture.start().await;
    tokio::time::sleep(Duration::from_millis(1500)).await;

    let reply = send(addr(&server), request("GET", "/", &[("host", "api.test")])).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.echo()["backend"], "picky");
    server.shutdown(Duration::from_secs(1)).await;
}
