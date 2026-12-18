//! Streaming responses (SSE), the response idle timeout and `Expect: 100-continue`.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use openfirewall_integration::backend::Backend;
use openfirewall_integration::fixture::{Fixture, addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// A backend that answers one request with an event stream: one event, then `pause`, then
/// a second event and the end.
async fn sse_backend(pause: Duration) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let _ = stream.read(&mut buf).await;
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
        let _ = stream.write_all(head.as_bytes()).await;
        let _ = stream.write_all(b"d\r\ndata: first\n\n\r\n").await;
        tokio::time::sleep(pause).await;
        let _ = stream.write_all(b"e\r\ndata: second\n\n\r\n0\r\n\r\n").await;
    });
    addr
}

fn main(upstream: &str, idle: &str) -> String {
    format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
upstreams:
  app:
    targets: [{{ url: "http://{upstream}" }}]
    timeouts: {{ event_stream_idle: {idle}, response_idle: {idle} }}
sites:
  - name: app
    hosts: [app.test]
    upstream: app
    policy:
      type: rules
      rules:
        - {{ name: all, match: {{ path_prefix: / }}, action: allow }}
"#
    )
}

async fn open(server_addr: SocketAddr, request: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(server_addr).await.unwrap();
    stream.write_all(request).await.unwrap();
    stream
}

/// Reads until `needle` shows up, or fails after 3 s.
async fn read_until(stream: &mut TcpStream, seen: &mut Vec<u8>, needle: &str) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !String::from_utf8_lossy(seen).contains(needle) {
        let mut buf = [0u8; 4096];
        let left = deadline.saturating_duration_since(Instant::now());
        let n = tokio::time::timeout(left, stream.read(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("no {needle:?} in {:?}", String::from_utf8_lossy(seen)))
            .unwrap();
        assert!(
            n > 0,
            "closed before {needle:?}: {:?}",
            String::from_utf8_lossy(seen)
        );
        seen.extend_from_slice(&buf[..n]);
    }
}

const GET: &[u8] = b"GET /events HTTP/1.1\r\nHost: app.test\r\nAccept: text/event-stream\r\n\r\n";

#[tokio::test]
async fn events_stream_through_without_buffering() {
    let upstream = sse_backend(Duration::from_millis(800)).await;
    let fixture = Fixture::new(&main(&upstream.to_string(), "5s"));
    let server = fixture.start().await;
    let started = Instant::now();
    let mut stream = open(addr(&server), GET).await;
    let mut seen = Vec::new();
    read_until(&mut stream, &mut seen, "data: first").await;
    assert!(
        started.elapsed() < Duration::from_millis(700),
        "the first event was held back"
    );
    read_until(&mut stream, &mut seen, "data: second").await;
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn a_stalled_stream_is_cut_after_the_idle_timeout() {
    let upstream = sse_backend(Duration::from_secs(10)).await;
    let fixture = Fixture::new(&main(&upstream.to_string(), "300ms"));
    let server = fixture.start().await;
    let mut stream = open(addr(&server), GET).await;
    let mut seen = Vec::new();
    read_until(&mut stream, &mut seen, "data: first").await;
    let started = Instant::now();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest)).await;
    assert!(read.is_ok(), "the connection should close once the stream stalls");
    assert!(started.elapsed() < Duration::from_secs(2));
    // Cut, not ended cleanly: no final zero-length chunk.
    assert!(!String::from_utf8_lossy(&rest).contains("0\r\n\r\n"));
    server.shutdown(Duration::from_secs(1)).await;
}

#[tokio::test]
async fn expect_100_continue() {
    let backend = Backend::start("app").await;
    let fixture = Fixture::new(&format!(
        r#"
version: 1
listeners:
  - {{ name: internal, bind: ["127.0.0.1:0"], tls: off }}
sites:
  - name: app
    hosts: [app.test]
    upstream: "http://{}"
    policy:
      type: rules
      rules:
        - {{ name: upload, match: {{ path: /upload, methods: [POST] }}, action: allow }}
"#,
        backend.addr
    ));
    let server = fixture.start().await;

    // Denied: the final answer comes without asking for the body.
    let head = b"POST /admin HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n";
    let mut stream = open(addr(&server), head).await;
    let mut seen = Vec::new();
    read_until(&mut stream, &mut seen, "\r\n\r\n").await;
    let text = String::from_utf8_lossy(&seen);
    assert!(text.starts_with("HTTP/1.1 404"), "{text}");

    // Allowed: 100 Continue, then the body, then the upstream's answer.
    let head = b"POST /upload HTTP/1.1\r\nHost: app.test\r\nContent-Length: 5\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n";
    let mut stream = open(addr(&server), head).await;
    let mut seen = Vec::new();
    read_until(&mut stream, &mut seen, "100 Continue").await;
    stream.write_all(b"hello").await.unwrap();
    read_until(&mut stream, &mut seen, "HTTP/1.1 200").await;
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest)).await;
    let text = String::from_utf8_lossy(&rest);
    assert!(
        !text.to_ascii_lowercase().contains("\"expect\""),
        "Expect reached the upstream: {text}"
    );
    assert_eq!(backend.hits(), 1);
    server.shutdown(Duration::from_secs(1)).await;
}
