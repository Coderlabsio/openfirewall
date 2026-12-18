//! One request per connection, plain or TLS, with full control over headers.

use std::net::SocketAddr;
use std::sync::Arc;

use bytes::Bytes;
use http::{HeaderMap, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// A response with its body read whole.
#[derive(Debug)]
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
}

impl Reply {
    /// The backend echo, parsed.
    pub fn echo(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| panic!("not an echo: {:?}", self.body))
    }

    /// The single value the backend saw for `name`, if any.
    pub fn seen_header(&self, name: &str) -> Option<String> {
        let echo = self.echo();
        let values = echo["headers"][name].as_array()?;
        assert_eq!(values.len(), 1, "{name} sent {values:?}");
        values[0].as_str().map(str::to_owned)
    }
}

/// Builds a request with the given headers.
pub fn request(method: &str, path: &str, headers: &[(&str, &str)]) -> Request<Full<Bytes>> {
    let mut builder = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder.body(Full::new(Bytes::new())).unwrap()
}

/// Builds a request with a body.
pub fn request_with_body(
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: impl Into<Bytes>,
) -> Request<Full<Bytes>> {
    let mut request = request(method, path, headers);
    *request.body_mut() = Full::new(body.into());
    request
}

/// Sends over plain HTTP/1.1.
pub async fn send(addr: SocketAddr, request: Request<Full<Bytes>>) -> Reply {
    let stream = TcpStream::connect(addr).await.unwrap();
    exchange(stream, request).await
}

/// Sends over TLS with SNI `server_name`, trusting only `root`.
pub async fn send_tls(
    addr: SocketAddr,
    server_name: &str,
    root: CertificateDer<'static>,
    request: Request<Full<Bytes>>,
) -> std::io::Result<Reply> {
    send_tls_as(addr, server_name, root, None, request).await
}

/// A client certificate chain and its key, for mTLS.
pub type ClientIdentity = (
    Vec<CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
);

/// Like [`send_tls`], presenting `identity` as the client certificate when given.
pub async fn send_tls_as(
    addr: SocketAddr,
    server_name: &str,
    root: CertificateDer<'static>,
    identity: Option<ClientIdentity>,
    request: Request<Full<Bytes>>,
) -> std::io::Result<Reply> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(root).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    let config = match identity {
        Some((chain, key)) => builder.with_client_auth_cert(chain, key).unwrap(),
        None => builder.with_no_client_auth(),
    };
    let connector = TlsConnector::from(Arc::new(config));
    let stream = TcpStream::connect(addr).await?;
    let name = ServerName::try_from(server_name.to_owned()).unwrap();
    let stream = connector.connect(name, stream).await?;
    Ok(exchange(stream, request).await)
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    request: Request<Full<Bytes>>,
) -> Reply {
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(connection);
    let response = sender.send_request(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    Reply {
        status,
        headers,
        body,
    }
}

/// Writes raw bytes on a new connection and reads until the server closes it (or 2 s pass),
/// for requests a well-behaved client refuses to build.
pub async fn send_raw(addr: SocketAddr, bytes: &[u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(bytes).await.unwrap();
    let mut out = Vec::new();
    let read = stream.read_to_end(&mut out);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), read).await;
    String::from_utf8_lossy(&out).into_owned()
}
