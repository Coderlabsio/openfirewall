use std::sync::Arc;

use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use openfirewall_config::model::{AlpnProtocol, Limits};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::request::{ConnInfo, handle};
use crate::runtime::SharedRuntime;

/// Most concurrent HTTP/2 streams per connection.
const H2_MAX_CONCURRENT_STREAMS: u32 = 100;

/// Serves HTTP on an accepted (and, for TLS, handshaken) connection until it closes or
/// shutdown is requested, in which case in-flight requests are allowed to finish.
pub(crate) async fn serve_connection<IO>(
    io: IO,
    conn: Arc<ConnInfo>,
    shared: SharedRuntime,
    protocols: &[AlpnProtocol],
    shutdown: CancellationToken,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let limits = shared.load().snapshot.limits;
    let builder = builder(protocols, &limits);
    let service = service_fn(move |request| handle(request, shared.clone(), conn.clone()));
    let connection = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(connection);
    let result = tokio::select! {
        result = connection.as_mut() => result,
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = result {
        tracing::debug!(error = %error, "connection closed with error");
    }
}

fn builder(protocols: &[AlpnProtocol], limits: &Limits) -> auto::Builder<TokioExecutor> {
    let mut builder = auto::Builder::new(TokioExecutor::new());
    let h1 = protocols.contains(&AlpnProtocol::Http11);
    let h2 = protocols.contains(&AlpnProtocol::H2);
    if h1 && !h2 {
        builder = builder.http1_only();
    } else if h2 && !h1 {
        builder = builder.http2_only();
    }
    // Validation keeps header_bytes within 8 KiB..=1 MiB, so these conversions never saturate.
    let header_bytes = usize::try_from(limits.header_bytes.bytes()).unwrap_or(usize::MAX);
    let idle = limits.idle_timeout.get();
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(idle)
        .max_buf_size(header_bytes)
        .max_headers(usize::try_from(limits.headers_count).unwrap_or(usize::MAX));
    builder
        .http2()
        .timer(TokioTimer::new())
        .max_header_list_size(u32::try_from(header_bytes).unwrap_or(u32::MAX))
        .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
        .keep_alive_interval(Some(idle))
        .keep_alive_timeout(idle);
    builder
}
