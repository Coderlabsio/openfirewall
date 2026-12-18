use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;
use tokio::time::Sleep;

/// Response body: the upstream's streamed body, or a whole body made here.
pub(crate) type ProxyBody = BoxBody<Bytes, ResponseBodyError>;

/// Why a streamed response body stopped early. Either way the client connection is cut, so
/// the client sees a truncated response rather than a complete-looking one.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ResponseBodyError {
    /// The upstream connection failed mid-body.
    #[error("upstream response body failed: {0}")]
    Upstream(#[from] hyper::Error),
    /// The upstream sent nothing for longer than the idle timeout.
    #[error("upstream response body idle for too long")]
    Idle,
}

/// A response body that fails when no frame arrives for `idle`. The timer restarts with
/// every frame, so a long stream (SSE) lives as long as it keeps sending.
pub(crate) struct IdleBody<B> {
    inner: B,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
}

impl<B> IdleBody<B> {
    pub(crate) fn new(inner: B, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            timer: Box::pin(tokio::time::sleep(idle)),
        }
    }
}

impl<B> Body for IdleBody<B>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Unpin,
{
    type Data = Bytes;
    type Error = ResponseBodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, ResponseBodyError>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                let deadline = tokio::time::Instant::now() + this.idle;
                this.timer.as_mut().reset(deadline);
                Poll::Ready(frame.map(|f| f.map_err(ResponseBodyError::from)))
            }
            Poll::Pending => match this.timer.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Some(Err(ResponseBodyError::Idle))),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Request body sent upstream: checked bytes from the client, whole or streamed.
pub(crate) type UpstreamBody = BoxBody<Bytes, BodyError>;

/// Why the body sent upstream stopped early. Either aborts the upstream request.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BodyError {
    /// Reading from the client failed.
    #[error("client body failed")]
    Client,
    /// The body broke a rule; the upstream must not see the rest of it.
    #[error("request body refused")]
    Refused,
}

pub(crate) fn full(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

pub(crate) fn upstream_full(bytes: Bytes) -> UpstreamBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

/// Frames pushed by the request handler as it checks them.
pub(crate) struct ChannelBody {
    frames: mpsc::Receiver<Result<Frame<Bytes>, BodyError>>,
    hint: SizeHint,
}

impl ChannelBody {
    pub(crate) fn new(frames: mpsc::Receiver<Result<Frame<Bytes>, BodyError>>, length: Option<u64>) -> Self {
        let hint = length.map_or_else(SizeHint::default, SizeHint::with_exact);
        Self { frames, hint }
    }
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.get_mut().frames.poll_recv(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.hint
    }
}
