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

/// A response body that fails when the upstream sends no frame for `idle` while the
/// client is waiting for one. The timer starts at the first poll and again at the first
/// poll after each frame, so neither time before the response is sent nor a slow client
/// counts against the upstream; a long stream (SSE) lives as long as it keeps sending.
pub(crate) struct IdleBody<B> {
    inner: B,
    idle: Duration,
    timer: Pin<Box<Sleep>>,
    /// The timer runs from the current wait for a frame.
    armed: bool,
}

impl<B> IdleBody<B> {
    pub(crate) fn new(inner: B, idle: Duration) -> Self {
        Self {
            inner,
            idle,
            timer: Box::pin(tokio::time::sleep(idle)),
            armed: false,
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
        if !this.armed {
            let deadline = tokio::time::Instant::now() + this.idle;
            this.timer.as_mut().reset(deadline);
            this.armed = true;
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                this.armed = false;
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::Waker;

    use super::*;

    /// An upstream body that has a frame only when told to.
    struct Upstream(Arc<AtomicBool>);

    impl Body for Upstream {
        type Data = Bytes;
        type Error = hyper::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, hyper::Error>>> {
            if self.0.swap(false, Ordering::SeqCst) {
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"x")))))
            } else {
                Poll::Pending
            }
        }
    }

    const IDLE: Duration = Duration::from_secs(10);

    fn body() -> (IdleBody<Upstream>, Arc<AtomicBool>) {
        let ready = Arc::new(AtomicBool::new(false));
        (IdleBody::new(Upstream(ready.clone()), IDLE), ready)
    }

    fn poll(body: &mut IdleBody<Upstream>) -> Poll<Option<Result<Frame<Bytes>, ResponseBodyError>>> {
        Pin::new(body).poll_frame(&mut Context::from_waker(Waker::noop()))
    }

    fn is_idle(poll: &Poll<Option<Result<Frame<Bytes>, ResponseBodyError>>>) -> bool {
        matches!(poll, Poll::Ready(Some(Err(ResponseBodyError::Idle))))
    }

    #[tokio::test(start_paused = true)]
    async fn time_before_the_first_poll_does_not_count() {
        let (mut body, _ready) = body();
        tokio::time::advance(IDLE * 2).await;
        assert!(poll(&mut body).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn time_the_client_takes_between_frames_does_not_count() {
        let (mut body, ready) = body();
        ready.store(true, Ordering::SeqCst);
        assert!(matches!(poll(&mut body), Poll::Ready(Some(Ok(_)))));
        tokio::time::advance(IDLE * 2).await;
        assert!(poll(&mut body).is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_upstream_times_out() {
        let (mut body, _ready) = body();
        assert!(poll(&mut body).is_pending());
        tokio::time::advance(IDLE / 2).await;
        assert!(poll(&mut body).is_pending());
        tokio::time::advance(IDLE / 2 + Duration::from_millis(1)).await;
        assert!(is_idle(&poll(&mut body)));
    }
}
