use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, SizeHint};
use tokio::sync::mpsc;

/// Response body: the upstream's streamed body, or a whole body made here.
pub(crate) type ProxyBody = BoxBody<Bytes, hyper::Error>;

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
