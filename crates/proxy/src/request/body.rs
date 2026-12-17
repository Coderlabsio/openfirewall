use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};

/// Response body: the upstream's streamed body, or a whole body made here.
pub(crate) type ProxyBody = BoxBody<Bytes, hyper::Error>;

pub(crate) fn full(bytes: Bytes) -> ProxyBody {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}
