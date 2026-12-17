use http::header::{HOST, USER_AGENT};
use http::{Method, Request, Version};

/// The request facts kept for the access log after the request moves upstream.
pub(crate) struct RequestSummary {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) version: Version,
    pub(crate) user_agent: Option<String>,
    /// `:authority` / absolute-form authority, else a single `Host` header.
    pub(crate) authority: Option<String>,
}

impl RequestSummary {
    pub(crate) fn of<B>(request: &Request<B>) -> Self {
        let headers = request.headers();
        Self {
            method: request.method().clone(),
            path: request.uri().path().to_owned(),
            version: request.version(),
            user_agent: headers
                .get(USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned),
            authority: authority(request),
        }
    }
}

/// RFC 9112 §3.2.2: an absolute-form target overrides `Host`. HTTP/2 always carries
/// `:authority` in the URI. A repeated `Host` is ambiguous and yields `None`.
fn authority<B>(request: &Request<B>) -> Option<String> {
    if let Some(authority) = request.uri().authority() {
        return Some(authority.as_str().to_owned());
    }
    let mut hosts = request.headers().get_all(HOST).iter();
    let host = hosts.next()?;
    if hosts.next().is_some() {
        return None;
    }
    host.to_str().ok().map(str::to_owned)
}
