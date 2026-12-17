use http::header::USER_AGENT;
use http::{Method, Request, Version};
use openfirewall_http::request_authority;

/// The request facts kept for the access log after the request moves upstream.
pub(crate) struct RequestSummary {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) version: Version,
    pub(crate) user_agent: Option<String>,
    /// `:authority` / absolute-form authority, else the `Host` header. `None` if absent or
    /// ambiguous (the policy then refuses the request).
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
            authority: request_authority(request.uri(), headers)
                .ok()
                .flatten()
                .map(str::to_owned),
        }
    }
}
