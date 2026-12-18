use crate::ReasonClass;

/// Why a request was not served by the upstream.
///
/// Codes are stable: they appear in logs and dashboards. Each code maps to exactly one
/// [`ReasonClass`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The `Host` (or `:authority`) matches no site, or a different site than the TLS SNI.
    HostUnknown,
    /// No declared path matches the request path.
    PathNotDeclared,
    /// The path is declared, but not for this method.
    MethodNotAllowed,
    /// A protocol upgrade (`Upgrade` header, WebSocket) or a `CONNECT` tunnel. Never forwarded.
    UpgradeNotAllowed,
    /// An undeclared query parameter, a query string where the site declares none, or a
    /// header or parameter refused by a framework preset.
    ParamUnknown,
    /// A declared parameter is missing, repeated, or does not match its schema.
    ParamInvalid,
    /// The request body has a media type the operation does not declare, or the operation
    /// declares no body.
    ContentTypeNotAllowed,
    /// The request body does not match its schema, cannot be parsed, or is missing.
    BodySchemaInvalid,
    /// The request body is larger than its limit.
    BodyTooLarge,
    /// None of the operation's declared security requirements is present.
    SecurityMissing,
    /// A rate limit was exceeded.
    RateLimited,
    /// The path is not in canonical form (dot segments, `//`, encoded `/`, NUL…).
    NormalizationFailed,
    /// Ambiguous message framing or authority (CL+TE, repeated `Content-Length`…).
    SmugglingSuspected,
    /// The request target is longer than `limits.uri_bytes`.
    UriTooLong,
    /// The client address is not allowed (e.g. a connection from outside `trusted_proxies`
    /// with `on_untrusted: reject`).
    IpDenied,
    /// No connection could be made to the upstream, or it failed mid-request.
    UpstreamUnavailable,
    /// The upstream did not send response headers in time.
    UpstreamTimeout,
}

impl Reason {
    /// Stable `snake_case` code used in logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HostUnknown => "host_unknown",
            Self::PathNotDeclared => "path_not_declared",
            Self::MethodNotAllowed => "method_not_allowed",
            Self::UpgradeNotAllowed => "upgrade_not_allowed",
            Self::ParamUnknown => "param_unknown",
            Self::ParamInvalid => "param_invalid",
            Self::ContentTypeNotAllowed => "content_type_not_allowed",
            Self::BodySchemaInvalid => "body_schema_invalid",
            Self::BodyTooLarge => "body_too_large",
            Self::SecurityMissing => "security_missing",
            Self::RateLimited => "rate_limited",
            Self::NormalizationFailed => "normalization_failed",
            Self::SmugglingSuspected => "smuggling_suspected",
            Self::UriTooLong => "uri_too_long",
            Self::IpDenied => "ip_denied",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::UpstreamTimeout => "upstream_timeout",
        }
    }

    /// The class this reason belongs to.
    #[must_use]
    pub fn class(self) -> ReasonClass {
        match self {
            Self::HostUnknown | Self::PathNotDeclared | Self::MethodNotAllowed | Self::UpgradeNotAllowed => {
                ReasonClass::NotDeclared
            }
            Self::ParamUnknown
            | Self::ParamInvalid
            | Self::ContentTypeNotAllowed
            | Self::BodySchemaInvalid
            | Self::NormalizationFailed
            | Self::SmugglingSuspected => ReasonClass::InvalidRequest,
            Self::UriTooLong | Self::BodyTooLarge => ReasonClass::TooLarge,
            Self::SecurityMissing => ReasonClass::Unauthorized,
            Self::RateLimited => ReasonClass::RateLimited,
            Self::IpDenied => ReasonClass::Forbidden,
            Self::UpstreamUnavailable | Self::UpstreamTimeout => ReasonClass::UpstreamError,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_classes() {
        let cases = [
            (Reason::HostUnknown, "host_unknown", "not_declared"),
            (Reason::PathNotDeclared, "path_not_declared", "not_declared"),
            (Reason::MethodNotAllowed, "method_not_allowed", "not_declared"),
            (Reason::UpgradeNotAllowed, "upgrade_not_allowed", "not_declared"),
            (Reason::ParamUnknown, "param_unknown", "invalid_request"),
            (
                Reason::NormalizationFailed,
                "normalization_failed",
                "invalid_request",
            ),
            (
                Reason::SmugglingSuspected,
                "smuggling_suspected",
                "invalid_request",
            ),
            (Reason::UriTooLong, "uri_too_long", "too_large"),
            (Reason::ParamInvalid, "param_invalid", "invalid_request"),
            (
                Reason::ContentTypeNotAllowed,
                "content_type_not_allowed",
                "invalid_request",
            ),
            (
                Reason::BodySchemaInvalid,
                "body_schema_invalid",
                "invalid_request",
            ),
            (Reason::BodyTooLarge, "body_too_large", "too_large"),
            (Reason::SecurityMissing, "security_missing", "unauthorized"),
            (Reason::RateLimited, "rate_limited", "rate_limited"),
            (Reason::IpDenied, "ip_denied", "forbidden"),
            (
                Reason::UpstreamUnavailable,
                "upstream_unavailable",
                "upstream_error",
            ),
            (Reason::UpstreamTimeout, "upstream_timeout", "upstream_error"),
        ];
        for (reason, code, class) in cases {
            assert_eq!(reason.as_str(), code);
            assert_eq!(reason.class().as_str(), class);
        }
    }
}
