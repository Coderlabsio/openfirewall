use schemars::JsonSchema;
use serde::Deserialize;

/// Group of [`Reason`](crate::Reason)s, so responses can be customised per group rather than per
/// internal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReasonClass {
    /// The request does not match anything declared.
    NotDeclared,
    /// The request is malformed or not in canonical form.
    InvalidRequest,
    /// The request exceeds a size limit.
    TooLarge,
    /// Credentials the operation requires are missing.
    Unauthorized,
    /// The client is not allowed.
    Forbidden,
    /// The client sent too many requests.
    RateLimited,
    /// The upstream failed or timed out.
    UpstreamError,
    /// The site is in maintenance mode.
    Maintenance,
}

impl ReasonClass {
    /// Every class, in a stable order.
    pub const ALL: [Self; 8] = [
        Self::NotDeclared,
        Self::InvalidRequest,
        Self::TooLarge,
        Self::Unauthorized,
        Self::Forbidden,
        Self::RateLimited,
        Self::UpstreamError,
        Self::Maintenance,
    ];

    /// Stable `snake_case` name used in logs and configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::InvalidRequest => "invalid_request",
            Self::TooLarge => "too_large",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden => "forbidden",
            Self::RateLimited => "rate_limited",
            Self::UpstreamError => "upstream_error",
            Self::Maintenance => "maintenance",
        }
    }
}
