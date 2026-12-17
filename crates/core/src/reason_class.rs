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
    /// The client is not allowed.
    Forbidden,
    /// The upstream failed or timed out.
    UpstreamError,
}

impl ReasonClass {
    /// Every class, in a stable order.
    pub const ALL: [Self; 5] = [
        Self::NotDeclared,
        Self::InvalidRequest,
        Self::TooLarge,
        Self::Forbidden,
        Self::UpstreamError,
    ];

    /// Stable `snake_case` name used in logs and configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::InvalidRequest => "invalid_request",
            Self::TooLarge => "too_large",
            Self::Forbidden => "forbidden",
            Self::UpstreamError => "upstream_error",
        }
    }
}
