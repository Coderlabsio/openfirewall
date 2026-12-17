/// Group of [`Reason`](crate::Reason)s, so responses can be customised per group rather than per
/// internal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReasonClass {
    /// The request does not match anything declared.
    NotDeclared,
    /// The client is not allowed.
    Forbidden,
    /// The upstream failed or timed out.
    UpstreamError,
}

impl ReasonClass {
    /// Stable `snake_case` name used in logs and configuration.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotDeclared => "not_declared",
            Self::Forbidden => "forbidden",
            Self::UpstreamError => "upstream_error",
        }
    }
}
