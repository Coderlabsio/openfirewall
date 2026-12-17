use crate::Reason;

/// Outcome of evaluating a request against the active snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The request is forwarded to the site's upstream.
    Allow,
    /// The request is answered by OpenFirewall and never reaches the upstream.
    Deny(Reason),
}

impl Decision {
    /// Stable lowercase name used in logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny(_) => "deny",
        }
    }

    /// The deny reason, if any.
    #[must_use]
    pub fn reason(self) -> Option<Reason> {
        match self {
            Self::Allow => None,
            Self::Deny(reason) => Some(reason),
        }
    }
}
