use crate::Reason;

/// Outcome of evaluating a request against the active snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The request is forwarded to the site's upstream.
    Allow,
    /// The request would be denied, but the site is in `monitor` mode: it is forwarded and
    /// logged as `would_deny`.
    WouldDeny(Reason),
    /// The request is answered by OpenFirewall and never reaches the upstream.
    Deny(Reason),
}

impl Decision {
    /// Stable lowercase name used in logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::WouldDeny(_) => "would_deny",
            Self::Deny(_) => "deny",
        }
    }

    /// The deny reason, if any (also for `would_deny`).
    #[must_use]
    pub fn reason(self) -> Option<Reason> {
        match self {
            Self::Allow => None,
            Self::WouldDeny(reason) | Self::Deny(reason) => Some(reason),
        }
    }

    /// Whether the request goes to the upstream.
    #[must_use]
    pub fn forwards(self) -> bool {
        !matches!(self, Self::Deny(_))
    }
}
