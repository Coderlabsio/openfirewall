/// Why a configuration could not be compiled into a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// Two sites claim the same host or wildcard.
    #[error("host {host:?} is declared by both site {first:?} and site {second:?}")]
    DuplicateHost {
        /// The host or wildcard pattern.
        host: String,
        /// The site that declared it first.
        first: String,
        /// The site that declared it again.
        second: String,
    },
    /// A site names an upstream that does not exist (normally caught by validation).
    #[error("site {site:?} uses unknown upstream {upstream:?}")]
    UnknownUpstream {
        /// The site.
        site: String,
        /// The missing upstream.
        upstream: String,
    },
}
