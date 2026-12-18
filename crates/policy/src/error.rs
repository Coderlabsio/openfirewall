use openfirewall_openapi::SpecError;
use openfirewall_responses::ResponsesError;

/// Why a configuration could not be compiled into a snapshot.
#[derive(Debug, thiserror::Error)]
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
    /// A site's OpenAPI document could not be loaded.
    #[error("site {site:?}: {source}")]
    Spec {
        /// The site.
        site: String,
        /// What went wrong.
        source: Box<SpecError>,
    },
    /// A `web` site's routes could not be compiled.
    #[error("site {site:?}: {problem}")]
    Web {
        /// The site.
        site: String,
        /// What is wrong.
        problem: String,
    },
    /// A template or deny response could not be compiled.
    #[error(transparent)]
    Responses(#[from] ResponsesError),
}
