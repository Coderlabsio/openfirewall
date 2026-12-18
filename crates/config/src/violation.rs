use std::fmt;
use std::net::SocketAddr;

/// A rule the configuration breaks. `check` reports all of them at once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Violation {
    /// No listener is declared.
    NoListeners,
    /// A name is not `[a-z0-9][a-z0-9_-]*` (max 64).
    InvalidName {
        /// `listener`, `site` or `upstream`.
        kind: &'static str,
        /// The offending name.
        name: String,
    },
    /// Two items of the same kind share a name.
    DuplicateName {
        /// `listener`, `site` or `upstream`.
        kind: &'static str,
        /// The repeated name.
        name: String,
    },
    /// A listener has no bind address.
    EmptyBind {
        /// Listener name.
        listener: String,
    },
    /// A listener has no protocol.
    NoProtocols {
        /// Listener name.
        listener: String,
    },
    /// The same address is bound twice.
    DuplicateBind {
        /// The address.
        addr: SocketAddr,
    },
    /// Plain HTTP on a public address with no trusted proxy in front.
    PlainHttpOnPublicBind {
        /// Listener name.
        listener: String,
        /// The public address.
        addr: SocketAddr,
    },
    /// `on_untrusted: reject` with an empty `trusted_proxies` would deny everything.
    RejectWithoutTrustedProxies,
    /// `trusted_proxies` is set but `sources` is empty.
    NoIpSources,
    /// A site has no host.
    SiteWithoutHosts {
        /// Site name.
        site: String,
    },
    /// A site names an upstream that does not exist.
    UnknownUpstream {
        /// Site name.
        site: String,
        /// The missing upstream name.
        upstream: String,
    },
    /// An upstream has no target.
    UpstreamWithoutTargets {
        /// Upstream name.
        upstream: String,
    },
    /// A site rule is malformed.
    InvalidRule {
        /// Site name.
        site: String,
        /// Rule name.
        rule: String,
        /// What is wrong.
        problem: String,
    },
    /// A `rules` site declares no rule, so it would deny everything.
    EmptyRules {
        /// Site name.
        site: String,
    },
    /// A `static`/`spa` site's options are malformed.
    InvalidStaticOptions {
        /// Site name.
        site: String,
        /// What is wrong.
        problem: String,
    },
    /// A response template is malformed.
    InvalidTemplate {
        /// Template name.
        template: String,
        /// What is wrong.
        problem: String,
    },
    /// A deny response is malformed.
    InvalidResponse {
        /// Where it is declared (`responses.deny`, `site "api" responses.by_class.forbidden`).
        scope: String,
        /// What is wrong.
        problem: String,
    },
    /// A setting is malformed (upstream TLS, health check, limits, response headers…).
    Invalid {
        /// Where it is declared (`upstream "app" health_check`).
        scope: String,
        /// What is wrong.
        problem: String,
    },
    /// A numeric setting is out of its allowed range.
    OutOfRange {
        /// Dotted field path.
        field: &'static str,
        /// The value given.
        value: u64,
        /// Lowest allowed value.
        min: u64,
        /// Highest allowed value.
        max: u64,
    },
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoListeners => write!(f, "at least one listener is required"),
            Self::InvalidName { kind, name } => {
                write!(f, "{kind} name {name:?} must match [a-z0-9][a-z0-9_-]* (max 64)")
            }
            Self::DuplicateName { kind, name } => write!(f, "{kind} name {name:?} is used twice"),
            Self::EmptyBind { listener } => write!(f, "listener {listener:?} has no bind address"),
            Self::NoProtocols { listener } => write!(f, "listener {listener:?} has no protocols"),
            Self::DuplicateBind { addr } => write!(f, "address {addr} is bound twice"),
            Self::PlainHttpOnPublicBind { listener, addr } => write!(
                f,
                "listener {listener:?} serves plain HTTP on public address {addr}; \
                 bind an internal address, enable TLS, or set client_ip.trusted_proxies"
            ),
            Self::RejectWithoutTrustedProxies => {
                write!(
                    f,
                    "client_ip.on_untrusted is `reject` but trusted_proxies is empty"
                )
            }
            Self::NoIpSources => write!(f, "client_ip.trusted_proxies is set but sources is empty"),
            Self::SiteWithoutHosts { site } => write!(f, "site {site:?} has no hosts"),
            Self::UnknownUpstream { site, upstream } => {
                write!(f, "site {site:?} uses unknown upstream {upstream:?}")
            }
            Self::UpstreamWithoutTargets { upstream } => write!(f, "upstream {upstream:?} has no targets"),
            Self::InvalidRule { site, rule, problem } => {
                write!(f, "site {site:?} rule {rule:?}: {problem}")
            }
            Self::EmptyRules { site } => {
                write!(f, "site {site:?} has policy type `rules` but no rules")
            }
            Self::InvalidStaticOptions { site, problem } => write!(f, "site {site:?} options: {problem}"),
            Self::InvalidTemplate { template, problem } => {
                write!(f, "responses.templates.{template}: {problem}")
            }
            Self::InvalidResponse { scope, problem } | Self::Invalid { scope, problem } => {
                write!(f, "{scope}: {problem}")
            }
            Self::OutOfRange {
                field,
                value,
                min,
                max,
            } => {
                write!(f, "{field} is {value}, must be within {min}..={max}")
            }
        }
    }
}
