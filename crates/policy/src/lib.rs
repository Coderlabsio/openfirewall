//! Compiles a [`Config`](openfirewall_config::Config) into an immutable [`Snapshot`] and
//! evaluates request heads against it. The only I/O is reading specs and templates while
//! compiling.
#![warn(missing_docs)]

mod body_fields;
mod body_inspector;
mod client_ip_resolver;
mod compile;
mod compiled_site;
mod compiled_upstream;
mod error;
mod evaluate;
mod field_scan;
mod gates;
mod host_router;
mod presets;
mod proxy_origin;
mod proxy_preset_ranges;
mod rate_limiter;
mod request_head;
mod response_headers;
mod route;
mod rule_set;
mod site_check;
mod site_policy;
mod snapshot;
mod static_profile;
mod verdict;
mod web_profile;
mod wordpress;

pub use body_inspector::{BodyInspector, BodyRules};
pub use client_ip_resolver::ClientIpResolver;
pub use compile::compile;
pub use compiled_site::CompiledSite;
pub use compiled_upstream::CompiledUpstream;
pub use error::PolicyError;
pub use field_scan::FieldScan;
pub use host_router::HostRouter;
pub use proxy_origin::ProxyOrigin;
pub use rate_limiter::RateLimiter;
pub use request_head::{BodyHint, RequestHead};
pub use response_headers::ResponseHeaderRules;
pub use route::Route;
pub use rule_set::{RuleOutcome, RuleSet, RuleSettings};
pub use site_policy::SitePolicy;
pub use snapshot::Snapshot;
pub use static_profile::StaticProfile;
pub use verdict::{ClientOrigin, Verdict};
pub use web_profile::CompiledWebRoute;
pub use wordpress::CmsArea;
