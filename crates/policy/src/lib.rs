//! Compiles a [`Config`](openfirewall_config::Config) into an immutable [`Snapshot`] and
//! evaluates request heads against it. The only I/O is reading specs and templates while
//! compiling.
#![warn(missing_docs)]

mod client_ip_resolver;
mod compile;
mod compiled_site;
mod compiled_upstream;
mod error;
mod evaluate;
mod host_router;
mod proxy_preset_ranges;
mod request_head;
mod route;
mod rule_set;
mod site_policy;
mod snapshot;
mod static_profile;
mod verdict;

pub use client_ip_resolver::ClientIpResolver;
pub use compile::compile;
pub use compiled_site::CompiledSite;
pub use compiled_upstream::CompiledUpstream;
pub use error::PolicyError;
pub use host_router::HostRouter;
pub use request_head::RequestHead;
pub use route::Route;
pub use rule_set::{RuleOutcome, RuleSet};
pub use site_policy::SitePolicy;
pub use snapshot::Snapshot;
pub use static_profile::StaticProfile;
pub use verdict::{ClientOrigin, Verdict};
