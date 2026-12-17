//! Compiles a [`Config`](openfirewall_config::Config) into an immutable [`Snapshot`] and
//! evaluates request heads against it. No I/O.
#![warn(missing_docs)]

mod admission;
mod client_ip_resolver;
mod compile;
mod compiled_site;
mod compiled_upstream;
mod error;
mod host_router;
mod proxy_preset_ranges;
mod request_head;
mod snapshot;

pub use admission::{Admission, ClientOrigin};
pub use client_ip_resolver::ClientIpResolver;
pub use compile::compile;
pub use compiled_site::CompiledSite;
pub use compiled_upstream::CompiledUpstream;
pub use error::PolicyError;
pub use host_router::HostRouter;
pub use request_head::RequestHead;
pub use snapshot::Snapshot;
