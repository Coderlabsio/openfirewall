//! Serde types that mirror the YAML files one to one.

mod client_ip;
mod global_file;
mod limits;
mod listener;
mod logging;
mod site;
mod sites_file;
mod upstream;

pub use client_ip::{ClientIp, IpSource, OnUntrusted, ProxyPreset, TrustedProxy};
pub use global_file::GlobalFile;
pub use limits::{Defaults, Limits};
pub use listener::{AlpnProtocol, Listener, ListenerTls, TlsOff, TlsSettings, TlsVersion};
pub use logging::{LogDecisions, LogFormat, LogLevel, Logging};
pub use site::{Site, SiteTls};
pub use sites_file::SitesFile;
pub use upstream::{Balance, HostHeader, Target, Upstream, UpstreamTimeouts};
