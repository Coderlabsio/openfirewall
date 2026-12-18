//! Serde types that mirror the YAML files one to one.

mod api_validation;
mod client_ip;
mod global_file;
mod limits;
mod listener;
mod logging;
mod openapi_source;
mod operation_extension;
mod policy;
mod preset;
mod rate_limit;
mod request_limits;
mod response_headers;
mod responses;
mod rule;
mod site;
mod sites_file;
mod static_options;
mod upstream;

pub use api_validation::{ApiValidation, BodyValidation, Oversize, SecurityCheck, UnknownQueryParams};
pub use client_ip::{ClientIp, IpSource, OnUntrusted, ProxyPreset, TrustedProxy};
pub use global_file::GlobalFile;
pub use limits::{Defaults, Limits};
pub use listener::{AlpnProtocol, Listener, ListenerTls, TlsOff, TlsSettings, TlsVersion};
pub use logging::{LogDecisions, LogFormat, LogLevel, Logging};
pub use openapi_source::{OpenApiSource, ServersMode};
pub use operation_extension::{Buffer, OperationExtension};
pub use policy::Policy;
pub use preset::Preset;
pub use rate_limit::{RateKey, RateKeyPart, RateLimit};
pub use request_limits::RequestLimits;
pub use response_headers::{DEFAULT_STRIP_HEADERS, ResponseHeaders, SiteResponseHeaders};
pub use responses::{DenyResponse, Responses, SiteResponses, TemplateFile};
pub use rule::{Rule, RuleAction, RuleMatch};
pub use site::{Site, SiteTls};
pub use sites_file::SitesFile;
pub use static_options::{DEFAULT_EXTENSIONS, QueryPolicy, StaticOptions};
pub use upstream::{
    Balance, HealthCheck, HostHeader, Target, Upstream, UpstreamProtocol, UpstreamTimeouts, UpstreamTls,
};
