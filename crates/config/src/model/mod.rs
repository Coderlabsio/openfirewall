//! Serde types that mirror the YAML files one to one.

mod admin;
mod api_validation;
mod certificates;
mod client_ip;
mod cms;
mod global_file;
mod limits;
mod listener;
mod logging;
mod maintenance;
mod openapi_source;
mod operation_extension;
mod policy;
mod pre_rule;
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
mod web_route;

pub use admin::Admin;
pub use api_validation::{ApiValidation, BodyValidation, Oversize, SecurityCheck, UnknownQueryParams};
pub use certificates::Certificates;
pub use client_ip::{ClientIp, IpSource, OnUntrusted, ProxyPreset, TrustedProxy};
pub use cms::{CmsAdmin, CmsPreset, CmsRestApi};
pub use global_file::GlobalFile;
pub use limits::{Defaults, Limits};
pub use listener::{
    AlpnProtocol, ClientAuth, ClientAuthMode, Listener, ListenerTls, TlsOff, TlsSettings, TlsVersion,
};
pub use logging::{LogDecisions, LogFormat, LogLevel, Logging};
pub use maintenance::Maintenance;
pub use openapi_source::{OpenApiSource, ServersMode};
pub use operation_extension::{Buffer, OperationExtension};
pub use policy::Policy;
pub use pre_rule::{GateAction, GateMatch, HeaderGate, PreRule};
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
pub use web_route::{WebBody, WebRoute};
