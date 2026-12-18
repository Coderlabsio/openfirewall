use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::Deserialize;

use super::{Admin, Certificates, ClientIp, Defaults, Listener, Logging, Responses, Site, Upstream};

/// The main file (`openfirewall.yml`).
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GlobalFile {
    /// Format version. Must be `1`.
    pub version: u32,
    /// Sockets to accept connections on.
    #[serde(default)]
    pub listeners: Vec<Listener>,
    /// How to find the real client address behind CDNs and proxies.
    #[serde(default)]
    pub client_ip: ClientIp,
    /// Named backends that sites can refer to.
    #[serde(default)]
    pub upstreams: BTreeMap<String, Upstream>,
    /// Defaults for every site.
    #[serde(default)]
    pub defaults: Defaults,
    /// Deny responses and their templates.
    #[serde(default)]
    pub responses: Responses,
    /// Log output.
    #[serde(default)]
    pub logging: Logging,
    /// Certificate expiry warnings.
    #[serde(default)]
    pub certificates: Certificates,
    /// Metrics and health endpoint.
    #[serde(default)]
    pub admin: Option<Admin>,
    /// Glob patterns of site files, relative to this file (`sites/*.yml`).
    #[serde(default)]
    pub include: Vec<String>,
    /// Sites declared inline.
    #[serde(default)]
    pub sites: Vec<Site>,
}
