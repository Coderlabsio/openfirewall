use std::collections::BTreeMap;
use std::path::PathBuf;

use crate::model::{Admin, Certificates, ClientIp, Defaults, Listener, Logging, Responses, Site, Upstream};

/// The complete configuration: the main file merged with its included site files,
/// with `${ENV:…}`/`${FILE:…}` expanded and relative paths made absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Sockets to accept connections on.
    pub listeners: Vec<Listener>,
    /// Client address resolution.
    pub client_ip: ClientIp,
    /// Named backends.
    pub upstreams: BTreeMap<String, Upstream>,
    /// Defaults for every site.
    pub defaults: Defaults,
    /// Global deny responses and templates.
    pub responses: Responses,
    /// Log output.
    pub logging: Logging,
    /// Certificate expiry warnings.
    pub certificates: Certificates,
    /// Metrics and health endpoint.
    pub admin: Option<Admin>,
    /// All sites, main file first, then included files in path order.
    pub sites: Vec<Site>,
    /// Every file read to build this config, for change watching.
    pub files: Vec<PathBuf>,
}
