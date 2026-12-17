use std::path::PathBuf;

use schemars::JsonSchema;
use serde::Deserialize;

use openfirewall_core::Mode;

use super::{Policy, SiteResponses};
use crate::values::{HostPattern, UpstreamRef};

/// A protected application, selected by host.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Site {
    /// Unique name, used in logs.
    pub name: String,
    /// Hosts served by this site.
    pub hosts: Vec<HostPattern>,
    /// Certificate for TLS listeners. Paths are relative to the file that declares the site.
    #[serde(default)]
    pub tls: Option<SiteTls>,
    /// Upstream name or direct target URL.
    pub upstream: UpstreamRef,
    /// `enforce` or `monitor`. Default: `defaults.mode`.
    #[serde(default)]
    pub mode: Option<Mode>,
    /// What the site lets through.
    pub policy: Policy,
    /// Deny responses for this site.
    #[serde(default)]
    pub responses: SiteResponses,
}

/// PEM certificate chain and private key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SiteTls {
    /// PEM certificate chain, leaf first.
    pub cert_file: PathBuf,
    /// PEM private key (PKCS#8, PKCS#1 or SEC1).
    pub key_file: PathBuf,
}
