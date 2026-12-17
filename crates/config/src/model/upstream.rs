use openfirewall_core::{HostName, HostNameError};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{HumanDuration, TargetUrl};

/// A backend: one or more targets with shared settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    /// Where requests go.
    pub targets: Vec<Target>,
    /// How a target is chosen.
    #[serde(default)]
    pub balance: Balance,
    /// Upstream timeouts.
    #[serde(default)]
    pub timeouts: UpstreamTimeouts,
    /// `Host` header sent upstream: `preserve`, `upstream`, or a fixed value.
    #[serde(default)]
    pub host_header: HostHeader,
}

/// One upstream target.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// `http://host:port` or `unix:///path`.
    pub url: TargetUrl,
}

/// Target selection strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Balance {
    /// Each request goes to the next target.
    #[default]
    RoundRobin,
}

/// Upstream timeouts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamTimeouts {
    /// Time to open a connection.
    pub connect: HumanDuration,
    /// Time from sending the request until the response headers arrive.
    pub response_headers: HumanDuration,
    /// How long an unused pooled connection is kept.
    pub idle: HumanDuration,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect: HumanDuration::from_secs(5),
            response_headers: HumanDuration::from_secs(60),
            idle: HumanDuration::from_secs(75),
        }
    }
}

/// The `Host` header sent upstream.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(try_from = "String")]
#[schemars(with = "String")]
pub enum HostHeader {
    /// Send the client's host unchanged.
    #[default]
    Preserve,
    /// Send the target's `host:port`.
    Upstream,
    /// Send this value (`host` or `host:port`).
    Fixed(String),
}

impl TryFrom<String> for HostHeader {
    type Error = HostNameError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        match text.as_str() {
            "preserve" => Ok(Self::Preserve),
            "upstream" => Ok(Self::Upstream),
            _ => HostName::parse_authority(&text).map(|_| Self::Fixed(text)),
        }
    }
}
