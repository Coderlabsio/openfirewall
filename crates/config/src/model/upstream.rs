use openfirewall_core::{HostName, HostNameError};
use schemars::JsonSchema;
use serde::Deserialize;

use std::path::PathBuf;

use crate::values::{HumanDuration, TargetUrl, UrlPath};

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
    /// HTTP version spoken to the targets.
    #[serde(default)]
    pub protocol: UpstreamProtocol,
    /// TLS settings for `https://` targets.
    #[serde(default)]
    pub tls: UpstreamTls,
    /// Active health checks. Without them every target is always tried.
    #[serde(default)]
    pub health_check: Option<HealthCheck>,
}

/// HTTP version spoken to the targets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    /// HTTP/1.1.
    #[default]
    Http1,
    /// HTTP/2: prior knowledge (h2c) on `http://` and unix targets, ALPN `h2` on `https://`.
    Http2,
}

/// TLS settings for `https://` targets.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UpstreamTls {
    /// PEM file of the CAs that may sign the target's certificate. Default: the public
    /// web PKI roots. Relative to the main file.
    pub ca_file: Option<PathBuf>,
    /// Name checked against the certificate and sent as SNI. Default: the target's host.
    pub server_name: Option<String>,
    /// Whether the certificate is checked. `false` is for tests only: anyone on the path
    /// can then read and change the traffic.
    pub verify: bool,
}

impl Default for UpstreamTls {
    fn default() -> Self {
        Self {
            ca_file: None,
            server_name: None,
            verify: true,
        }
    }
}

/// An active health check: a `GET` sent to each target on a timer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// Path requested.
    pub path: UrlPath,
    /// Time between two checks of a target.
    #[serde(default = "ten_seconds")]
    pub interval: HumanDuration,
    /// Time a check may take.
    #[serde(default = "two_seconds")]
    pub timeout: HumanDuration,
    /// Consecutive failures that take a target out.
    #[serde(default = "three")]
    pub unhealthy_after: u32,
    /// Consecutive successes that put it back.
    #[serde(default = "two")]
    pub healthy_after: u32,
}

fn ten_seconds() -> HumanDuration {
    HumanDuration::from_secs(10)
}

fn two_seconds() -> HumanDuration {
    HumanDuration::from_secs(2)
}

fn three() -> u32 {
    3
}

fn two() -> u32 {
    2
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
    /// Each request goes to the next healthy target.
    #[default]
    RoundRobin,
    /// The first healthy target in list order; the others are standbys.
    FirstHealthy,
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
    /// Longest pause while the response body streams; the response is cut after it.
    pub response_idle: HumanDuration,
    /// The same for `text/event-stream` (SSE), whose events may be far apart. Send a
    /// comment line as a heartbeat more often than this.
    pub event_stream_idle: HumanDuration,
}

impl Default for UpstreamTimeouts {
    fn default() -> Self {
        Self {
            connect: HumanDuration::from_secs(5),
            response_headers: HumanDuration::from_secs(60),
            idle: HumanDuration::from_secs(75),
            response_idle: HumanDuration::from_secs(60),
            event_stream_idle: HumanDuration::from_secs(300),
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
