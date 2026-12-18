use std::net::SocketAddr;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::Deserialize;

/// A set of sockets sharing protocol and TLS settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    /// Unique name, used in logs.
    pub name: String,
    /// Addresses to bind (`0.0.0.0:443`, `[::]:443`, `127.0.0.1:8080`).
    pub bind: Vec<SocketAddr>,
    /// HTTP versions offered via ALPN (TLS) or accepted (plain HTTP).
    #[serde(default = "default_protocols")]
    pub protocols: Vec<AlpnProtocol>,
    /// TLS settings, or `off` for plain HTTP behind a trusted proxy or on an internal address.
    #[serde(default)]
    pub tls: ListenerTls,
    /// Every connection starts with a PROXY protocol header (v1 or v2) from a load balancer
    /// in `client_ip.trusted_proxies`; its source address is the client. Connections from
    /// other peers, or without the header, are closed.
    #[serde(default)]
    pub proxy_protocol: bool,
}

fn default_protocols() -> Vec<AlpnProtocol> {
    vec![AlpnProtocol::H2, AlpnProtocol::Http11]
}

/// HTTP version identifiers, as in ALPN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum AlpnProtocol {
    /// HTTP/2.
    #[serde(rename = "h2")]
    H2,
    /// HTTP/1.1.
    #[serde(rename = "http/1.1")]
    Http11,
}

/// `tls: off`, or TLS settings.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ListenerTls {
    /// Plain HTTP.
    Off(TlsOff),
    /// TLS with certificates taken from the sites, chosen by SNI.
    On(TlsSettings),
}

impl Default for ListenerTls {
    fn default() -> Self {
        Self::On(TlsSettings::default())
    }
}

impl ListenerTls {
    /// The TLS settings, or `None` for plain HTTP.
    #[must_use]
    pub fn settings(&self) -> Option<&TlsSettings> {
        match self {
            Self::Off(_) => None,
            Self::On(settings) => Some(settings),
        }
    }
}

/// The literal `off`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum TlsOff {
    /// Plain HTTP.
    Off,
}

/// TLS listener settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsSettings {
    /// Lowest TLS version accepted.
    #[serde(default)]
    pub min_version: TlsVersion,
    /// Client certificates (mTLS), e.g. a CDN's authenticated origin pulls.
    #[serde(default)]
    pub client_auth: ClientAuth,
}

/// Whether clients present certificates, and who must have signed them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientAuth {
    /// `off`, `optional` (a certificate, if sent, must verify; sites gate on it with
    /// `require_client_cert`) or `required` (no certificate, no handshake).
    #[serde(default)]
    pub mode: ClientAuthMode,
    /// PEM file with the CA certificates client certificates must chain to. Relative to
    /// the main file. Read at startup.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
}

/// See [`ClientAuth::mode`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMode {
    /// No client certificates.
    #[default]
    Off,
    /// Asked for, not required.
    Optional,
    /// Required.
    Required,
}

/// A TLS protocol version. Write it quoted (`"1.2"`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
pub enum TlsVersion {
    /// TLS 1.2.
    #[default]
    #[serde(rename = "1.2")]
    V1_2,
    /// TLS 1.3.
    #[serde(rename = "1.3")]
    V1_3,
}
