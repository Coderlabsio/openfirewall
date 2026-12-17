use ipnet::IpNet;
use schemars::JsonSchema;
use serde::Deserialize;

/// How to find the real client address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientIp {
    /// Peers whose forwarding headers are believed.
    #[serde(default)]
    pub trusted_proxies: Vec<TrustedProxy>,
    /// Headers to read the client address from, in order, when the peer is trusted.
    #[serde(default = "default_sources")]
    pub sources: Vec<IpSource>,
    /// What to do with a connection from a peer outside `trusted_proxies`.
    #[serde(default)]
    pub on_untrusted: OnUntrusted,
}

impl Default for ClientIp {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            sources: default_sources(),
            on_untrusted: OnUntrusted::default(),
        }
    }
}

fn default_sources() -> Vec<IpSource> {
    vec![IpSource::XForwardedFor]
}

/// A trusted proxy range: `{ preset: cloudflare }` or `{ cidr: 10.0.0.0/8 }`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum TrustedProxy {
    /// A published list of provider ranges, shipped with the binary.
    Preset {
        /// The provider.
        preset: ProxyPreset,
    },
    /// A CIDR range (`10.0.0.0/8`, `2001:db8::/32`).
    Cidr {
        /// The range.
        #[schemars(with = "String")]
        cidr: IpNet,
    },
}

/// Providers whose ranges ship with the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPreset {
    /// <https://www.cloudflare.com/ips/>
    Cloudflare,
}

/// A header carrying the client address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum IpSource {
    /// `CF-Connecting-IP` (Cloudflare).
    CfConnectingIp,
    /// `True-Client-IP` (Akamai, Cloudflare Enterprise).
    TrueClientIp,
    /// `X-Real-IP` (nginx convention).
    XRealIp,
    /// `X-Forwarded-For`, read right to left, skipping trusted hops.
    XForwardedFor,
    /// `Forwarded: for=` (RFC 7239), read right to left, skipping trusted hops.
    Forwarded,
}

/// Policy for peers outside `trusted_proxies`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnUntrusted {
    /// Use the TCP peer address and ignore forwarding headers.
    #[default]
    UsePeerAddr,
    /// Deny the request (`ip_denied`).
    Reject,
}
