use std::net::IpAddr;

use http::HeaderMap;
use http::header::HeaderName;
use ipnet::IpNet;
use openfirewall_config::model::{ClientIp, IpSource, OnUntrusted, TrustedProxy};
use openfirewall_core::Reason;
use openfirewall_http::{forwarded_for_hops, single_ip_header, x_forwarded_for_hops};

use crate::ClientOrigin;
use crate::proxy_preset_ranges::preset_ranges;

static CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
static TRUE_CLIENT_IP: HeaderName = HeaderName::from_static("true-client-ip");
static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");

/// Finds the real client address. Forwarding headers are read only from trusted peers.
#[derive(Debug)]
pub struct ClientIpResolver {
    trusted: Vec<IpNet>,
    sources: Vec<IpSource>,
    on_untrusted: OnUntrusted,
}

impl ClientIpResolver {
    /// Compiles the `client_ip` section.
    #[must_use]
    pub fn new(config: &ClientIp) -> Self {
        let trusted = config
            .trusted_proxies
            .iter()
            .flat_map(|proxy| -> Box<dyn Iterator<Item = IpNet>> {
                match proxy {
                    TrustedProxy::Preset { preset } => Box::new(preset_ranges(*preset)),
                    TrustedProxy::Cidr { cidr } => Box::new(std::iter::once(*cidr)),
                }
            })
            .collect();
        Self {
            trusted,
            sources: config.sources.clone(),
            on_untrusted: config.on_untrusted,
        }
    }

    /// Resolves the client for a request that arrived from `peer`.
    ///
    /// # Errors
    /// Returns [`Reason::IpDenied`] for an untrusted peer under `on_untrusted: reject`.
    pub fn resolve(&self, peer: IpAddr, headers: &HeaderMap) -> Result<ClientOrigin, Reason> {
        // A dual-stack socket reports IPv4 peers as `::ffff:a.b.c.d`.
        let peer = peer.to_canonical();
        if !self.is_trusted(peer) {
            return match self.on_untrusted {
                OnUntrusted::UsePeerAddr => Ok(ClientOrigin {
                    ip: peer,
                    via_trusted_proxy: false,
                }),
                OnUntrusted::Reject => Err(Reason::IpDenied),
            };
        }
        let ip = self
            .sources
            .iter()
            .find_map(|source| self.read_source(*source, headers))
            .unwrap_or(peer);
        Ok(ClientOrigin {
            ip,
            via_trusted_proxy: true,
        })
    }

    fn read_source(&self, source: IpSource, headers: &HeaderMap) -> Option<IpAddr> {
        let ip = match source {
            IpSource::CfConnectingIp => single_ip_header(headers, &CF_CONNECTING_IP),
            IpSource::TrueClientIp => single_ip_header(headers, &TRUE_CLIENT_IP),
            IpSource::XRealIp => single_ip_header(headers, &X_REAL_IP),
            IpSource::XForwardedFor => self.client_in_chain(&x_forwarded_for_hops(headers)?),
            IpSource::Forwarded => self.client_in_chain(&forwarded_for_hops(headers)?),
        };
        ip.map(|ip| ip.to_canonical())
    }

    /// The rightmost untrusted hop: everything to its left was written by the client and
    /// could be forged. If every hop is trusted, the leftmost one is the client.
    fn client_in_chain(&self, hops: &[IpAddr]) -> Option<IpAddr> {
        hops.iter()
            .rev()
            .map(IpAddr::to_canonical)
            .find(|ip| !self.is_trusted(*ip))
            .or_else(|| hops.first().copied())
    }

    /// Whether a peer is in `trusted_proxies`. A dual-stack socket reports IPv4 peers as
    /// `::ffff:a.b.c.d`, which an IPv4 range would otherwise miss.
    #[must_use]
    pub fn is_trusted(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.trusted.iter().any(|net| net.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openfirewall_config::model::ProxyPreset;

    fn resolver(sources: Vec<IpSource>, on_untrusted: OnUntrusted) -> ClientIpResolver {
        ClientIpResolver::new(&ClientIp {
            trusted_proxies: vec![
                TrustedProxy::Preset {
                    preset: ProxyPreset::Cloudflare,
                },
                TrustedProxy::Cidr {
                    cidr: "10.0.0.0/8".parse().unwrap(),
                },
            ],
            sources,
            on_untrusted,
        })
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(HeaderName::from_static(name), value.parse().unwrap());
        }
        map
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    // (peer, headers, expected client, via trusted proxy)
    type Case = (
        &'static str,
        &'static [(&'static str, &'static str)],
        &'static str,
        bool,
    );

    #[test]
    fn table() {
        let xff = resolver(
            vec![IpSource::CfConnectingIp, IpSource::XForwardedFor],
            OnUntrusted::UsePeerAddr,
        );
        let cases: [Case; 8] = [
            // Untrusted peer: headers ignored.
            ("8.8.8.8", &[("x-forwarded-for", "1.1.1.1")], "8.8.8.8", false),
            ("::ffff:8.8.8.8", &[], "8.8.8.8", false),
            // Cloudflare edge: CF-Connecting-IP wins.
            (
                "173.245.48.1",
                &[("cf-connecting-ip", "1.1.1.1"), ("x-forwarded-for", "2.2.2.2")],
                "1.1.1.1",
                true,
            ),
            // Trusted peer, XFF: rightmost untrusted hop, forged left part ignored.
            (
                "10.0.0.5",
                &[("x-forwarded-for", "6.6.6.6, 1.1.1.1, 10.0.0.9")],
                "1.1.1.1",
                true,
            ),
            // Every hop trusted: leftmost.
            (
                "10.0.0.5",
                &[("x-forwarded-for", "10.0.0.7, 10.0.0.9")],
                "10.0.0.7",
                true,
            ),
            // Garbage chain: fall back to the peer.
            (
                "10.0.0.5",
                &[("x-forwarded-for", "1.1.1.1, junk")],
                "10.0.0.5",
                true,
            ),
            // Repeated single-value header is not trusted; falls through to XFF.
            (
                "10.0.0.5",
                &[
                    ("cf-connecting-ip", "1.1.1.1"),
                    ("cf-connecting-ip", "2.2.2.2"),
                    ("x-forwarded-for", "3.3.3.3"),
                ],
                "3.3.3.3",
                true,
            ),
            (
                "::ffff:10.0.0.5",
                &[("x-forwarded-for", "::ffff:1.1.1.1")],
                "1.1.1.1",
                true,
            ),
        ];
        for (peer, pairs, want, trusted) in cases {
            let origin = xff.resolve(ip(peer), &headers(pairs)).unwrap();
            assert_eq!(
                origin,
                ClientOrigin {
                    ip: ip(want),
                    via_trusted_proxy: trusted
                },
                "{peer} {pairs:?}"
            );
        }
    }

    #[test]
    fn forwarded_source() {
        let resolver = resolver(vec![IpSource::Forwarded], OnUntrusted::UsePeerAddr);
        let origin = resolver.resolve(
            ip("10.0.0.5"),
            &headers(&[("forwarded", "for=1.1.1.1, for=10.0.0.2")]),
        );
        assert_eq!(origin.unwrap().ip, ip("1.1.1.1"));
    }

    #[test]
    fn reject_untrusted() {
        let resolver = resolver(vec![IpSource::XForwardedFor], OnUntrusted::Reject);
        assert_eq!(
            resolver.resolve(ip("8.8.8.8"), &HeaderMap::new()),
            Err(Reason::IpDenied)
        );
        assert!(resolver.resolve(ip("2606:4700::1"), &HeaderMap::new()).is_ok());
    }

    #[test]
    fn mapped_ipv4_peers_are_trusted() {
        let resolver = resolver(vec![], OnUntrusted::Reject);
        assert!(resolver.is_trusted(ip("::ffff:10.0.0.1")));
        assert!(!resolver.is_trusted(ip("::ffff:8.8.8.8")));
    }
}
