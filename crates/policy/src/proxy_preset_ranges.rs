use ipnet::IpNet;
use openfirewall_config::model::ProxyPreset;

/// Published at <https://www.cloudflare.com/ips-v4> and <https://www.cloudflare.com/ips-v6>.
const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// The ranges shipped for a provider.
pub(crate) fn preset_ranges(preset: ProxyPreset) -> impl Iterator<Item = IpNet> {
    let ranges = match preset {
        ProxyPreset::Cloudflare => CLOUDFLARE,
    };
    // Every entry is checked by the test below, so nothing is silently dropped.
    ranges.iter().filter_map(|range| range.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_range_parses() {
        assert_eq!(preset_ranges(ProxyPreset::Cloudflare).count(), CLOUDFLARE.len());
    }
}
