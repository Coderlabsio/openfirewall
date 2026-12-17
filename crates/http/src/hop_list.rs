use std::net::{IpAddr, SocketAddr};

/// Most addresses read from one forwarding header. Longer chains are refused.
pub const MAX_HOPS: usize = 32;

/// Parses one hop: a bare IP, `ip:port` or `[ipv6]:port`.
pub(crate) fn parse_hop(text: &str) -> Option<IpAddr> {
    let text = text.trim_matches([' ', '\t']);
    text.parse::<IpAddr>()
        .or_else(|_| text.parse::<SocketAddr>().map(|addr| addr.ip()))
        .ok()
        .or_else(|| text.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hop_table() {
        let ok = [
            ("1.2.3.4", "1.2.3.4"),
            (" 1.2.3.4 ", "1.2.3.4"),
            ("1.2.3.4:5678", "1.2.3.4"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("[2001:db8::1]:443", "2001:db8::1"),
        ];
        for (input, want) in ok {
            assert_eq!(parse_hop(input), Some(want.parse().unwrap()), "{input}");
        }
        for bad in ["", "unknown", "_hidden", "1.2.3", "1.2.3.4:x", "example.com"] {
            assert_eq!(parse_hop(bad), None, "{bad}");
        }
    }
}
