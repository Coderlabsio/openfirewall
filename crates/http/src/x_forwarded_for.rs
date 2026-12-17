use std::net::IpAddr;

use http::HeaderMap;
use http::header::HeaderName;

use crate::hop_list::{MAX_HOPS, parse_hop};

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");

/// The addresses in every `X-Forwarded-For` header, client first.
///
/// Returns `None` when the header is absent, any entry is not an IP, or the chain is longer
/// than [`MAX_HOPS`]: a chain that cannot be read whole is not used at all.
#[must_use]
pub fn x_forwarded_for_hops(headers: &HeaderMap) -> Option<Vec<IpAddr>> {
    let mut hops = Vec::new();
    // Multiple header lines form one comma-separated list (RFC 9110 §5.3).
    for value in headers.get_all(&X_FORWARDED_FOR) {
        for entry in value.to_str().ok()?.split(',') {
            if hops.len() == MAX_HOPS {
                return None;
            }
            hops.push(parse_hop(entry)?);
        }
    }
    (!hops.is_empty()).then_some(hops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append(&X_FORWARDED_FOR, value.parse().unwrap());
        }
        map
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|ip| ip.parse().unwrap()).collect()
    }

    #[test]
    fn table() {
        let cases: [(&[&str], Option<&[&str]>); 7] = [
            (&[], None),
            (&["1.1.1.1"], Some(&["1.1.1.1"])),
            (&["1.1.1.1, 10.0.0.1"], Some(&["1.1.1.1", "10.0.0.1"])),
            (
                &["1.1.1.1", "10.0.0.1,10.0.0.2"],
                Some(&["1.1.1.1", "10.0.0.1", "10.0.0.2"]),
            ),
            (&["1.1.1.1, nope"], None),
            (&["1.1.1.1,,10.0.0.1"], None),
            (&[""], None),
        ];
        for (input, want) in cases {
            assert_eq!(x_forwarded_for_hops(&headers(input)), want.map(ips), "{input:?}");
        }
    }

    #[test]
    fn too_many_hops() {
        let long = vec!["10.0.0.1"; MAX_HOPS + 1].join(",");
        assert_eq!(x_forwarded_for_hops(&headers(&[&long])), None);
        let max = vec!["10.0.0.1"; MAX_HOPS].join(",");
        assert_eq!(
            x_forwarded_for_hops(&headers(&[&max])).map(|h| h.len()),
            Some(MAX_HOPS)
        );
    }
}
