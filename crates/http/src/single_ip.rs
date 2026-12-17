use std::net::IpAddr;

use http::HeaderMap;
use http::header::HeaderName;

/// Reads a header that must carry exactly one IP address (`CF-Connecting-IP`, `X-Real-IP`).
///
/// Returns `None` if the header is absent, repeated, or not an IP.
#[must_use]
pub fn single_ip_header(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let name = HeaderName::from_static("x-real-ip");
        let cases: [(&[&str], Option<&str>); 5] = [
            (&[], None),
            (&["1.2.3.4"], Some("1.2.3.4")),
            (&[" 2001:db8::1 "], Some("2001:db8::1")),
            (&["1.2.3.4", "5.6.7.8"], None),
            (&["1.2.3.4, 5.6.7.8"], None),
        ];
        for (values, want) in cases {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(&name, value.parse().unwrap());
            }
            assert_eq!(
                single_ip_header(&headers, &name),
                want.map(|ip| ip.parse().unwrap()),
                "{values:?}"
            );
        }
    }
}
