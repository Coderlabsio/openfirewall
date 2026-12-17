use std::net::IpAddr;

use http::HeaderMap;
use http::header::{FORWARDED, HeaderName, HeaderValue};

use crate::Proto;

static X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
static X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
static X_FORWARDED_PORT: HeaderName = HeaderName::from_static("x-forwarded-port");
static X_FORWARDED_PREFIX: HeaderName = HeaderName::from_static("x-forwarded-prefix");
static X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
static X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
static TRUE_CLIENT_IP: HeaderName = HeaderName::from_static("true-client-ip");

/// The facts OpenFirewall vouches for, sent upstream in place of whatever the client claimed.
#[derive(Debug, Clone, Copy)]
pub struct ForwardingHeaders<'a> {
    /// The resolved client address.
    pub client_ip: IpAddr,
    /// The scheme the client used.
    pub proto: Proto,
    /// The host the client asked for (`host` or `host:port`).
    pub host: &'a str,
    /// This request's id.
    pub request_id: &'a str,
    /// Whether the peer is a trusted proxy. If not, provider headers such as
    /// `CF-Connecting-IP` are spoofed and are removed.
    pub via_trusted_proxy: bool,
}

impl ForwardingHeaders<'_> {
    /// Drops client-supplied forwarding headers and writes fresh ones.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in [
            &X_FORWARDED_FOR,
            &X_FORWARDED_HOST,
            &X_FORWARDED_PROTO,
            &X_FORWARDED_PORT,
            &X_FORWARDED_PREFIX,
            &X_REAL_IP,
            &X_REQUEST_ID,
        ] {
            headers.remove(name);
        }
        headers.remove(FORWARDED);
        if !self.via_trusted_proxy {
            headers.remove(&CF_CONNECTING_IP);
            headers.remove(&TRUE_CLIENT_IP);
        }

        let ip = self.client_ip.to_string();
        let proto = self.proto.as_str();
        insert(headers, &X_FORWARDED_FOR, &ip);
        insert(headers, &X_REAL_IP, &ip);
        insert(headers, &X_FORWARDED_PROTO, proto);
        insert(headers, &X_FORWARDED_HOST, self.host);
        insert(headers, &X_REQUEST_ID, self.request_id);
        insert(headers, &FORWARDED, &self.forwarded_value(proto));
    }

    /// RFC 7239 §4: IPv6 addresses and hosts with `:` must be quoted.
    fn forwarded_value(&self, proto: &str) -> String {
        let host = self.host;
        match self.client_ip {
            IpAddr::V4(ip) => format!("for={ip};proto={proto};host=\"{host}\""),
            IpAddr::V6(ip) => format!("for=\"[{ip}]\";proto={proto};host=\"{host}\""),
        }
    }
}

/// Inserts a header; values that are not valid header text are skipped rather than forwarded.
fn insert(headers: &mut HeaderMap, name: &HeaderName, value: &str) {
    if let Ok(value) = HeaderValue::from_str(value) {
        headers.insert(name.clone(), value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spoofed() -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-for", "6.6.6.6"),
            ("x-forwarded-host", "evil"),
            ("x-real-ip", "6.6.6.6"),
            ("forwarded", "for=6.6.6.6"),
            ("x-request-id", "client-chosen"),
            ("cf-connecting-ip", "6.6.6.6"),
            ("accept", "*/*"),
        ] {
            headers.append(HeaderName::from_static(name), value.parse().unwrap());
        }
        headers
    }

    #[test]
    fn replaces_client_supplied_values() {
        let mut headers = spoofed();
        let forwarding = ForwardingHeaders {
            client_ip: "2001:db8::1".parse().unwrap(),
            proto: Proto::Https,
            host: "api.example.com",
            request_id: "rid",
            via_trusted_proxy: false,
        };
        forwarding.apply(&mut headers);
        assert_eq!(headers["x-forwarded-for"], "2001:db8::1");
        assert_eq!(headers["x-real-ip"], "2001:db8::1");
        assert_eq!(headers["x-forwarded-proto"], "https");
        assert_eq!(headers["x-forwarded-host"], "api.example.com");
        assert_eq!(headers["x-request-id"], "rid");
        assert_eq!(
            headers["forwarded"],
            "for=\"[2001:db8::1]\";proto=https;host=\"api.example.com\""
        );
        assert!(!headers.contains_key("cf-connecting-ip"));
        assert_eq!(headers.get_all("x-forwarded-for").iter().count(), 1);
        assert_eq!(headers["accept"], "*/*");
    }

    #[test]
    fn keeps_provider_headers_from_trusted_proxy() {
        let mut headers = spoofed();
        let forwarding = ForwardingHeaders {
            client_ip: "1.2.3.4".parse().unwrap(),
            proto: Proto::Http,
            host: "x.com:8080",
            request_id: "rid",
            via_trusted_proxy: true,
        };
        forwarding.apply(&mut headers);
        assert_eq!(headers["cf-connecting-ip"], "6.6.6.6");
        assert_eq!(headers["forwarded"], "for=1.2.3.4;proto=http;host=\"x.com:8080\"");
    }
}
