use http::header::UPGRADE;
use http::{HeaderMap, Method};

/// Whether the request asks to leave HTTP request/response semantics: an `Upgrade` header
/// (RFC 9110 §7.8, e.g. WebSocket) or a `CONNECT` tunnel (RFC 9110 §9.3.6, including
/// HTTP/2 extended CONNECT). OpenFirewall never forwards these.
#[must_use]
pub fn is_upgrade_request(method: &Method, headers: &HeaderMap) -> bool {
    method == Method::CONNECT || headers.contains_key(UPGRADE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let mut upgrade = HeaderMap::new();
        upgrade.insert(UPGRADE, "websocket".parse().unwrap());
        assert!(is_upgrade_request(&Method::GET, &upgrade));
        assert!(is_upgrade_request(&Method::CONNECT, &HeaderMap::new()));
        assert!(!is_upgrade_request(&Method::GET, &HeaderMap::new()));
        assert!(!is_upgrade_request(&Method::OPTIONS, &HeaderMap::new()));
    }
}
