//! PROXY protocol v1 and v2 headers (haproxy.org/download/2.9/doc/proxy-protocol.txt).
//! Only the source address is read; TLVs are skipped.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// The v2 signature, the first 12 bytes of a v2 header.
pub const PROXY_V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// Longest v1 line, CRLF included (spec §2.1).
pub const PROXY_V1_MAX: usize = 107;
/// Longest v2 address block accepted (TLVs included). The spec allows 65535; real load
/// balancers send far less, and every input has a limit.
pub const PROXY_V2_MAX_BODY: usize = 4096;

/// What a well-formed PROXY header says about the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyAddress {
    /// The client's address.
    Client(SocketAddr),
    /// v2 `LOCAL`: the balancer's own connection (a health check), with no client behind.
    Local,
    /// v1 `UNKNOWN`, or a v2 `PROXY` with an unspecified or Unix family: a client whose
    /// address is not given.
    Unknown,
}

/// Why a PROXY header was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProxyHeaderError {
    /// Not a PROXY header, or not well formed.
    #[error("malformed PROXY protocol header")]
    Malformed,
    /// The v2 address block is longer than [`PROXY_V2_MAX_BODY`].
    #[error("PROXY protocol v2 header too long")]
    TooLong,
}

/// Parses a v1 line (`PROXY TCP4 192.0.2.1 198.51.100.1 51000 443\r\n`).
///
/// # Errors
/// [`ProxyHeaderError::Malformed`] for anything but `TCP4`, `TCP6` or `UNKNOWN`.
pub fn parse_proxy_v1(line: &[u8]) -> Result<ProxyAddress, ProxyHeaderError> {
    let bad = ProxyHeaderError::Malformed;
    if line.len() > PROXY_V1_MAX {
        return Err(bad);
    }
    let text = std::str::from_utf8(line).map_err(|_| bad)?;
    let text = text.strip_suffix("\r\n").ok_or(bad)?;
    let mut fields = text.split(' ');
    if fields.next() != Some("PROXY") {
        return Err(bad);
    }
    let family = fields.next().ok_or(bad)?;
    if family == "UNKNOWN" {
        return Ok(ProxyAddress::Unknown);
    }
    let parts: Vec<&str> = fields.collect();
    let [source, _destination, port, _destination_port] = parts[..] else {
        return Err(bad);
    };
    let ip: IpAddr = match family {
        "TCP4" => IpAddr::V4(source.parse().map_err(|_| bad)?),
        "TCP6" => IpAddr::V6(source.parse().map_err(|_| bad)?),
        _ => return Err(bad),
    };
    // Ports are plain decimal, no sign or leading zero.
    if port.starts_with(['+', '0']) && port != "0" {
        return Err(bad);
    }
    let port: u16 = port.parse().map_err(|_| bad)?;
    Ok(ProxyAddress::Client(SocketAddr::new(ip, port)))
}

/// Reads the fixed 16-byte v2 prefix: returns the length of the address block to read next.
///
/// # Errors
/// On a bad signature, version or command, or a block over [`PROXY_V2_MAX_BODY`].
pub fn proxy_v2_body_len(prefix: &[u8; 16]) -> Result<usize, ProxyHeaderError> {
    if prefix[..12] != PROXY_V2_SIGNATURE || prefix[12] >> 4 != 2 || prefix[12] & 0x0f > 1 {
        return Err(ProxyHeaderError::Malformed);
    }
    let len = usize::from(u16::from_be_bytes([prefix[14], prefix[15]]));
    if len > PROXY_V2_MAX_BODY {
        return Err(ProxyHeaderError::TooLong);
    }
    Ok(len)
}

/// The source of a v2 header, from its prefix and address block.
///
/// # Errors
/// [`ProxyHeaderError::Malformed`] for a family the spec does not define (§2.2: the high
/// nibble 0–3, the low one 0–2), or a block shorter than its family needs.
pub fn parse_proxy_v2(prefix: &[u8; 16], body: &[u8]) -> Result<ProxyAddress, ProxyHeaderError> {
    let command = prefix[12] & 0x0f;
    // 0 is LOCAL: the balancer's own connection, with no client behind it.
    if command == 0 {
        return Ok(ProxyAddress::Local);
    }
    let bad = ProxyHeaderError::Malformed;
    match prefix[13] {
        // TCP or UDP over IPv4: src(4) dst(4) sport(2) dport(2).
        0x11 | 0x12 => {
            let block: &[u8; 12] = body.get(..12).and_then(|b| b.try_into().ok()).ok_or(bad)?;
            let ip = Ipv4Addr::new(block[0], block[1], block[2], block[3]);
            Ok(ProxyAddress::Client(SocketAddr::new(
                ip.into(),
                u16::from_be_bytes([block[8], block[9]]),
            )))
        }
        // TCP or UDP over IPv6: src(16) dst(16) sport(2) dport(2).
        0x21 | 0x22 => {
            let block: &[u8; 36] = body.get(..36).and_then(|b| b.try_into().ok()).ok_or(bad)?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&block[..16]);
            let port = u16::from_be_bytes([block[32], block[33]]);
            Ok(ProxyAddress::Client(SocketAddr::new(
                Ipv6Addr::from(octets).into(),
                port,
            )))
        }
        // AF_UNSPEC, and AF_UNIX stream or datagram: no IP address to use.
        0x00 | 0x31 | 0x32 => Ok(ProxyAddress::Unknown),
        _ => Err(bad),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1() {
        let ok = parse_proxy_v1(b"PROXY TCP4 192.0.2.1 198.51.100.1 51000 443\r\n");
        assert_eq!(ok, Ok(ProxyAddress::Client("192.0.2.1:51000".parse().unwrap())));
        let ok6 = parse_proxy_v1(b"PROXY TCP6 2001:db8::1 2001:db8::2 1 443\r\n");
        assert_eq!(ok6, Ok(ProxyAddress::Client("[2001:db8::1]:1".parse().unwrap())));
        assert_eq!(parse_proxy_v1(b"PROXY UNKNOWN\r\n"), Ok(ProxyAddress::Unknown));
        for bad in [
            &b"PROXY TCP4 192.0.2.1 198.51.100.1 51000 443\n"[..],
            b"PROXY TCP4 2001:db8::1 198.51.100.1 1 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.1 0051 443\r\n",
            b"PROXY TCP4 192.0.2.1 198.51.100.1 70000 443\r\n",
            b"PROXY TCP4 192.0.2.1 51000 443\r\n",
            b"GET / HTTP/1.1\r\n",
        ] {
            assert_eq!(parse_proxy_v1(bad), Err(ProxyHeaderError::Malformed), "{bad:?}");
        }
    }

    fn prefix(command: u8, family: u8, len: u16) -> [u8; 16] {
        let mut prefix = [0u8; 16];
        prefix[..12].copy_from_slice(&PROXY_V2_SIGNATURE);
        prefix[12] = 0x20 | command;
        prefix[13] = family;
        prefix[14..].copy_from_slice(&len.to_be_bytes());
        prefix
    }

    #[test]
    fn v2() {
        let p = prefix(1, 0x11, 12);
        assert_eq!(proxy_v2_body_len(&p), Ok(12));
        let body = [192, 0, 2, 1, 10, 0, 0, 1, 0xc3, 0x50, 1, 187];
        assert_eq!(
            parse_proxy_v2(&p, &body),
            Ok(ProxyAddress::Client("192.0.2.1:50000".parse().unwrap()))
        );
        assert_eq!(parse_proxy_v2(&p, &body[..8]), Err(ProxyHeaderError::Malformed));
        assert_eq!(
            parse_proxy_v2(&prefix(0, 0x11, 12), &body),
            Ok(ProxyAddress::Local)
        );
        for family in [0x00, 0x31, 0x32] {
            let unknown = parse_proxy_v2(&prefix(1, family, 12), &body);
            assert_eq!(unknown, Ok(ProxyAddress::Unknown), "{family:#x}");
        }
        for family in [0x13, 0x41, 0x10, 0x20, 0x30, 0x01, 0x02] {
            let bad = parse_proxy_v2(&prefix(1, family, 12), &body);
            assert_eq!(bad, Err(ProxyHeaderError::Malformed), "{family:#x}");
        }
        assert_eq!(
            proxy_v2_body_len(&prefix(1, 0x11, 5000)),
            Err(ProxyHeaderError::TooLong)
        );
        let mut bad_version = prefix(1, 0x11, 12);
        bad_version[12] = 0x11;
        assert_eq!(proxy_v2_body_len(&bad_version), Err(ProxyHeaderError::Malformed));
        assert_eq!(
            proxy_v2_body_len(&prefix(2, 0x11, 12)),
            Err(ProxyHeaderError::Malformed)
        );
    }
}
