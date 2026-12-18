use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::PathBuf;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// Where an upstream target listens: `http://host[:port]`, `https://host[:port]` or
/// `unix:///absolute/path`.
///
/// No path, query or credentials: the request path is forwarded unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub enum TargetUrl {
    /// Plain HTTP over TCP. `authority` always includes the port.
    Http {
        /// `host:port`, with IPv6 hosts in brackets.
        authority: String,
    },
    /// HTTP over TLS. `authority` always includes the port.
    Https {
        /// `host:port`, with IPv6 hosts in brackets.
        authority: String,
    },
    /// Plain HTTP/1.1 over a unix domain socket.
    Unix {
        /// Absolute socket path.
        path: PathBuf,
    },
}

/// Why a target URL is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TargetUrlError {
    /// The scheme is not `http://`, `https://` or `unix://`.
    #[error("target {0:?} must start with http://, https:// or unix://")]
    Scheme(String),
    /// The URL has a path, query, fragment or credentials.
    #[error("target {0:?} must not contain a path, query, fragment or credentials")]
    Extra(String),
    /// The host or port is malformed.
    #[error("target {0:?} has an invalid host or port")]
    Authority(String),
    /// The unix socket path is not absolute.
    #[error("unix target {0:?} needs an absolute path (unix:///run/app.sock)")]
    UnixPath(String),
}

/// Longest host accepted in a target, same as a DNS name.
const MAX_HOST_LEN: usize = 253;
const HTTP_DEFAULT_PORT: u16 = 80;
const HTTPS_DEFAULT_PORT: u16 = 443;

impl TargetUrl {
    /// Parses a target URL.
    ///
    /// # Errors
    /// Returns [`TargetUrlError`] if the URL is not one of the accepted forms.
    pub fn parse(input: &str) -> Result<Self, TargetUrlError> {
        if let Some(path) = input.strip_prefix("unix://") {
            return parse_unix(input, path);
        }
        let (rest, tls) = match (input.strip_prefix("http://"), input.strip_prefix("https://")) {
            (Some(rest), _) => (rest, false),
            (None, Some(rest)) => (rest, true),
            (None, None) => return Err(TargetUrlError::Scheme(input.to_owned())),
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@']) {
            return Err(TargetUrlError::Extra(input.to_owned()));
        }
        let default_port = if tls {
            HTTPS_DEFAULT_PORT
        } else {
            HTTP_DEFAULT_PORT
        };
        let authority = parse_authority(authority, default_port)
            .ok_or_else(|| TargetUrlError::Authority(input.to_owned()))?;
        Ok(if tls {
            Self::Https { authority }
        } else {
            Self::Http { authority }
        })
    }

    /// `host:port` for TCP targets.
    #[must_use]
    pub fn authority(&self) -> Option<&str> {
        match self {
            Self::Http { authority } | Self::Https { authority } => Some(authority),
            Self::Unix { .. } => None,
        }
    }

    /// The host of a TCP target, without brackets or port: the TLS server name.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        let authority = self.authority()?;
        let (host, _) = authority.rsplit_once(':')?;
        Some(host.trim_start_matches('[').trim_end_matches(']'))
    }

    /// Whether the target uses TLS.
    #[must_use]
    pub fn is_tls(&self) -> bool {
        matches!(self, Self::Https { .. })
    }
}

fn parse_unix(input: &str, path: &str) -> Result<TargetUrl, TargetUrlError> {
    if !path.starts_with('/') || path.contains(['?', '#']) || path.len() < 2 {
        return Err(TargetUrlError::UnixPath(input.to_owned()));
    }
    Ok(TargetUrl::Unix {
        path: PathBuf::from(path),
    })
}

/// Returns `host:port` with the default port filled in, or `None` if malformed.
fn parse_authority(authority: &str, default_port: u16) -> Option<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        ip.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => default_port,
            _ => parse_port(after.strip_prefix(':')?)?,
        };
        return Some(format!("[{ip}]:{port}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, parse_port(port)?),
        None => (authority, default_port),
    };
    valid_host(host).then(|| format!("{}:{port}", host.to_ascii_lowercase()))
}

fn parse_port(port: &str) -> Option<u16> {
    port.parse::<u16>().ok().filter(|port| *port != 0)
}

/// Upstream hosts are resolved by the system resolver, so this is looser than
/// [`openfirewall_core::HostName`]: container names may contain `_`.
fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= MAX_HOST_LEN
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

impl TryFrom<String> for TargetUrl {
    type Error = TargetUrlError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for TargetUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http { authority } => write!(f, "http://{authority}"),
            Self::Https { authority } => write!(f, "https://{authority}"),
            Self::Unix { path } => write!(f, "unix://{}", path.display()),
        }
    }
}

impl JsonSchema for TargetUrl {
    fn schema_name() -> Cow<'static, str> {
        "TargetUrl".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "http://host[:port], https://host[:port] or unix:///absolute/socket/path",
            "type": "string",
            "pattern": "^(https?://[^/?#@]+/?|unix:///.+)$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let ok = [
            ("http://app:8080", "http://app:8080"),
            ("http://App_1/", "http://app_1:80"),
            ("http://10.0.0.1", "http://10.0.0.1:80"),
            ("http://[::1]:9000", "http://[::1]:9000"),
            ("http://[::1]", "http://[::1]:80"),
            ("unix:///run/app.sock", "unix:///run/app.sock"),
            ("https://app", "https://app:443"),
            ("https://[::1]", "https://[::1]:443"),
        ];
        for (input, want) in ok {
            assert_eq!(TargetUrl::parse(input).unwrap().to_string(), want, "{input}");
        }
        let https = TargetUrl::parse("https://[::1]:8443").unwrap();
        assert_eq!((https.host(), https.is_tls()), (Some("::1"), true));
        let bad = [
            "ftp://app",
            "app:80",
            "http://",
            "http://app/path",
            "http://app?x=1",
            "http://user@app",
            "http://app:0",
            "http://app:99999",
            "http://[zz]:80",
            "http://a b",
            "unix://relative.sock",
            "unix:///",
        ];
        for input in bad {
            assert!(TargetUrl::parse(input).is_err(), "{input}");
        }
    }
}
