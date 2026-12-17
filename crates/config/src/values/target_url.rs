use std::borrow::Cow;
use std::fmt;
use std::net::Ipv6Addr;
use std::path::PathBuf;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// Where an upstream target listens: `http://host[:port]` or `unix:///absolute/path`.
///
/// No path, query or credentials: the request path is forwarded unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize)]
#[serde(try_from = "String")]
pub enum TargetUrl {
    /// Plain HTTP/1.1 over TCP. `authority` always includes the port.
    Http {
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
    /// The scheme is not `http://` or `unix://`.
    #[error("target {0:?} must start with http:// or unix://")]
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

impl TargetUrl {
    /// Parses a target URL.
    ///
    /// # Errors
    /// Returns [`TargetUrlError`] if the URL is not one of the two accepted forms.
    pub fn parse(input: &str) -> Result<Self, TargetUrlError> {
        if let Some(path) = input.strip_prefix("unix://") {
            return parse_unix(input, path);
        }
        let rest = input
            .strip_prefix("http://")
            .ok_or_else(|| TargetUrlError::Scheme(input.to_owned()))?;
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains(['/', '?', '#', '@']) {
            return Err(TargetUrlError::Extra(input.to_owned()));
        }
        let authority =
            parse_authority(authority).ok_or_else(|| TargetUrlError::Authority(input.to_owned()))?;
        Ok(Self::Http { authority })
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
fn parse_authority(authority: &str) -> Option<String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, after) = rest.split_once(']')?;
        ip.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => HTTP_DEFAULT_PORT,
            _ => parse_port(after.strip_prefix(':')?)?,
        };
        return Some(format!("[{ip}]:{port}"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, parse_port(port)?),
        None => (authority, HTTP_DEFAULT_PORT),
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
            "description": "http://host[:port] or unix:///absolute/socket/path",
            "type": "string",
            "pattern": "^(http://[^/?#@]+/?|unix:///.+)$"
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
        ];
        for (input, want) in ok {
            assert_eq!(TargetUrl::parse(input).unwrap().to_string(), want, "{input}");
        }
        let bad = [
            "https://app",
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
