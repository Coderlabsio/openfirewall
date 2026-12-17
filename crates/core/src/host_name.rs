use std::fmt;

/// Longest DNS name, without the trailing dot (RFC 1035 §2.3.4).
const MAX_NAME_LEN: usize = 253;
/// Longest DNS label (RFC 1035 §2.3.4).
const MAX_LABEL_LEN: usize = 63;

/// A validated, lowercase DNS host name without port or trailing dot.
///
/// Used for site host patterns, the request `Host`/`:authority` and TLS SNI, so all three
/// compare equal byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(String);

/// Why a string is not a valid host name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostNameError {
    /// Empty, or longer than 253 bytes.
    #[error("host name length must be 1..={MAX_NAME_LEN} bytes")]
    Length,
    /// A label is empty or longer than 63 bytes.
    #[error("host name label length must be 1..={MAX_LABEL_LEN} bytes")]
    LabelLength,
    /// A label contains a byte outside `[a-z0-9-]` or starts/ends with `-`.
    #[error("host name label must be letters, digits and inner hyphens")]
    LabelChars,
    /// The authority has a malformed port or is an IP literal in brackets.
    #[error("authority is not host[:port]")]
    Authority,
}

impl HostName {
    /// Parses a bare host name, lowercasing it and dropping one trailing dot.
    ///
    /// # Errors
    /// Returns [`HostNameError`] if the input is not a valid LDH host name.
    pub fn parse(input: &str) -> Result<Self, HostNameError> {
        let name = input.strip_suffix('.').unwrap_or(input);
        if name.is_empty() || name.len() > MAX_NAME_LEN {
            return Err(HostNameError::Length);
        }
        for label in name.split('.') {
            check_label(label)?;
        }
        Ok(Self(name.to_ascii_lowercase()))
    }

    /// Parses an HTTP authority (`host` or `host:port`) and keeps the host part.
    ///
    /// # Errors
    /// Returns [`HostNameError`] on a bad port, an IP literal or an invalid host.
    pub fn parse_authority(authority: &str) -> Result<Self, HostNameError> {
        if authority.starts_with('[') {
            return Err(HostNameError::Authority);
        }
        let host = match authority.rsplit_once(':') {
            Some((host, port)) if is_port(port) => host,
            Some(_) => return Err(HostNameError::Authority),
            None => authority,
        };
        Self::parse(host)
    }

    /// The name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name without its first label (`a.b.c` → `b.c`), if it has more than one label.
    #[must_use]
    pub fn parent(&self) -> Option<&str> {
        self.0.split_once('.').map(|(_, parent)| parent)
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn check_label(label: &str) -> Result<(), HostNameError> {
    if label.is_empty() || label.len() > MAX_LABEL_LEN {
        return Err(HostNameError::LabelLength);
    }
    let ldh = label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    if !ldh || label.starts_with('-') || label.ends_with('-') {
        return Err(HostNameError::LabelChars);
    }
    Ok(())
}

fn is_port(port: &str) -> bool {
    !port.is_empty() && port.len() <= 5 && port.parse::<u16>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parse_table() {
        let ok = [
            ("example.com", "example.com"),
            ("Example.COM.", "example.com"),
            ("a-b.c1", "a-b.c1"),
            ("localhost", "localhost"),
        ];
        for (input, want) in ok {
            assert_eq!(HostName::parse(input).unwrap().as_str(), want, "{input}");
        }
        let bad = [
            ("", HostNameError::Length),
            (".", HostNameError::Length),
            ("a..b", HostNameError::LabelLength),
            ("-a.com", HostNameError::LabelChars),
            ("a-.com", HostNameError::LabelChars),
            ("a_b.com", HostNameError::LabelChars),
            ("a b.com", HostNameError::LabelChars),
            ("*.com", HostNameError::LabelChars),
            ("é.com", HostNameError::LabelChars),
        ];
        for (input, want) in bad {
            assert_eq!(HostName::parse(input), Err(want), "{input:?}");
        }
        assert_eq!(HostName::parse(&"a".repeat(64)), Err(HostNameError::LabelLength));
        assert!(
            HostName::parse(&"a.".repeat(127)).is_ok(),
            "253 bytes plus the root dot"
        );
        assert_eq!(
            HostName::parse(&format!("{}a", "a.".repeat(127))),
            Err(HostNameError::Length)
        );
    }

    #[test]
    fn authority_table() {
        assert_eq!(
            HostName::parse_authority("Api.X.com:8443").unwrap().as_str(),
            "api.x.com"
        );
        assert_eq!(HostName::parse_authority("x.com").unwrap().as_str(), "x.com");
        for bad in ["x.com:", "x.com:99999", "x.com:8a", "[::1]:80", "[::1]", "a:b:80"] {
            assert!(HostName::parse_authority(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn parent() {
        assert_eq!(HostName::parse("a.b.c").unwrap().parent(), Some("b.c"));
        assert_eq!(HostName::parse("c").unwrap().parent(), None);
    }

    proptest! {
        #[test]
        fn parse_is_idempotent(input in "\\PC{0,80}") {
            if let Ok(host) = HostName::parse(&input) {
                prop_assert_eq!(HostName::parse(host.as_str()), Ok(host.clone()));
            }
        }

        #[test]
        fn authority_never_panics(input in "\\PC{0,80}") {
            let _ = HostName::parse_authority(&input);
        }
    }
}
