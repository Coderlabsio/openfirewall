use http::HeaderMap;
use http::header::HeaderName;

static X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");

/// The scheme the client used to reach the edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    /// Plain HTTP.
    Http,
    /// HTTP over TLS.
    Https,
}

impl Proto {
    /// `http` or `https`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// Reads a single, valid `X-Forwarded-Proto`. Only call it for a trusted peer.
    #[must_use]
    pub fn from_x_forwarded_proto(headers: &HeaderMap) -> Option<Self> {
        let mut values = headers.get_all(&X_FORWARDED_PROTO).iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        match value.to_str().ok()?.trim() {
            v if v.eq_ignore_ascii_case("https") => Some(Self::Https),
            v if v.eq_ignore_ascii_case("http") => Some(Self::Http),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let cases: [(&[&str], Option<Proto>); 5] = [
            (&[], None),
            (&["https"], Some(Proto::Https)),
            (&["HTTP"], Some(Proto::Http)),
            (&["wss"], None),
            (&["https", "http"], None),
        ];
        for (values, want) in cases {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(&X_FORWARDED_PROTO, value.parse().unwrap());
            }
            assert_eq!(Proto::from_x_forwarded_proto(&headers), want, "{values:?}");
        }
    }
}
