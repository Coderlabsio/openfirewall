/// A parsed `Content-Type` value: lower-case `type/subtype` and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaType {
    essence: String,
    params: Vec<(String, String)>,
}

/// Longest `Content-Type` value parsed.
const MAX_LEN: usize = 1024;

impl MediaType {
    /// Parses `type/subtype; name=value; name="quoted value"` (RFC 9110 §8.3.1).
    /// Returns `None` if the value is malformed.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() > MAX_LEN {
            return None;
        }
        let mut parts = text.split(';');
        let essence = parts.next()?.trim().to_ascii_lowercase();
        let (kind, subtype) = essence.split_once('/')?;
        if !is_token(kind) || !is_token(subtype) {
            return None;
        }
        let mut params = Vec::new();
        for part in parts {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (name, value) = part.split_once('=')?;
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            let value = match value.strip_prefix('"') {
                Some(quoted) => quoted.strip_suffix('"')?.replace("\\\"", "\""),
                None => value.to_owned(),
            };
            if !is_token(&name) {
                return None;
            }
            params.push((name, value));
        }
        Some(Self { essence, params })
    }

    /// Lower-case `type/subtype`.
    #[must_use]
    pub fn essence(&self) -> &str {
        &self.essence
    }

    /// A parameter by lower-case name. `None` if absent or given twice.
    #[must_use]
    pub fn param(&self, name: &str) -> Option<&str> {
        let mut found = self.params.iter().filter(|(n, _)| n == name);
        let first = found.next()?;
        found.next().is_none().then_some(first.1.as_str())
    }

    /// `application/json` or any `+json` type.
    #[must_use]
    pub fn is_json(&self) -> bool {
        self.essence == "application/json" || self.essence.ends_with("+json")
    }

    /// `application/x-www-form-urlencoded`.
    #[must_use]
    pub fn is_form(&self) -> bool {
        self.essence == "application/x-www-form-urlencoded"
    }

    /// `multipart/form-data`.
    #[must_use]
    pub fn is_multipart_form(&self) -> bool {
        self.essence == "multipart/form-data"
    }
}

/// RFC 9110 §5.6.2 `token`.
fn is_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let json = MediaType::parse("Application/JSON; charset=UTF-8").unwrap();
        assert_eq!(
            (json.essence(), json.param("charset")),
            ("application/json", Some("UTF-8"))
        );
        assert!(json.is_json());
        assert!(MediaType::parse("application/problem+json").unwrap().is_json());
        let multipart = MediaType::parse("multipart/form-data; boundary=\"a b\"").unwrap();
        assert!(multipart.is_multipart_form());
        assert_eq!(multipart.param("boundary"), Some("a b"));
        let twice = MediaType::parse("multipart/form-data; boundary=a; boundary=b").unwrap();
        assert_eq!(twice.param("boundary"), None);
        for bad in ["", "json", "a/", "/b", "a b/c", "a/b; x", "a/b; x=\"y"] {
            assert!(MediaType::parse(bad).is_none(), "{bad:?}");
        }
    }
}
