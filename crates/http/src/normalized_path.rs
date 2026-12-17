use std::borrow::Cow;

/// Most segments a request path may have.
const MAX_SEGMENTS: usize = 256;

/// A request path that is already canonical, and its percent-decoded form.
///
/// Nothing is rewritten: a path that is not canonical is refused, so the path that was
/// checked is byte for byte the path that is forwarded (PLAN §9 step 3). Refused:
/// - anything not starting with `/` (including the asterisk form `*`);
/// - empty segments (`//`), except a final trailing `/`;
/// - `.` and `..` segments, encoded or not, also with a `;param` suffix (`..;`);
/// - malformed `%` escapes, double encoding (`%25` followed by hex digits);
/// - encoded `/`, `\`, NUL or control characters, and a raw `\`;
/// - bytes that do not decode to UTF-8.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedPath<'a> {
    raw: &'a str,
    decoded: Cow<'a, str>,
}

/// Why a path is not canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("request path is not in canonical form")]
pub struct NotCanonical;

impl<'a> NormalizedPath<'a> {
    /// Checks and decodes a raw request path (without the query string).
    ///
    /// # Errors
    /// Returns [`NotCanonical`] if the path breaks any rule above.
    pub fn parse(raw: &'a str) -> Result<Self, NotCanonical> {
        if !raw.starts_with('/')
            || raw
                .bytes()
                .any(|b| b == b'\\' || b.is_ascii_control() || b == b' ')
        {
            return Err(NotCanonical);
        }
        let decoded = if raw.contains('%') {
            Cow::Owned(decode(raw)?)
        } else {
            Cow::Borrowed(raw)
        };
        check_segments(&decoded)?;
        Ok(Self { raw, decoded })
    }

    /// The path exactly as received, to forward upstream.
    #[must_use]
    pub fn raw(&self) -> &'a str {
        self.raw
    }

    /// The percent-decoded path, to match against declarations.
    #[must_use]
    pub fn decoded(&self) -> &str {
        &self.decoded
    }

    /// The decoded segments after the leading `/`. A trailing `/` yields a final empty
    /// segment, and `/` alone yields one empty segment.
    pub fn segments(&self) -> impl Iterator<Item = &str> {
        self.decoded[1..].split('/')
    }
}

fn decode(raw: &str) -> Result<String, NotCanonical> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte != b'%' {
            out.push(byte);
            index += 1;
            continue;
        }
        let value = hex_pair(bytes.get(index + 1..index + 3)).ok_or(NotCanonical)?;
        // `%25` followed by two hex digits decodes to another escape: double encoding.
        let double = value == b'%' && hex_pair(bytes.get(index + 3..index + 5)).is_some();
        if double || value == b'/' || value == b'\\' || value.is_ascii_control() {
            return Err(NotCanonical);
        }
        out.push(value);
        index += 3;
    }
    String::from_utf8(out).map_err(|_| NotCanonical)
}

fn hex_pair(pair: Option<&[u8]>) -> Option<u8> {
    let [high, low] = pair? else { return None };
    let digit = |b: u8| char::from(b).to_digit(16);
    u8::try_from(digit(*high)? * 16 + digit(*low)?).ok()
}

fn check_segments(decoded: &str) -> Result<(), NotCanonical> {
    let segments: Vec<&str> = decoded[1..].split('/').collect();
    if segments.len() > MAX_SEGMENTS {
        return Err(NotCanonical);
    }
    let last = segments.len() - 1;
    for (index, segment) in segments.iter().enumerate() {
        // Some servers (Tomcat) drop `;params` before resolving dot segments.
        let name = segment.split(';').next().unwrap_or_default();
        let empty_inner = segment.is_empty() && index != last;
        if empty_inner || name == "." || name == ".." {
            return Err(NotCanonical);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn accepted() {
        let cases = [
            ("/", "/", vec![""]),
            ("/users/42", "/users/42", vec!["users", "42"]),
            ("/users/", "/users/", vec!["users", ""]),
            ("/a%20b/%C3%A9", "/a b/é", vec!["a b", "é"]),
            ("/%6De", "/me", vec!["me"]),
            ("/100%25", "/100%", vec!["100%"]),
            ("/a;b=c", "/a;b=c", vec!["a;b=c"]),
            ("/.well-known/x", "/.well-known/x", vec![".well-known", "x"]),
            ("/a..b/...", "/a..b/...", vec!["a..b", "..."]),
        ];
        for (raw, decoded, segments) in cases {
            let path = NormalizedPath::parse(raw).unwrap_or_else(|_| panic!("{raw}"));
            assert_eq!(path.raw(), raw);
            assert_eq!(path.decoded(), decoded, "{raw}");
            assert_eq!(path.segments().collect::<Vec<_>>(), segments, "{raw}");
        }
    }

    #[test]
    fn refused() {
        let cases = [
            "",
            "*",
            "users",
            "//",
            "/a//b",
            "/./a",
            "/a/.",
            "/a/..",
            "/a/../b",
            "/%2e%2e/b",
            "/%2E/b",
            "/a/..;/b",
            "/a/.;x",
            "/a%2Fb",
            "/a%2fb",
            "/a%5Cb",
            "/a\\b",
            "/a%00",
            "/a%0A",
            "/a%7F",
            "/a%",
            "/a%4",
            "/a%zz",
            "/a%252F",
            "/a%2525",
            "/%C3",
            "/%FF",
            "/a b",
        ];
        for raw in cases {
            assert_eq!(NormalizedPath::parse(raw), Err(NotCanonical), "{raw:?}");
        }
        assert!(NormalizedPath::parse(&"/a".repeat(MAX_SEGMENTS)).is_ok());
        assert!(NormalizedPath::parse(&"/a".repeat(MAX_SEGMENTS + 1)).is_err());
    }

    proptest! {
        #[test]
        fn never_panics(raw in "\\PC{0,64}") {
            let _ = NormalizedPath::parse(&raw);
        }

        #[test]
        fn accepted_paths_have_no_dot_or_empty_inner_segments(raw in "/[a-z.%0-9A-F/;]{0,24}") {
            if let Ok(path) = NormalizedPath::parse(&raw) {
                let segments: Vec<&str> = path.segments().collect();
                for (index, segment) in segments.iter().enumerate() {
                    let name = segment.split(';').next().unwrap();
                    prop_assert!(name != "." && name != "..");
                    prop_assert!(!segment.is_empty() || index == segments.len() - 1);
                    prop_assert!(!segment.contains('/'));
                }
            }
        }
    }
}
