use http::HeaderMap;
use http::header::COOKIE;

/// Most cookies read from one request.
const MAX_COOKIES: usize = 256;

/// The `name=value` pairs of every `Cookie` header, in order (RFC 6265 §5.4). Values are
/// not decoded. Header values that are not visible ASCII are skipped.
#[must_use]
pub fn cookie_pairs(headers: &HeaderMap) -> Vec<(&str, &str)> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            let name = name.trim();
            (!name.is_empty()).then(|| (name, value.trim().trim_matches('"')))
        })
        .take(MAX_COOKIES)
        .collect()
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    #[test]
    fn pairs() {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("a=1; b=\"two\";c"));
        headers.append(COOKIE, HeaderValue::from_static("session=x=y"));
        assert_eq!(
            cookie_pairs(&headers),
            [("a", "1"), ("b", "two"), ("session", "x=y")]
        );
    }
}
