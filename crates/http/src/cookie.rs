use http::HeaderMap;
use http::header::COOKIE;

/// Most cookies read from one request.
const MAX_COOKIES: usize = 256;

/// The `name=value` pairs of every `Cookie` header, in order (RFC 6265 §5.4). Values are
/// not decoded. Header values that are not visible ASCII are skipped.
///
/// `None` when there are more than [`MAX_COOKIES`]: truncating would hide the cookies past
/// the cap from every check.
#[must_use]
pub fn cookie_pairs(headers: &HeaderMap) -> Option<Vec<(&str, &str)>> {
    let pairs: Vec<(&str, &str)> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            let name = name.trim();
            (!name.is_empty()).then(|| (name, value.trim().trim_matches('"')))
        })
        .take(MAX_COOKIES + 1)
        .collect();
    (pairs.len() <= MAX_COOKIES).then_some(pairs)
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
            cookie_pairs(&headers).unwrap(),
            [("a", "1"), ("b", "two"), ("session", "x=y")]
        );
        let many = "c=1;".repeat(MAX_COOKIES + 1);
        let mut headers = HeaderMap::new();
        headers.insert(COOKIE, HeaderValue::from_str(&many).unwrap());
        assert_eq!(cookie_pairs(&headers), None);
    }
}
