/// Most `key=value` pairs read from one query string or form body.
pub const MAX_QUERY_PAIRS: usize = 256;

/// One `key=value` pair of a query string or form body, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryPair<'a> {
    /// The pair as received, for forwarding it unchanged.
    pub raw: &'a str,
    /// Decoded key.
    pub key: String,
    /// Decoded value; empty for a bare `key`.
    pub value: String,
}

/// Why a query string or form body was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QueryError {
    /// A `%` not followed by two hex digits, or bytes that are not UTF-8 once decoded.
    #[error("query has a bad percent escape or is not UTF-8")]
    BadEncoding,
    /// More than [`MAX_QUERY_PAIRS`] pairs.
    #[error("query has more than {MAX_QUERY_PAIRS} parameters")]
    TooMany,
}

/// Splits a query string (or `application/x-www-form-urlencoded` body) on `&` and decodes
/// each key and value (`+` is a space). Empty pairs (`a=1&&b=2`) are skipped.
///
/// # Errors
/// Returns [`QueryError`] on a bad escape, non-UTF-8 text or too many pairs.
pub fn parse_query(query: &str) -> Result<Vec<QueryPair<'_>>, QueryError> {
    let mut pairs = Vec::new();
    for raw in query.split('&').filter(|raw| !raw.is_empty()) {
        if pairs.len() == MAX_QUERY_PAIRS {
            return Err(QueryError::TooMany);
        }
        let (key, value) = raw.split_once('=').unwrap_or((raw, ""));
        pairs.push(QueryPair {
            raw,
            key: form_decode(key)?,
            value: form_decode(value)?,
        });
    }
    Ok(pairs)
}

/// Decodes one form component: `+` is a space, `%XX` a byte, and the result must be UTF-8.
///
/// # Errors
/// Returns [`QueryError::BadEncoding`] on a bad escape or non-UTF-8 result.
pub fn form_decode(component: &str) -> Result<String, QueryError> {
    if !component.contains(['%', '+']) {
        return Ok(component.to_owned());
    }
    let bytes = component.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'+' => out.push(b' '),
            b'%' => {
                let high = bytes.get(index + 1).and_then(|b| hex(*b));
                let low = bytes.get(index + 2).and_then(|b| hex(*b));
                let (Some(high), Some(low)) = (high, low) else {
                    return Err(QueryError::BadEncoding);
                };
                out.push(high << 4 | low);
                index += 2;
            }
            other => out.push(other),
        }
        index += 1;
    }
    String::from_utf8(out).map_err(|_| QueryError::BadEncoding)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn parse_table() {
        let pairs = parse_query("a=1&&b&c=x+y%2Bz&a=%C3%A9").unwrap();
        let decoded: Vec<(&str, &str, &str)> = pairs
            .iter()
            .map(|p| (p.raw, p.key.as_str(), p.value.as_str()))
            .collect();
        assert_eq!(
            decoded,
            [
                ("a=1", "a", "1"),
                ("b", "b", ""),
                ("c=x+y%2Bz", "c", "x y+z"),
                ("a=%C3%A9", "a", "é")
            ]
        );
        assert_eq!(parse_query("").unwrap().len(), 0);
        for bad in ["a=%", "a=%zz", "a=%C3", "%ff=1"] {
            assert_eq!(parse_query(bad), Err(QueryError::BadEncoding), "{bad}");
        }
        let many = vec!["a=1"; MAX_QUERY_PAIRS + 1].join("&");
        assert_eq!(parse_query(&many), Err(QueryError::TooMany));
    }

    proptest! {
        #[test]
        fn never_panics(query in "\\PC{0,64}") {
            let _ = parse_query(&query);
        }
    }
}
