/// RFC 9110 §5.6.2 `token`: the characters allowed in a header name.
pub(crate) fn is_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// RFC 9110 §5.5: visible ASCII, spaces and tabs, without surrounding whitespace.
/// Non-ASCII is refused too, so values survive every HTTP library unchanged.
pub(crate) fn is_header_value(value: &str) -> bool {
    value.trim() == value && value.bytes().all(|b| b == b'\t' || (b' '..=b'~').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        assert!(is_header_name("Retry-After"));
        assert!(!is_header_name(""));
        assert!(!is_header_name("a b"));
        assert!(!is_header_name("a:b"));
        assert!(is_header_value("text/html; charset=utf-8"));
        assert!(is_header_value(""));
        assert!(!is_header_value(" x"));
        assert!(!is_header_value("a\r\nb"));
        assert!(!is_header_value("é"));
    }
}
