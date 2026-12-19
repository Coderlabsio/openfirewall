//! How PHP reads a request's `Content-Type` to decide whether, and how, it parses the
//! body into `$_POST` and `$_FILES`. It is laxer than RFC 9110, so a value
//! [`MediaType`](crate::MediaType) refuses can still be a form to PHP.

/// The media type PHP matches against its body handlers (php-src PHP-8.3 `main/SAPI.c`
/// `sapi_read_post_data()`): the bytes up to the first `;`, `,` or space, lowercased.
/// Works on raw header bytes, which need not be text.
#[must_use]
pub fn php_essence(value: &[u8]) -> Vec<u8> {
    let end = value
        .iter()
        .position(|b| matches!(b, b';' | b',' | b' '))
        .unwrap_or(value.len());
    value[..end].to_ascii_lowercase()
}

/// The multipart boundary PHP uses (php-src PHP-8.3 `main/rfc1867.c`
/// `rfc1867_post_handler()`): the first `boundary` (case-sensitive, then any case), then
/// the first `=` after it; a quoted value runs to the next `"` with no escapes, a bare
/// one to the first `,` or `;`. `None` where PHP gives up on the body.
#[must_use]
pub fn php_boundary(value: &[u8]) -> Option<&[u8]> {
    // PHP holds the header as a C string.
    let value = &value[..value.iter().position(|&b| b == 0).unwrap_or(value.len())];
    let at = find(value, b"boundary").or_else(|| find(&value.to_ascii_lowercase(), b"boundary"))?;
    let equals = value[at..].iter().position(|&b| b == b'=')?;
    let rest = &value[at + equals + 1..];
    if let Some(quoted) = rest.strip_prefix(b"\"") {
        let end = quoted.iter().position(|&b| b == b'"')?;
        return Some(&quoted[..end]);
    }
    let end = rest
        .iter()
        .position(|b| matches!(b, b',' | b';'))
        .unwrap_or(rest.len());
    Some(&rest[..end])
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn essence_table() {
        let form = b"application/x-www-form-urlencoded".to_vec();
        for value in [
            &b"application/x-www-form-urlencoded"[..],
            b"Application/X-WWW-Form-Urlencoded; charset=utf-8",
            b"application/x-www-form-urlencoded,x",
            b"application/x-www-form-urlencoded x",
            b"application/x-www-form-urlencoded;\xff",
        ] {
            assert_eq!(php_essence(value), form, "{}", String::from_utf8_lossy(value));
        }
        assert_eq!(php_essence(b" application/x-www-form-urlencoded"), b"");
    }

    #[test]
    fn boundary_table() {
        let cases: [(&[u8], Option<&[u8]>); 7] = [
            (b"multipart/form-data; boundary=abc", Some(b"abc")),
            (b"multipart/form-data; BOUNDARY=abc", Some(b"abc")),
            (b"multipart/form-data; xboundary=a; boundary=b", Some(b"a")),
            (b"multipart/form-data; boundary=\"a\\\"b\"", Some(b"a\\")),
            (b"multipart/form-data; boundary=a,b", Some(b"a")),
            (b"multipart/form-data; boundary=\"a", None),
            (b"multipart/form-data", None),
        ];
        for (value, want) in cases {
            assert_eq!(php_boundary(value), want, "{}", String::from_utf8_lossy(value));
        }
    }

    proptest! {
        #[test]
        fn never_panics(value in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = php_essence(&value);
            let _ = php_boundary(&value);
        }
    }
}
