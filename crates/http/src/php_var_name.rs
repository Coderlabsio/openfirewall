//! How PHP turns a request variable name into the key it registers in `$_GET`, `$_POST`
//! or `$_FILES` (php-src PHP-8.3 `main/php_variables.c` `php_register_variable_ex()`; the
//! same in PHP-8.4). A firewall that compares raw names misses `rest.route` or
//! `rest_route[]`, which PHP reads as `rest_route`.

/// A variable name as PHP registers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PhpVar {
    /// The top-level key (`rest_route` for `rest.route` or `rest_route[x]`).
    pub name: Vec<u8>,
    /// Whether PHP makes it an array (`name[...]`).
    pub array: bool,
}

impl PhpVar {
    /// Whether the key is one of `names`.
    #[must_use]
    pub fn is_one_of(&self, names: &[&str]) -> bool {
        names.iter().any(|name| name.as_bytes() == self.name.as_slice())
    }
}

/// The key PHP registers for an already decoded variable name; `None` when PHP drops it.
///
/// 1. the name ends at the first NUL (PHP handles it as a C string);
/// 2. leading spaces are skipped;
/// 3. up to the first `[`, ` ` and `.` become `_`;
/// 4. `base[...]` with a `]` anywhere after the `[` is the array `base`;
/// 5. a `[` with no `]` after it becomes `_`, and so do ` `, `.` and `[` after it;
/// 6. an empty base is dropped.
#[must_use]
pub fn php_var_name(decoded: &[u8]) -> Option<PhpVar> {
    let end = decoded.iter().position(|&b| b == 0).unwrap_or(decoded.len());
    let name = &decoded[..end];
    let start = name.iter().position(|&b| b != b' ').unwrap_or(name.len());
    let name = &name[start..];
    let Some(open) = name.iter().position(|&b| b == b'[') else {
        return (!name.is_empty()).then(|| PhpVar {
            name: name.iter().map(|&b| plain(b)).collect(),
            array: false,
        });
    };
    if open == 0 {
        return None;
    }
    let mut base: Vec<u8> = name[..open].iter().map(|&b| plain(b)).collect();
    let rest = &name[open + 1..];
    if rest.contains(&b']') {
        return Some(PhpVar {
            name: base,
            array: true,
        });
    }
    base.push(b'_');
    base.extend(rest.iter().map(|&b| after_bracket(b)));
    Some(PhpVar {
        name: base,
        array: false,
    })
}

/// Before the first `[`: ` ` and `.` are not valid in a PHP variable name.
pub(crate) fn plain(byte: u8) -> u8 {
    if matches!(byte, b' ' | b'.') { b'_' } else { byte }
}

/// After an unclosed `[`: `[` is replaced as well.
pub(crate) fn after_bracket(byte: u8) -> u8 {
    if matches!(byte, b' ' | b'.' | b'[') {
        b'_'
    } else {
        byte
    }
}

/// Decodes a query or form component the way PHP does (php-src PHP-8.3
/// `ext/standard/url.c` `php_url_decode()`): `+` is a space, `%XX` a byte, and any other
/// `%` stays as it is. It never fails, unlike [`form_decode`](crate::form_decode).
#[must_use]
pub fn lenient_decode(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut index = 0;
    while let Some(&byte) = raw.get(index) {
        let escaped = match (byte, raw.get(index + 1), raw.get(index + 2)) {
            (b'%', Some(&high), Some(&low)) => hex(high).zip(hex(low)),
            _ => None,
        };
        match (byte, escaped) {
            (_, Some((high, low))) => {
                out.push(high << 4 | low);
                index += 2;
            }
            (b'+', None) => out.push(b' '),
            (other, None) => out.push(other),
        }
        index += 1;
    }
    out
}

/// The variables PHP registers from a query string (php-src PHP-8.3 `main/php_variables.c`
/// `php_default_treat_data()`): split on `&`, key and value at the first `=`, both
/// decoded with [`lenient_decode`]. Yields the decoded key as sent, the variable PHP
/// registers, and the value. Dropped names are skipped.
pub fn php_query_vars(query: &[u8]) -> impl Iterator<Item = (Vec<u8>, PhpVar, Vec<u8>)> + '_ {
    query
        .split(|&b| b == b'&')
        .filter(|pair| !pair.is_empty())
        .filter_map(|pair| {
            let (key, value) = match pair.iter().position(|&b| b == b'=') {
                Some(at) => (&pair[..at], &pair[at + 1..]),
                None => (pair, &[][..]),
            };
            let key = lenient_decode(key);
            let var = php_var_name(&key)?;
            Some((key, var, lenient_decode(value)))
        })
}

pub(crate) fn hex(byte: u8) -> Option<u8> {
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

    #[allow(clippy::unnecessary_wraps)] // Rows of the table compare `Option`s.
    fn var(name: &str, array: bool) -> Option<PhpVar> {
        Some(PhpVar {
            name: name.as_bytes().to_vec(),
            array,
        })
    }

    #[test]
    fn names_table() {
        let cases: [(&[u8], Option<PhpVar>); 19] = [
            (b"rest_route", var("rest_route", false)),
            (b"rest.route", var("rest_route", false)),
            (b"rest route", var("rest_route", false)),
            (b"  rest_route", var("rest_route", false)),
            (b"rest[route", var("rest_route", false)),
            (b"rest_route[]", var("rest_route", true)),
            (b"rest_route[x]", var("rest_route", true)),
            (b"rest_route[x]junk", var("rest_route", true)),
            (b"rest_route\0x", var("rest_route", false)),
            (b"rest_route[\0]", var("rest_route_", false)),
            (b".method", var("_method", false)),
            (b" _method", var("_method", false)),
            (b"_method[]", var("_method", true)),
            (b"[method", None),
            (b"author[]", var("author", true)),
            (b"a[b.c", var("a_b_c", false)),
            (b"a]", var("a]", false)),
            (b"a.b[c.d]", var("a_b", true)),
            (b"   ", None),
        ];
        for (raw, want) in cases {
            assert_eq!(php_var_name(raw), want, "{}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn lenient_decode_table() {
        assert_eq!(lenient_decode(b"%zz"), b"%zz");
        assert_eq!(lenient_decode(b"%ff"), [0xff]);
        assert_eq!(lenient_decode(b"a+b%2"), b"a b%2");
        assert_eq!(lenient_decode(b"%%41"), b"%A");
        assert_eq!(lenient_decode(b"%5Fmethod"), b"_method");
    }

    #[test]
    fn query_vars() {
        let vars: Vec<_> = php_query_vars(b"rest.route=/a&[x=1&&b&author%5B%5D=2")
            .map(|(_, var, value)| (var, value))
            .collect();
        assert_eq!(
            vars,
            [
                (var("rest_route", false).unwrap(), b"/a".to_vec()),
                (var("b", false).unwrap(), Vec::new()),
                (var("author", true).unwrap(), b"2".to_vec()),
            ]
        );
    }

    proptest! {
        #[test]
        fn never_panics(raw in proptest::collection::vec(any::<u8>(), 0..64)) {
            let _ = php_var_name(&lenient_decode(&raw));
            let _ = php_query_vars(&raw).count();
        }
    }
}
