//! The field name PHP reads from a multipart part's `Content-Disposition`, translated
//! byte for byte from php-src PHP-8.3 `main/rfc1867.c` (`rfc1867_post_handler()` with
//! `php_ap_getword()`, `php_ap_getword_conf()` and `substring_conf()`; unchanged in
//! PHP-8.4). The strict parser in `multipart_headers` refuses what is ambiguous; this one
//! says what PHP would see, so the two can be compared.

/// C `isspace()` in the C locale: space, `\t`, `\n`, `\v`, `\f` and `\r`.
/// [`u8::is_ascii_whitespace`] leaves out `\v`, which PHP counts.
#[must_use]
pub(crate) fn c_isspace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// The `name` PHP takes from a `Content-Disposition` value: the last `name=` pair, key
/// compared without case (`strcasecmp`). `None` when there is none.
#[must_use]
pub fn php_disposition_name(value: &[u8]) -> Option<Vec<u8>> {
    // PHP handles header values as C strings.
    let end = value.iter().position(|&b| b == 0).unwrap_or(value.len());
    let mut rest = skip_space(&value[..end]);
    let mut name = None;
    while !rest.is_empty() {
        let (pair, after) = getword(rest, b';');
        rest = skip_space(after);
        if !pair.contains(&b'=') {
            continue;
        }
        let (key, value) = getword(pair, b'=');
        if key.eq_ignore_ascii_case(b"name") {
            name = Some(getword_conf(value));
        }
    }
    name
}

fn skip_space(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|&b| !c_isspace(b)).unwrap_or(text.len());
    &text[start..]
}

/// `php_ap_getword()`: the text up to `stop`, where a `"` or `'` opens a run (up to the
/// same quote, `\` + quote skipped) that may hold `stop`. Repeated `stop`s are skipped.
fn getword(line: &[u8], stop: u8) -> (&[u8], &[u8]) {
    let mut pos = 0;
    while pos < line.len() && line[pos] != stop {
        let quote = line[pos];
        pos += 1;
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        while pos < line.len() && line[pos] != quote {
            let escaped = line[pos] == b'\\' && line.get(pos + 1) == Some(&quote);
            pos += if escaped { 2 } else { 1 };
        }
        if pos < line.len() {
            pos += 1;
        }
    }
    let word = &line[..pos];
    while pos < line.len() && line[pos] == stop {
        pos += 1;
    }
    (word, &line[pos..])
}

/// `php_ap_getword_conf()`: a quoted value up to the same quote (or the end), or a token
/// up to the first `isspace()`.
fn getword_conf(text: &[u8]) -> Vec<u8> {
    let text = skip_space(text);
    match text.first() {
        None => Vec::new(),
        Some(&quote @ (b'"' | b'\'')) => substring_conf(&text[1..], Some(quote)),
        Some(_) => {
            let end = text.iter().position(|&b| c_isspace(b)).unwrap_or(text.len());
            substring_conf(&text[..end], None)
        }
    }
}

/// `substring_conf()`: `\` drops only before `\` or the opening quote.
fn substring_conf(text: &[u8], quote: Option<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut index = 0;
    while let Some(&byte) = text.get(index) {
        if Some(byte) == quote {
            break;
        }
        let next = text.get(index + 1).copied();
        if byte == b'\\' && next.is_some() && (next == Some(b'\\') || next == quote) {
            index += 1;
        }
        if let Some(&kept) = text.get(index) {
            out.push(kept);
        }
        index += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn disposition_table() {
        let cases: [(&[u8], Option<&[u8]>); 18] = [
            (b"form-data; name=\"a\"", Some(b"a")),
            (b"form-data; name='rest_route'", Some(b"rest_route")),
            (b"form-data; name=rest_route x", Some(b"rest_route")),
            (b"form-data; name=\"rest_route[\\]\"", Some(b"rest_route[\\]")),
            (b"form-data; name=\"a\\\"b\"", Some(b"a\"b")),
            (b"form-data; name=\"a\\\\b\"", Some(b"a\\b")),
            (b"form-data; name='a\\'b'", Some(b"a'b")),
            (b"form-data; name==x", Some(b"x")),
            (b"form-data; NAME=x", Some(b"x")),
            (b"form-data; name =x", None),
            (b"form-data; name=a; name=b", Some(b"b")),
            (b"form-data; name=safe'; filename=x'", Some(b"safe';")),
            (b"form-data; name=\"abc", Some(b"abc")),
            (b"form-data", None),
            (b"form-data; name=rest_route\x0bx", Some(b"rest_route")),
            (b"form-data; name=rest_route\x0cx", Some(b"rest_route")),
            (b"form-data; name=a\\\\b", Some(b"a\\b")),
            (b"form-data; name=a\\", Some(b"a\\")),
        ];
        for (value, want) in cases {
            assert_eq!(
                php_disposition_name(value).as_deref(),
                want,
                "{}",
                String::from_utf8_lossy(value)
            );
        }
    }

    proptest! {
        #[test]
        fn never_panics(
            value in proptest::collection::vec(
                prop_oneof![Just(b'\\'), Just(b'"'), Just(b'\''), Just(b';'), Just(b'='), Just(b' '),
                    Just(b'n'), any::<u8>()],
                0..64,
            ),
        ) {
            let mut with_name = b"form-data; name=".to_vec();
            with_name.extend_from_slice(&value);
            let _ = php_disposition_name(&value);
            let _ = php_disposition_name(&with_name);
            with_name.push(b'\\');
            let _ = php_disposition_name(&with_name);
        }
    }
}
