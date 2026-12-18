/// Most header lines in one part.
const MAX_HEADER_LINES: usize = 16;

/// The headers of one `multipart/form-data` part that matter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartHeaders {
    /// The form field name.
    pub name: String,
    /// The file name, for file parts.
    pub filename: Option<String>,
    /// Lower-case `Content-Type`, if given.
    pub content_type: Option<String>,
}

/// Parses a part's header block (without the final blank line). Refuses what parsers
/// disagree on: folded lines, a repeated `Content-Disposition`, `filename*`, repeated
/// parameters, `Content-Transfer-Encoding`.
pub(crate) fn parse_part_headers(block: &[u8]) -> Option<PartHeaders> {
    let text = std::str::from_utf8(block).ok()?;
    let mut disposition = None;
    let mut content_type = None;
    for (index, line) in text.split("\r\n").enumerate() {
        if index >= MAX_HEADER_LINES || line.starts_with([' ', '\t']) || line.contains(['\r', '\n', '\0']) {
            return None;
        }
        let (name, value) = line.split_once(':')?;
        let value = value.trim();
        match name.to_ascii_lowercase().as_str() {
            "content-disposition" if disposition.is_none() => disposition = Some(value),
            "content-type" if content_type.is_none() => content_type = Some(value.to_ascii_lowercase()),
            "content-disposition" | "content-type" | "content-transfer-encoding" => return None,
            _ => {}
        }
    }
    let (name, filename) = parse_disposition(disposition?)?;
    Some(PartHeaders {
        name,
        filename,
        content_type,
    })
}

/// `form-data; name="x"; filename="y"`.
fn parse_disposition(value: &str) -> Option<(String, Option<String>)> {
    let (kind, mut rest) = value.split_once(';')?;
    if !kind.trim().eq_ignore_ascii_case("form-data") {
        return None;
    }
    let mut name = None;
    let mut filename = None;
    loop {
        rest = rest.trim_start_matches([' ', '\t', ';']);
        if rest.is_empty() {
            break;
        }
        let (key, after) = rest.split_once('=')?;
        let (parsed, after) = parse_value(after)?;
        let slot = match key.trim().to_ascii_lowercase().as_str() {
            "name" => &mut name,
            "filename" => &mut filename,
            _ => return None,
        };
        if slot.replace(parsed).is_some() {
            return None;
        }
        rest = after;
    }
    Some((name?, filename))
}

/// A quoted string (with `\` escapes) or a token, and the text after it.
fn parse_value(text: &str) -> Option<(String, &str)> {
    let Some(quoted) = text.strip_prefix('"') else {
        let end = text.find(';').unwrap_or(text.len());
        let token = text[..end].trim();
        return (!token.is_empty() && !token.contains(['"', '\\'])).then(|| (token.to_owned(), &text[end..]));
    };
    let mut out = String::new();
    let mut chars = quoted.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '"' => return Some((out, &quoted[index + 1..])),
            '\\' => out.push(chars.next()?.1),
            c => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_table() {
        let ok = parse_part_headers(
            b"Content-Disposition: form-data; name=\"a\\\"b\"; filename=x.txt\r\nContent-Type: Text/Plain",
        )
        .unwrap();
        assert_eq!(ok.name, "a\"b");
        assert_eq!(ok.filename.as_deref(), Some("x.txt"));
        assert_eq!(ok.content_type.as_deref(), Some("text/plain"));
        for bad in [
            &b"Content-Disposition: attachment; name=a"[..],
            b"Content-Disposition: form-data; filename=a",
            b"Content-Disposition: form-data; name=a; name=b",
            b"Content-Disposition: form-data; name=a; filename*=UTF-8''x",
            b"Content-Disposition: form-data; name=a\r\nContent-Disposition: form-data; name=b",
            b"Content-Disposition: form-data; name=a\r\n folded",
            b"Content-Disposition: form-data; name=a\r\nContent-Transfer-Encoding: base64",
            b"Content-Disposition: form-data; name=\"a",
        ] {
            assert!(
                parse_part_headers(bad).is_none(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
