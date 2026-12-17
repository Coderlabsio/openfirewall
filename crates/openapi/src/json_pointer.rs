use serde_norway::Value;

/// Turns a URI fragment (`/components/pathItems/Users`, percent-encoded or not) into a JSON
/// pointer. `None` if it is not one.
pub(crate) fn parse_fragment(fragment: &str) -> Option<String> {
    let decoded = percent_decode(fragment)?;
    (decoded.is_empty() || decoded.starts_with('/')).then_some(decoded)
}

/// Looks up an RFC 6901 pointer. Mapping keys may be strings or YAML scalars written
/// without quotes (`200:`).
pub(crate) fn lookup<'v>(root: &'v Value, pointer: &str) -> Option<&'v Value> {
    if pointer.is_empty() {
        return Some(root);
    }
    let mut current = root;
    for token in pointer.strip_prefix('/')?.split('/') {
        let token = token.replace("~1", "/").replace("~0", "~");
        current = match current {
            Value::Mapping(map) => {
                map.iter()
                    .find(|(key, _)| key_text(key).as_deref() == Some(&token))?
                    .1
            }
            Value::Sequence(items) => items.get(token.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

/// The text of a scalar mapping key.
pub(crate) fn key_text(key: &Value) -> Option<String> {
    match key {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        _ => None,
    }
}

/// Escapes one key as a JSON pointer token.
pub(crate) fn escape_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let hex = std::str::from_utf8(bytes.get(index + 1..index + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            index += 3;
        } else {
            out.push(byte);
            index += 1;
        }
    }
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_table() {
        let root: Value = serde_norway::from_str(
            "paths:\n  /users/{id}:\n    get: { responses: { 200: { description: ok } } }\nlist: [a, b]\n",
        )
        .unwrap();
        let pointer = parse_fragment("/paths/~1users~1%7Bid%7D/get/responses/200/description").unwrap();
        assert_eq!(lookup(&root, &pointer), Some(&Value::String("ok".into())));
        assert_eq!(lookup(&root, "/list/1"), Some(&Value::String("b".into())));
        assert_eq!(lookup(&root, ""), Some(&root));
        assert_eq!(lookup(&root, "/missing"), None);
        assert_eq!(lookup(&root, "/list/9"), None);
        assert_eq!(parse_fragment("nope"), None);
        assert_eq!(parse_fragment("/%zz"), None);
        assert_eq!(escape_token("/a~b"), "~1a~0b");
    }
}
