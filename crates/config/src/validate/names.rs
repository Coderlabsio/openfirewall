use std::collections::HashSet;

const MAX_NAME_LEN: usize = 64;

/// `[a-z0-9][a-z0-9_-]*`, at most 64 bytes: the shape of every user-chosen name.
pub(crate) fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    first_ok
        && name.len() <= MAX_NAME_LEN
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Names that are invalid, then names that repeat, in input order.
pub(crate) fn name_problems<'a>(names: impl Iterator<Item = &'a str>) -> (Vec<&'a str>, Vec<&'a str>) {
    let mut seen = HashSet::new();
    let mut invalid = Vec::new();
    let mut repeated = Vec::new();
    for name in names {
        if !valid_name(name) {
            invalid.push(name);
        }
        if !seen.insert(name) {
            repeated.push(name);
        }
    }
    (invalid, repeated)
}
