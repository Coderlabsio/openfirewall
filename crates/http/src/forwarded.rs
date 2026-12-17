use std::net::IpAddr;

use http::HeaderMap;
use http::header::FORWARDED;

use crate::hop_list::{MAX_HOPS, parse_hop};

/// The `for=` addresses of every `Forwarded` element (RFC 7239 §4), client first.
///
/// Returns `None` when the header is absent, an element has no usable `for=` (including the
/// `unknown` and obfuscated `_name` forms of RFC 7239 §6), or the chain is longer than
/// [`MAX_HOPS`].
#[must_use]
pub fn forwarded_for_hops(headers: &HeaderMap) -> Option<Vec<IpAddr>> {
    let mut hops = Vec::new();
    for value in headers.get_all(FORWARDED) {
        for element in split_unquoted(value.to_str().ok()?, ',') {
            if hops.len() == MAX_HOPS {
                return None;
            }
            hops.push(element_for(element)?);
        }
    }
    (!hops.is_empty()).then_some(hops)
}

/// The `for` parameter of one element (`for=1.2.3.4;proto=https`).
fn element_for(element: &str) -> Option<IpAddr> {
    split_unquoted(element, ';').find_map(|pair| {
        let (name, value) = pair.trim_matches([' ', '\t']).split_once('=')?;
        name.eq_ignore_ascii_case("for")
            .then(|| parse_hop(unquote(value)?))
            .flatten()
    })
}

fn unquote(value: &str) -> Option<&str> {
    match value.strip_prefix('"') {
        Some(inner) => inner
            .strip_suffix('"')
            .filter(|inner| !inner.contains(['"', '\\'])),
        None => Some(value),
    }
}

/// Splits on `separator` outside double quotes.
fn split_unquoted(text: &str, separator: char) -> impl Iterator<Item = &str> {
    let mut in_quotes = false;
    text.split(move |c: char| {
        if c == '"' {
            in_quotes = !in_quotes;
        }
        c == separator && !in_quotes
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hops(value: &str) -> Option<Vec<String>> {
        let mut map = HeaderMap::new();
        map.insert(FORWARDED, value.parse().unwrap());
        forwarded_for_hops(&map).map(|h| h.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn table() {
        let cases: [(&str, Option<&[&str]>); 9] = [
            ("for=192.0.2.43", Some(&["192.0.2.43"])),
            ("For=\"[2001:db8:cafe::17]:4711\"", Some(&["2001:db8:cafe::17"])),
            ("for=192.0.2.60;proto=http;by=203.0.113.43", Some(&["192.0.2.60"])),
            (
                "proto=https;for=192.0.2.1, for=10.0.0.1",
                Some(&["192.0.2.1", "10.0.0.1"]),
            ),
            ("host=\"a,b\";for=192.0.2.1", Some(&["192.0.2.1"])),
            ("for=unknown", None),
            ("for=_hidden", None),
            ("proto=https", None),
            ("for=\"192.0.2.1", None),
        ];
        for (input, want) in cases {
            let want = want.map(|w| w.iter().map(|s| (*s).to_owned()).collect());
            assert_eq!(hops(input), want, "{input}");
        }
    }
}
