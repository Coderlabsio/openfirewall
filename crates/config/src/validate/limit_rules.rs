use std::time::Duration;

use super::header_text::{is_header_name, is_header_value};
use crate::Violation;
use crate::model::{RateKeyPart, RateLimit, RequestLimits, ResponseHeaders, SiteResponseHeaders};

/// Largest `body_bytes` accepted anywhere: 64 GiB.
const MAX_BODY_BYTES: u64 = 64 * 1024 * 1024 * 1024;
/// Longest `request_timeout` accepted anywhere.
const MAX_REQUEST_TIMEOUT: Duration = Duration::from_hours(24);
/// Largest `burst` accepted.
const MAX_BURST: u32 = 1_000_000;
/// Headers OpenFirewall manages itself, which `add` may not set.
const RESERVED_HEADERS: [&str; 7] = [
    "connection",
    "content-length",
    "transfer-encoding",
    "keep-alive",
    "upgrade",
    "x-request-id",
    "set-cookie",
];

/// Checks `body_bytes` and `request_timeout` wherever they are set.
pub(crate) fn limit_problems(limits: &RequestLimits) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(bytes) = limits.body_bytes
        && bytes.bytes() > MAX_BODY_BYTES
    {
        problems.push(format!(
            "body_bytes must be at most 64GiB, got {} bytes",
            bytes.bytes()
        ));
    }
    if let Some(timeout) = limits.request_timeout
        && (timeout.get().is_zero() || timeout.get() > MAX_REQUEST_TIMEOUT)
    {
        problems.push("request_timeout must be between 1ms and 24h".to_owned());
    }
    problems
}

/// Checks a rate limit's burst and header names.
pub(crate) fn rate_limit_problems(limit: &RateLimit) -> Vec<String> {
    let mut problems = Vec::new();
    if limit.key.0.is_empty() {
        problems.push("rate_limit.key needs at least one part".to_owned());
    }
    for part in &limit.key.0 {
        if let RateKeyPart::Header(name) = part
            && !is_header_name(name)
        {
            problems.push(format!(
                "rate_limit.key header {name:?} is not a valid header name"
            ));
        }
    }
    if let Some(burst) = limit.burst
        && !(1..=MAX_BURST).contains(&burst)
    {
        problems.push(format!("rate_limit.burst must be between 1 and {MAX_BURST}"));
    }
    problems
}

/// Checks the global response header lists.
pub(crate) fn check_response_headers(headers: &ResponseHeaders, out: &mut Vec<Violation>) {
    header_list_problems("defaults.response_headers", &headers.strip, &headers.add, out);
}

/// Checks a site's response header lists.
pub(crate) fn check_site_response_headers(
    site: &str,
    headers: &SiteResponseHeaders,
    out: &mut Vec<Violation>,
) {
    let scope = format!("site {site:?} response_headers");
    header_list_problems(&scope, &headers.strip, &headers.add, out);
}

fn header_list_problems(
    scope: &str,
    strip: &[String],
    add: &std::collections::BTreeMap<String, String>,
    out: &mut Vec<Violation>,
) {
    let mut problem = |text: String| {
        out.push(Violation::Invalid {
            scope: scope.to_owned(),
            problem: text,
        });
    };
    for name in strip {
        if !is_header_name(name) {
            problem(format!("strip: {name:?} is not a valid header name"));
        }
    }
    for (name, value) in add {
        if !is_header_name(name) {
            problem(format!("add: {name:?} is not a valid header name"));
        } else if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            problem(format!(
                "add: {name} is managed by OpenFirewall and cannot be set"
            ));
        }
        if !is_header_value(value) {
            problem(format!("add: the value of {name} must be visible ASCII"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::RateKey;
    use crate::values::{ByteSize, HumanDuration, Rate};

    #[test]
    fn limits_and_rates() {
        let ok = RequestLimits {
            body_bytes: Some(ByteSize::new(1024)),
            request_timeout: Some(HumanDuration::from_secs(600)),
        };
        assert_eq!(limit_problems(&ok), Vec::<String>::new());
        let bad = RequestLimits {
            body_bytes: Some(ByteSize::new(MAX_BODY_BYTES + 1)),
            request_timeout: Some(HumanDuration::from_secs(0)),
        };
        assert_eq!(limit_problems(&bad).len(), 2);
        let limit = RateLimit {
            key: RateKey(vec![RateKeyPart::Header("a b".into())]),
            rate: Rate::parse("1/s").unwrap(),
            burst: Some(0),
        };
        assert_eq!(rate_limit_problems(&limit).len(), 2);
    }

    #[test]
    fn response_header_lists() {
        let mut out = Vec::new();
        let headers = ResponseHeaders {
            strip: vec!["Server".into(), "bad name".into()],
            add: [
                ("X-Frame-Options".to_owned(), "DENY".to_owned()),
                ("Content-Length".to_owned(), "1".to_owned()),
                ("X-A".to_owned(), "é".to_owned()),
            ]
            .into(),
        };
        check_response_headers(&headers, &mut out);
        assert_eq!(out.len(), 3, "{out:?}");
    }
}
