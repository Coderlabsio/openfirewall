use http::header::HOST;
use http::{HeaderMap, Uri};

/// Why the request's target host is ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AuthorityError {
    /// More than one `Host` header (RFC 9112 §3.2).
    #[error("Host header is repeated")]
    RepeatedHost,
    /// The URI authority (`:authority`, absolute form) and `Host` disagree.
    #[error("Host header differs from the request authority")]
    Mismatch,
    /// `Host` is not visible ASCII.
    #[error("Host header is not ASCII")]
    NotAscii,
}

/// The authority the request is for: the URI's (HTTP/2 `:authority`, HTTP/1.1 absolute
/// form), else the single `Host` header. `None` if neither is present.
///
/// A `Host` that disagrees with the URI authority is refused rather than resolved, so the
/// upstream, which may prefer the other one, cannot be steered to a different site.
///
/// # Errors
/// Returns [`AuthorityError`] for a repeated, non-ASCII or conflicting `Host`.
pub fn request_authority<'a>(
    uri: &'a Uri,
    headers: &'a HeaderMap,
) -> Result<Option<&'a str>, AuthorityError> {
    let mut hosts = headers.get_all(HOST).iter();
    let host = hosts.next();
    if hosts.next().is_some() {
        return Err(AuthorityError::RepeatedHost);
    }
    let host = host
        .map(|value| value.to_str().map_err(|_| AuthorityError::NotAscii))
        .transpose()?;
    match (uri.authority(), host) {
        (Some(authority), Some(host)) if !authority.as_str().eq_ignore_ascii_case(host) => {
            Err(AuthorityError::Mismatch)
        }
        (Some(authority), _) => Ok(Some(authority.as_str())),
        (None, host) => Ok(host),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(uri: &str, hosts: &[&'static str]) -> Result<Option<String>, AuthorityError> {
        let uri: Uri = uri.parse().unwrap();
        let mut headers = HeaderMap::new();
        for host in hosts {
            headers.append(HOST, host.parse().unwrap());
        }
        request_authority(&uri, &headers).map(|a| a.map(str::to_owned))
    }

    #[test]
    fn table() {
        assert_eq!(run("/x", &["a.test"]), Ok(Some("a.test".into())));
        assert_eq!(run("/x", &[]), Ok(None));
        assert_eq!(run("http://a.test/x", &[]), Ok(Some("a.test".into())));
        assert_eq!(run("http://a.test/x", &["A.test"]), Ok(Some("a.test".into())));
        assert_eq!(run("http://a.test/x", &["b.test"]), Err(AuthorityError::Mismatch));
        assert_eq!(
            run("/x", &["a.test", "a.test"]),
            Err(AuthorityError::RepeatedHost)
        );
    }
}
