use http::header::{CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{HeaderMap, Version};

/// Why a request's framing is ambiguous.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// Both `Content-Length` and `Transfer-Encoding` (RFC 9112 §6.3 rule 3).
    #[error("both Content-Length and Transfer-Encoding are present")]
    LengthAndEncoding,
    /// More than one `Content-Length`, or a list of values (RFC 9112 §6.3 rule 5).
    #[error("Content-Length is repeated or a list")]
    RepeatedLength,
    /// A transfer coding other than a single `chunked`, or any on HTTP/1.0.
    #[error("Transfer-Encoding is not a single `chunked`")]
    UnsupportedEncoding,
}

/// Refuses requests whose body length two HTTP implementations could read differently, so
/// the upstream never sees a request boundary OpenFirewall did not see (request smuggling).
///
/// # Errors
/// Returns the first [`FramingError`] found.
pub fn check_framing(version: Version, headers: &HeaderMap) -> Result<(), FramingError> {
    let lengths: Vec<_> = headers.get_all(CONTENT_LENGTH).iter().collect();
    let encodings: Vec<_> = headers.get_all(TRANSFER_ENCODING).iter().collect();
    if !lengths.is_empty() && !encodings.is_empty() {
        return Err(FramingError::LengthAndEncoding);
    }
    if lengths.len() > 1 || lengths.iter().any(|value| value.as_bytes().contains(&b',')) {
        return Err(FramingError::RepeatedLength);
    }
    if encodings.is_empty() {
        return Ok(());
    }
    let single_chunked = encodings.len() == 1
        && encodings[0]
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("chunked"));
    // HTTP/2 framing has no transfer codings; HTTP/1.0 predates them.
    if version == Version::HTTP_11 && single_chunked {
        Ok(())
    } else {
        Err(FramingError::UnsupportedEncoding)
    }
}

/// Whether the connection must close after this request: any HTTP/1.x request with
/// `Transfer-Encoding`.
///
/// The HTTP library drops a `Content-Length` sent together with `Transfer-Encoding` and
/// reads the body as chunked (RFC 9112 §6.3 rule 3), so [`check_framing`] never sees the
/// pair. A proxy in front may have framed the same bytes by `Content-Length`; closing the
/// connection discards whatever it believes comes next, as §6.3 requires.
#[must_use]
pub fn closes_connection(version: Version, headers: &HeaderMap) -> bool {
    version != Version::HTTP_2 && version != Version::HTTP_3 && headers.contains_key(TRANSFER_ENCODING)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Case = (
        Version,
        &'static [(&'static str, &'static str)],
        Result<(), FramingError>,
    );

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, value.parse().unwrap());
        }
        map
    }

    #[test]
    fn table() {
        use FramingError::*;
        let v11 = Version::HTTP_11;
        let cases: [Case; 10] = [
            (v11, &[], Ok(())),
            (v11, &[("content-length", "5")], Ok(())),
            (v11, &[("transfer-encoding", "chunked")], Ok(())),
            (v11, &[("transfer-encoding", " Chunked ")], Ok(())),
            (
                v11,
                &[("content-length", "5"), ("transfer-encoding", "chunked")],
                Err(LengthAndEncoding),
            ),
            (
                v11,
                &[("content-length", "5"), ("content-length", "5")],
                Err(RepeatedLength),
            ),
            (v11, &[("content-length", "5, 5")], Err(RepeatedLength)),
            (
                v11,
                &[("transfer-encoding", "gzip, chunked")],
                Err(UnsupportedEncoding),
            ),
            (
                v11,
                &[("transfer-encoding", "chunked"), ("transfer-encoding", "chunked")],
                Err(UnsupportedEncoding),
            ),
            (
                Version::HTTP_10,
                &[("transfer-encoding", "chunked")],
                Err(UnsupportedEncoding),
            ),
        ];
        for (version, pairs, want) in cases {
            assert_eq!(check_framing(version, &headers(pairs)), want, "{pairs:?}");
        }
    }

    #[test]
    fn closes_after_chunked_http1() {
        let chunked = headers(&[("transfer-encoding", "chunked")]);
        assert!(closes_connection(Version::HTTP_11, &chunked));
        assert!(!closes_connection(Version::HTTP_2, &chunked));
        assert!(!closes_connection(
            Version::HTTP_11,
            &headers(&[("content-length", "1")])
        ));
    }
}
