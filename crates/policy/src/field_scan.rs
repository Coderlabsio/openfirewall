use http::HeaderMap;
use http::header::CONTENT_TYPE;
use openfirewall_core::Reason;
use openfirewall_http::{MediaType, php_boundary, php_essence};

const FORM: &[u8] = b"application/x-www-form-urlencoded";
const MULTIPART: &[u8] = b"multipart/form-data";

/// Which form fields a body is scanned for, when no schema check reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FieldScan {
    /// Nothing to scan.
    #[default]
    None,
    /// `application/x-www-form-urlencoded`.
    Form,
    /// `multipart/form-data` with this boundary.
    Multipart(String),
}

impl FieldScan {
    /// How to scan a body for forbidden fields, from its `Content-Type`. A body PHP or an
    /// RFC 9110 parser would read as a form is scanned as one, so a value only one of them
    /// accepts (`application/x-www-form-urlencoded,x`) is not skipped.
    ///
    /// # Errors
    /// `content_type_not_allowed` for several `Content-Type` headers (Apache joins them
    /// and PHP reads the first), or a multipart boundary PHP reads differently.
    pub(crate) fn from_headers(headers: &HeaderMap) -> Result<Self, Reason> {
        let mut values = headers.get_all(CONTENT_TYPE).iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return if headers.contains_key(CONTENT_TYPE) {
                Err(Reason::ContentTypeNotAllowed)
            } else {
                Ok(Self::None)
            };
        };
        let bytes = value.as_bytes();
        let php = php_essence(bytes);
        let media = value.to_str().ok().and_then(MediaType::parse);
        let essence = media.as_ref().map(|media| media.essence().as_bytes());
        if php == FORM || essence == Some(FORM) {
            return Ok(Self::Form);
        }
        if php != MULTIPART && essence != Some(MULTIPART) {
            return Ok(Self::None);
        }
        // php-src PHP-8.3 `main/rfc1867.c` `rfc1867_post_handler()` finds the boundary its
        // own way; the scanner must split the body where PHP does.
        let boundary = media.as_ref().and_then(|media| media.param("boundary"));
        match (boundary, php_boundary(bytes)) {
            (Some(ours), Some(php)) if ours.as_bytes() == php => Ok(Self::Multipart(ours.to_owned())),
            _ => Err(Reason::ContentTypeNotAllowed),
        }
    }
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn scan(values: &[&[u8]]) -> Result<FieldScan, Reason> {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(CONTENT_TYPE, HeaderValue::from_bytes(value).unwrap());
        }
        FieldScan::from_headers(&headers)
    }

    /// `Content-Type` values, and how the body is scanned.
    type Case = (&'static [&'static [u8]], Result<FieldScan, Reason>);

    #[test]
    fn field_scan_table() {
        const REFUSED: Result<FieldScan, Reason> = Err(Reason::ContentTypeNotAllowed);
        let cases: [Case; 11] = [
            (&[], Ok(FieldScan::None)),
            (&[b"application/json"], Ok(FieldScan::None)),
            (&[b"application/x-www-form-urlencoded"], Ok(FieldScan::Form)),
            (&[b"application/x-www-form-urlencoded,x"], Ok(FieldScan::Form)),
            (&[b"application/x-www-form-urlencoded x"], Ok(FieldScan::Form)),
            (&[b"application/x-www-form-urlencoded;\xff"], Ok(FieldScan::Form)),
            (&[b"text/plain", b"application/x-www-form-urlencoded"], REFUSED),
            (
                &[b"multipart/form-data; boundary=b"],
                Ok(FieldScan::Multipart("b".to_owned())),
            ),
            (&[b"multipart/form-data; xboundary=a; boundary=b"], REFUSED),
            (&[b"multipart/form-data; boundary=\"a\\\"b\""], REFUSED),
            (&[b"multipart/form-data"], REFUSED),
        ];
        for (values, want) in cases {
            assert_eq!(scan(values), want, "{values:?}");
        }
    }
}
