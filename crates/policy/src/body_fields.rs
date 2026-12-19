use openfirewall_core::Reason;
use openfirewall_http::{
    MultipartError, MultipartEvent, MultipartScanner, PartHeaders, PhpNameScanner, php_var_name,
};

/// Finds forbidden keys in an urlencoded body as it streams, without buffering it. Keys
/// are compared as PHP registers them (`rest.route` is `rest_route`).
#[derive(Debug, Default)]
pub(crate) struct FormKeys {
    key: PhpNameScanner,
    in_value: bool,
}

impl FormKeys {
    pub(crate) fn feed(&mut self, chunk: &[u8], forbidden: &[&str]) -> Result<(), Reason> {
        let mut start = 0;
        for (index, &byte) in chunk.iter().enumerate() {
            match (byte, self.in_value) {
                (b'&', _) => {
                    if !self.in_value {
                        self.key.feed(&chunk[start..index]);
                    }
                    self.end_key(forbidden)?;
                    start = index + 1;
                }
                (b'=', false) => {
                    self.key.feed(&chunk[start..index]);
                    self.check_key(forbidden)?;
                    self.in_value = true;
                }
                _ => {}
            }
        }
        if !self.in_value {
            self.key.feed(&chunk[start..]);
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self, forbidden: &[&str]) -> Result<(), Reason> {
        self.end_key(forbidden)
    }

    /// At `&` or the end: a key without `=` still counts (`_method` alone).
    fn end_key(&mut self, forbidden: &[&str]) -> Result<(), Reason> {
        let result = if self.in_value {
            Ok(())
        } else {
            self.check_key(forbidden)
        };
        self.in_value = false;
        result
    }

    /// A name longer than the scanner keeps is longer than any forbidden name.
    fn check_key(&mut self, forbidden: &[&str]) -> Result<(), Reason> {
        match self.key.finish() {
            Ok(Some(var)) if var.is_one_of(forbidden) => Err(Reason::ParamUnknown),
            _ => Ok(()),
        }
    }
}

/// Whether a part must be refused on a site with forbidden fields: PHP reads another name
/// than the strict parser did, or the name PHP registers is forbidden.
pub(crate) fn part_refused(headers: &PartHeaders, forbidden: &[&str]) -> bool {
    headers.php_name.as_deref() != Some(headers.name.as_bytes())
        || php_var_name(headers.name.as_bytes()).is_some_and(|var| var.is_one_of(forbidden))
}

/// Feeds a multipart body, refusing parts named after a forbidden field.
pub(crate) fn scan_parts(
    scanner: &mut MultipartScanner,
    chunk: &[u8],
    forbidden: &[&str],
) -> Result<(), Reason> {
    let mut on_event = |event: MultipartEvent<'_>| match event {
        MultipartEvent::PartStart(headers) if part_refused(&headers, forbidden) => {
            Err(Stop::Refused(Reason::ParamUnknown))
        }
        _ => Ok(()),
    };
    scanner.feed(chunk, &mut on_event).map_err(Stop::reason)
}

enum Stop {
    Refused(Reason),
    Multipart(MultipartError),
}

impl From<MultipartError> for Stop {
    fn from(error: MultipartError) -> Self {
        Self::Multipart(error)
    }
}

impl Stop {
    fn reason(self) -> Reason {
        match self {
            Self::Refused(reason) => reason,
            Self::Multipart(error) => openfirewall_openapi::multipart_reason(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(chunks: &[&[u8]]) -> Result<(), Reason> {
        let mut keys = FormKeys::default();
        for chunk in chunks {
            keys.feed(chunk, &["rest_route"])?;
        }
        keys.finish(&["rest_route"])
    }

    #[test]
    fn form_keys_table() {
        let spaces = format!("{}rest_route=/x", "+".repeat(100));
        let nul = format!("rest_route%00{}=/x", "x".repeat(1000));
        let index = format!("rest_route[{}]=/x", "x".repeat(1000));
        for body in [
            &b"a=1&rest.route=/x"[..],
            spaces.as_bytes(),
            nul.as_bytes(),
            index.as_bytes(),
            b"rest_route[%ff]=1",
            b"rest_route",
            b"a=b=c&rest_route",
        ] {
            assert_eq!(
                form(&[body]),
                Err(Reason::ParamUnknown),
                "{}",
                String::from_utf8_lossy(body)
            );
            let bytes: Vec<&[u8]> = body.chunks(1).collect();
            assert_eq!(
                form(&bytes),
                Err(Reason::ParamUnknown),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(form(&[b"title=rest_route&rest_routes=1"]), Ok(()));
    }
}
