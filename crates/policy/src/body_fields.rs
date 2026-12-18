use openfirewall_core::Reason;
use openfirewall_http::{MultipartError, MultipartEvent, MultipartScanner, form_decode};

/// Longest raw form key looked at: `_method` percent-encoded is 21 bytes.
const MAX_KEY_BYTES: usize = 64;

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

/// Finds forbidden keys in an urlencoded body as it streams, without buffering it.
#[derive(Debug, Default)]
pub(crate) struct FormKeys {
    key: Vec<u8>,
    in_value: bool,
    overflow: bool,
}

impl FormKeys {
    pub(crate) fn feed(&mut self, chunk: &[u8], forbidden: &[&str]) -> Result<(), Reason> {
        for &byte in chunk {
            match (byte, self.in_value) {
                (b'&', _) => self.end_key(forbidden)?,
                (b'=', false) => {
                    self.check_key(forbidden)?;
                    self.in_value = true;
                }
                (_, false) if self.key.len() < MAX_KEY_BYTES => self.key.push(byte),
                (_, false) => self.overflow = true,
                (_, true) => {}
            }
        }
        Ok(())
    }

    pub(crate) fn finish(&mut self, forbidden: &[&str]) -> Result<(), Reason> {
        self.end_key(forbidden)
    }

    /// At `&` or the end: a key without `=` still counts (`_method` alone).
    fn end_key(&mut self, forbidden: &[&str]) -> Result<(), Reason> {
        if !self.in_value {
            self.check_key(forbidden)?;
        }
        self.key.clear();
        self.in_value = false;
        self.overflow = false;
        Ok(())
    }

    fn check_key(&self, forbidden: &[&str]) -> Result<(), Reason> {
        if self.overflow {
            return Ok(());
        }
        let decoded = std::str::from_utf8(&self.key)
            .ok()
            .and_then(|key| form_decode(key).ok());
        match decoded {
            Some(key) if forbidden.contains(&key.as_str()) => Err(Reason::ParamUnknown),
            _ => Ok(()),
        }
    }
}

/// Feeds a multipart body, refusing parts named after a forbidden field.
pub(crate) fn scan_parts(
    scanner: &mut MultipartScanner,
    chunk: &[u8],
    forbidden: &[&str],
) -> Result<(), Reason> {
    let mut on_event = |event: MultipartEvent<'_>| match event {
        MultipartEvent::PartStart(headers) if forbidden.contains(&headers.name.as_str()) => {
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
