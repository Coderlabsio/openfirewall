//! A push parser for `multipart/form-data` (RFC 7578, RFC 2046 §5.1) that never holds more
//! than one part's headers and a boundary's length of data.

use crate::multipart_headers::{PartHeaders, parse_part_headers};

/// Longest part header block.
const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Longest preamble before the first boundary.
const MAX_PREAMBLE_BYTES: usize = 4 * 1024;
/// Longest boundary (RFC 2046 §5.1.1).
const MAX_BOUNDARY_LEN: usize = 70;

/// Why a multipart body was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MultipartError {
    /// The body does not follow the multipart syntax, or a part's headers are malformed.
    #[error("malformed multipart body")]
    Malformed,
    /// More parts than allowed.
    #[error("too many multipart parts")]
    TooManyParts,
    /// The body ended before the closing boundary.
    #[error("multipart body is truncated")]
    Truncated,
}

/// What the parser found, in order.
#[derive(Debug, PartialEq, Eq)]
pub enum MultipartEvent<'a> {
    /// A part begins.
    PartStart(PartHeaders),
    /// Some of the current part's content.
    Data(&'a [u8]),
    /// The current part ended.
    PartEnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Preamble,
    AfterDelimiter,
    Headers,
    Body,
    End,
}

/// Incremental `multipart/form-data` parser.
#[derive(Debug)]
pub struct MultipartScanner {
    /// `CRLF--boundary`.
    delimiter: Vec<u8>,
    buffer: Vec<u8>,
    state: State,
    parts: usize,
    max_parts: usize,
    preamble: usize,
}

impl MultipartScanner {
    /// A parser for `boundary`, allowing at most `max_parts` parts. `None` if the boundary
    /// is empty, too long or has characters RFC 2046 does not allow.
    #[must_use]
    pub fn new(boundary: &str, max_parts: usize) -> Option<Self> {
        let valid = !boundary.is_empty()
            && boundary.len() <= MAX_BOUNDARY_LEN
            && !boundary.ends_with(' ')
            && boundary
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"'()+_,-./:=? ".contains(&b));
        if !valid {
            return None;
        }
        let mut delimiter = b"\r\n--".to_vec();
        delimiter.extend_from_slice(boundary.as_bytes());
        Some(Self {
            delimiter,
            // The first delimiter may start the body, without the CRLF before it.
            buffer: b"\r\n".to_vec(),
            state: State::Preamble,
            parts: 0,
            max_parts,
            preamble: 0,
        })
    }

    /// Parses `chunk`, calling `on` for every event it completes.
    ///
    /// # Errors
    /// Returns the first error from the syntax or from `on`.
    pub fn feed<E: From<MultipartError>>(
        &mut self,
        chunk: &[u8],
        on: &mut dyn FnMut(MultipartEvent<'_>) -> Result<(), E>,
    ) -> Result<(), E> {
        if self.state == State::End {
            return Ok(());
        }
        self.buffer.extend_from_slice(chunk);
        loop {
            let progressed = match self.state {
                State::Preamble => self.preamble_step()?,
                State::AfterDelimiter => self.after_delimiter_step()?,
                State::Headers => self.headers_step(on)?,
                State::Body => self.body_step(on)?,
                State::End => {
                    self.buffer.clear();
                    false
                }
            };
            if !progressed {
                return Ok(());
            }
        }
    }

    /// Checks the body ended with the closing boundary.
    ///
    /// # Errors
    /// Returns [`MultipartError::Truncated`] otherwise.
    pub fn finish(&self) -> Result<(), MultipartError> {
        if self.state == State::End {
            Ok(())
        } else {
            Err(MultipartError::Truncated)
        }
    }

    fn preamble_step(&mut self) -> Result<bool, MultipartError> {
        if let Some(at) = find(&self.buffer, &self.delimiter) {
            self.preamble += at;
            self.buffer.drain(..at + self.delimiter.len());
            self.state = State::AfterDelimiter;
        } else {
            let keep = self.delimiter.len() - 1;
            let drop = self.buffer.len().saturating_sub(keep);
            self.preamble += drop;
            self.buffer.drain(..drop);
        }
        if self.preamble > MAX_PREAMBLE_BYTES {
            return Err(MultipartError::Malformed);
        }
        Ok(self.state != State::Preamble)
    }

    /// After a delimiter: `--` closes the body; otherwise optional spaces, then CRLF.
    fn after_delimiter_step(&mut self) -> Result<bool, MultipartError> {
        if self.buffer.starts_with(b"--") {
            self.state = State::End;
            return Ok(true);
        }
        let padding = self
            .buffer
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let rest = &self.buffer[padding..];
        if rest.len() < 2 || (self.buffer.len() < 2) {
            if padding > MAX_BOUNDARY_LEN {
                return Err(MultipartError::Malformed);
            }
            return Ok(false);
        }
        if !rest.starts_with(b"\r\n") {
            return Err(MultipartError::Malformed);
        }
        self.buffer.drain(..padding + 2);
        self.parts += 1;
        if self.parts > self.max_parts {
            return Err(MultipartError::TooManyParts);
        }
        self.state = State::Headers;
        Ok(true)
    }

    fn headers_step<E: From<MultipartError>>(
        &mut self,
        on: &mut dyn FnMut(MultipartEvent<'_>) -> Result<(), E>,
    ) -> Result<bool, E> {
        let Some(end) = find(&self.buffer, b"\r\n\r\n") else {
            if self.buffer.len() > MAX_HEADER_BYTES {
                return Err(MultipartError::Malformed.into());
            }
            return Ok(false);
        };
        if end > MAX_HEADER_BYTES {
            return Err(MultipartError::Malformed.into());
        }
        let headers = parse_part_headers(&self.buffer[..end]).ok_or(MultipartError::Malformed)?;
        self.buffer.drain(..end + 4);
        self.state = State::Body;
        on(MultipartEvent::PartStart(headers))?;
        Ok(true)
    }

    fn body_step<E: From<MultipartError>>(
        &mut self,
        on: &mut dyn FnMut(MultipartEvent<'_>) -> Result<(), E>,
    ) -> Result<bool, E> {
        if let Some(at) = find(&self.buffer, &self.delimiter) {
            if at > 0 {
                on(MultipartEvent::Data(&self.buffer[..at]))?;
            }
            on(MultipartEvent::PartEnd)?;
            self.buffer.drain(..at + self.delimiter.len());
            self.state = State::AfterDelimiter;
            return Ok(true);
        }
        // Keep what could be the start of a delimiter split across chunks.
        let safe = self.buffer.len().saturating_sub(self.delimiter.len() - 1);
        if safe > 0 {
            on(MultipartEvent::Data(&self.buffer[..safe]))?;
            self.buffer.drain(..safe);
        }
        Ok(false)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const BODY: &[u8] = b"preamble\r\n--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhello\r\n--XyZ  \r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n\x89PNG\r\n--Xy\r\n--XyZ--\r\nepilogue";

    /// Parses `body` split at the given points; returns a readable trace.
    fn parse(body: &[u8], splits: &[usize]) -> Result<Vec<String>, MultipartError> {
        let mut scanner = MultipartScanner::new("XyZ", 10).unwrap();
        let mut trace: Vec<String> = Vec::new();
        let mut data = Vec::new();
        let mut on = |event: MultipartEvent<'_>| -> Result<(), MultipartError> {
            match event {
                MultipartEvent::PartStart(h) => {
                    trace.push(format!("start {} {:?} {:?}", h.name, h.filename, h.content_type));
                }
                MultipartEvent::Data(bytes) => data.extend_from_slice(bytes),
                MultipartEvent::PartEnd => trace.push(format!(
                    "end {:?}",
                    String::from_utf8_lossy(&std::mem::take(&mut data))
                )),
            }
            Ok(())
        };
        let mut last = 0;
        for &split in splits.iter().chain([body.len()].iter()) {
            let split = split.clamp(last, body.len());
            scanner.feed(&body[last..split], &mut on)?;
            last = split;
        }
        scanner.finish()?;
        Ok(trace)
    }

    #[test]
    fn parses_parts() {
        let trace = parse(BODY, &[]).unwrap();
        assert_eq!(
            trace,
            [
                "start title None None",
                "end \"hello\"",
                "start file Some(\"a.png\") Some(\"image/png\")",
                "end \"\u{fffd}PNG\\r\\n--Xy\"",
            ]
        );
    }

    #[test]
    fn refusals() {
        let truncated = &BODY[..BODY.len() - 20];
        assert_eq!(parse(truncated, &[]), Err(MultipartError::Truncated));
        let no_crlf = b"--XyZ junk\r\n";
        assert_eq!(parse(no_crlf, &[]), Err(MultipartError::Malformed));
        let mut many = Vec::new();
        for _ in 0..11 {
            many.extend_from_slice(b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx\r\n");
        }
        many.extend_from_slice(b"--XyZ--");
        assert_eq!(parse(&many, &[]), Err(MultipartError::TooManyParts));
        assert!(MultipartScanner::new("", 1).is_none());
        assert!(MultipartScanner::new("a\"b", 1).is_none());
    }

    proptest! {
        #[test]
        fn chunking_does_not_matter(splits in proptest::collection::vec(0..BODY.len(), 0..6)) {
            let mut splits = splits;
            splits.sort_unstable();
            prop_assert_eq!(parse(BODY, &splits), parse(BODY, &[]));
        }

        #[test]
        fn never_panics(body in proptest::collection::vec(any::<u8>(), 0..256)) {
            let _ = parse(&body, &[7, 30]);
        }
    }
}
