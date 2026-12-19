//! [`php_var_name`](crate::php_var_name) over a raw (undecoded) key that arrives in
//! chunks, in constant memory.

use crate::php_var_name::{PhpVar, after_bracket, hex, plain};

/// Longest registered name kept. Longer names are [`Overlong`]: no field a firewall
/// refuses is that long.
pub const PHP_NAME_CAP: usize = 64;

/// The registered name is longer than [`PHP_NAME_CAP`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Overlong;

/// Decodes (`php_url_decode()`) and mangles (`php_register_variable_ex()`) a raw form key
/// byte by byte. For names up to [`PHP_NAME_CAP`] bytes, [`finish`](Self::finish) gives
/// exactly `php_var_name(&lenient_decode(raw))`, however the key was split.
#[derive(Debug, Default)]
pub struct PhpNameScanner {
    out: Vec<u8>,
    pending: Pending,
    phase: Phase,
    /// Where the first `[` is in `out`, and whether the name before it was too long.
    bracket: Option<(usize, bool)>,
    /// A `]` came after that `[`.
    closed: bool,
    overflow: bool,
}

/// An escape split across chunks.
#[derive(Debug, Clone, Copy, Default)]
enum Pending {
    #[default]
    None,
    /// A `%`.
    Percent,
    /// A `%` and one hex digit.
    Digit(u8),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    /// Leading spaces, which PHP skips.
    #[default]
    Leading,
    Name,
    /// A NUL was decoded: PHP ignores the rest.
    Ended,
}

impl PhpNameScanner {
    /// Takes more raw key bytes (without `&` or the `=`).
    pub fn feed(&mut self, raw: &[u8]) {
        for &byte in raw {
            self.raw_byte(byte);
        }
    }

    /// The registered name; `Ok(None)` when PHP drops it. Resets the scanner.
    ///
    /// # Errors
    /// [`Overlong`] when the name is longer than [`PHP_NAME_CAP`].
    pub fn finish(&mut self) -> Result<Option<PhpVar>, Overlong> {
        self.flush_pending();
        let scanner = std::mem::take(self);
        match scanner.bracket {
            Some((0, _)) => Ok(None),
            Some((_, true)) => Err(Overlong),
            Some((open, false)) if scanner.closed => {
                let mut name = scanner.out;
                name.truncate(open);
                Ok(Some(PhpVar { name, array: true }))
            }
            _ if scanner.overflow => Err(Overlong),
            _ if scanner.out.is_empty() => Ok(None),
            _ => Ok(Some(PhpVar {
                name: scanner.out,
                array: false,
            })),
        }
    }

    /// `php_url_decode()`: `%XX` is a byte, any other `%` stays literal.
    fn raw_byte(&mut self, byte: u8) {
        match std::mem::take(&mut self.pending) {
            Pending::None if byte == b'%' => self.pending = Pending::Percent,
            Pending::None if byte == b'+' => self.decoded(b' '),
            Pending::None => self.decoded(byte),
            Pending::Percent if hex(byte).is_some() => self.pending = Pending::Digit(byte),
            Pending::Percent => {
                self.decoded(b'%');
                self.raw_byte(byte);
            }
            Pending::Digit(high) => {
                if let (Some(h), Some(l)) = (hex(high), hex(byte)) {
                    self.decoded(h << 4 | l);
                } else {
                    self.decoded(b'%');
                    self.decoded(high);
                    self.raw_byte(byte);
                }
            }
        }
    }

    fn flush_pending(&mut self) {
        match std::mem::take(&mut self.pending) {
            Pending::None => {}
            Pending::Percent => self.decoded(b'%'),
            Pending::Digit(high) => {
                self.decoded(b'%');
                self.decoded(high);
            }
        }
    }

    /// `php_register_variable_ex()`, one decoded byte at a time.
    fn decoded(&mut self, byte: u8) {
        if self.phase == Phase::Ended || (self.phase == Phase::Leading && byte == b' ') {
            return;
        }
        self.phase = Phase::Name;
        let mangled = match (byte, self.bracket) {
            (0, _) => {
                self.phase = Phase::Ended;
                return;
            }
            (b'[', None) => {
                self.bracket = Some((self.out.len(), self.overflow));
                // Kept as `_` in case no `]` follows.
                b'_'
            }
            (b']', Some(_)) => {
                self.closed = true;
                b']'
            }
            (byte, None) => plain(byte),
            (byte, Some(_)) => after_bracket(byte),
        };
        if self.out.len() < PHP_NAME_CAP {
            self.out.push(mangled);
        } else {
            self.overflow = true;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{lenient_decode, php_var_name};

    fn scan(chunks: &[&[u8]]) -> Result<Option<PhpVar>, Overlong> {
        let mut scanner = PhpNameScanner::default();
        for chunk in chunks {
            scanner.feed(chunk);
        }
        scanner.finish()
    }

    #[test]
    fn scanner_table() {
        let long = format!("rest_route%00{}", "x".repeat(1000));
        let long_index = format!("rest_route[{}]", "x".repeat(1000));
        let long_plain = format!("rest_route{}", "x".repeat(100));
        let spaces = format!("{}rest_route", "+".repeat(100));
        for key in [&long, &long_index, &spaces] {
            let var = scan(&[key.as_bytes()]).unwrap().unwrap();
            assert_eq!(var.name, b"rest_route", "{key}");
        }
        assert_eq!(scan(&[long_plain.as_bytes()]), Err(Overlong));
        assert_eq!(scan(&[b"rest_route[%ff]"]).unwrap().unwrap().name, b"rest_route");
        assert_eq!(scan(&[b"%5", b"Fmeth", b"od"]).unwrap().unwrap().name, b"_method");
        assert_eq!(scan(&[b"[x]"]), Ok(None));
    }

    proptest! {
        #[test]
        fn same_as_php_var_name(
            raw in proptest::collection::vec(
                prop_oneof![Just(b'%'), Just(b'['), Just(b']'), Just(b' '), Just(b'+'), Just(b'.'),
                    Just(b'0'), Just(b'a'), Just(b'F'), Just(b'_'), any::<u8>()],
                0..80,
            ),
            splits in proptest::collection::vec(0usize..80, 0..6),
        ) {
            let mut splits = splits;
            splits.sort_unstable();
            let mut scanner = PhpNameScanner::default();
            let mut last = 0;
            for split in splits.into_iter().chain([raw.len()]) {
                let split = split.clamp(last, raw.len());
                scanner.feed(&raw[last..split]);
                last = split;
            }
            let expected = php_var_name(&lenient_decode(&raw));
            match scanner.finish() {
                Ok(got) => prop_assert_eq!(got, expected),
                Err(Overlong) => prop_assert!(expected.is_some_and(|v| v.name.len() > PHP_NAME_CAP)),
            }
        }
    }
}
