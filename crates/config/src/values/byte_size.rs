use std::borrow::Cow;
use std::fmt;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// A size in bytes, written as an integer or with a unit (`16KiB`, `10MiB`, `2MB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "Repr")]
pub struct ByteSize(u64);

/// Why a byte size could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ByteSizeError {
    /// The number part is missing or not a non-negative integer.
    #[error("byte size must start with a non-negative integer, got {0:?}")]
    Number(String),
    /// The unit is not one of B, KB, MB, GB, KiB, MiB, GiB.
    #[error("unknown byte size unit {0:?} (use B, KB, MB, GB, KiB, MiB or GiB)")]
    Unit(String),
    /// The value does not fit in 64 bits.
    #[error("byte size overflows")]
    Overflow,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Repr {
    Int(u64),
    Text(String),
}

impl ByteSize {
    /// Wraps a number of bytes.
    #[must_use]
    pub const fn new(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The number of bytes.
    #[must_use]
    pub const fn bytes(self) -> u64 {
        self.0
    }

    /// Parses `"<integer>[ ]<unit>"`.
    ///
    /// # Errors
    /// Returns [`ByteSizeError`] on a bad number, unknown unit or overflow.
    pub fn parse(input: &str) -> Result<Self, ByteSizeError> {
        let input = input.trim();
        let split = input.find(|c: char| !c.is_ascii_digit()).unwrap_or(input.len());
        let (number, unit) = input.split_at(split);
        let number: u64 = number
            .parse()
            .map_err(|_| ByteSizeError::Number(input.to_owned()))?;
        let multiplier: u64 = match unit.trim_start() {
            "" | "B" => 1,
            "KB" => 1_000,
            "MB" => 1_000_000,
            "GB" => 1_000_000_000,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            other => return Err(ByteSizeError::Unit(other.to_owned())),
        };
        number
            .checked_mul(multiplier)
            .map(Self)
            .ok_or(ByteSizeError::Overflow)
    }
}

impl TryFrom<Repr> for ByteSize {
    type Error = ByteSizeError;

    fn try_from(repr: Repr) -> Result<Self, Self::Error> {
        match repr {
            Repr::Int(bytes) => Ok(Self(bytes)),
            Repr::Text(text) => Self::parse(&text),
        }
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}B", self.0)
    }
}

impl JsonSchema for ByteSize {
    fn schema_name() -> Cow<'static, str> {
        "ByteSize".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Size in bytes: an integer, or an integer with a unit (B, KB, MB, GB, KiB, MiB, GiB).",
            "oneOf": [
                { "type": "integer", "minimum": 0 },
                { "type": "string", "pattern": "^[0-9]+ ?(B|KB|MB|GB|KiB|MiB|GiB)?$" }
            ]
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let ok = [
            ("0", 0),
            ("512", 512),
            ("512B", 512),
            ("16KiB", 16 * 1024),
            ("16 KiB", 16 * 1024),
            ("10MiB", 10 << 20),
            ("2MB", 2_000_000),
            ("1GiB", 1 << 30),
        ];
        for (input, want) in ok {
            assert_eq!(ByteSize::parse(input).unwrap().bytes(), want, "{input}");
        }
        assert!(matches!(ByteSize::parse("KiB"), Err(ByteSizeError::Number(_))));
        assert!(matches!(ByteSize::parse("-1"), Err(ByteSizeError::Number(_))));
        assert!(matches!(ByteSize::parse("1kib"), Err(ByteSizeError::Unit(_))));
        assert!(matches!(ByteSize::parse("1.5MiB"), Err(ByteSizeError::Unit(_))));
        assert_eq!(ByteSize::parse("99999999999999GiB"), Err(ByteSizeError::Overflow));
    }

    #[test]
    fn deserializes_int_and_text() {
        let sizes: Vec<ByteSize> = serde_norway::from_str("[1024, '1KiB']").unwrap();
        assert_eq!(sizes, [ByteSize::new(1024), ByteSize::new(1024)]);
    }
}
