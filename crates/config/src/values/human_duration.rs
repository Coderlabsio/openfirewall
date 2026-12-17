use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// A duration written with a unit: `500ms`, `60s`, `10m`, `1h`, `14d`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct HumanDuration(Duration);

/// Why a duration could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HumanDurationError {
    /// The number part is missing or not a non-negative integer.
    #[error("duration must be an integer followed by ms, s, m, h or d, got {0:?}")]
    Format(String),
    /// The value does not fit.
    #[error("duration overflows")]
    Overflow,
}

impl HumanDuration {
    /// Wraps a duration.
    #[must_use]
    pub const fn new(duration: Duration) -> Self {
        Self(duration)
    }

    /// A duration of whole seconds.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(Duration::from_secs(secs))
    }

    /// The wrapped duration.
    #[must_use]
    pub const fn get(self) -> Duration {
        self.0
    }

    /// Parses `"<integer><unit>"`.
    ///
    /// # Errors
    /// Returns [`HumanDurationError`] on a bad number or unit, or on overflow.
    pub fn parse(input: &str) -> Result<Self, HumanDurationError> {
        let format_error = || HumanDurationError::Format(input.to_owned());
        let split = input
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(format_error)?;
        let (number, unit) = input.split_at(split);
        let number: u64 = number.parse().map_err(|_| format_error())?;
        let millis_per_unit: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(format_error()),
        };
        let millis = number
            .checked_mul(millis_per_unit)
            .ok_or(HumanDurationError::Overflow)?;
        Ok(Self(Duration::from_millis(millis)))
    }
}

impl TryFrom<String> for HumanDuration {
    type Error = HumanDurationError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for HumanDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ms", self.0.as_millis())
    }
}

impl JsonSchema for HumanDuration {
    fn schema_name() -> Cow<'static, str> {
        "Duration".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "Duration: an integer followed by ms, s, m, h or d.",
            "type": "string",
            "pattern": "^[0-9]+(ms|s|m|h|d)$"
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let ok = [
            ("0s", 0),
            ("500ms", 500),
            ("60s", 60_000),
            ("10m", 600_000),
            ("1h", 3_600_000),
            ("14d", 1_209_600_000),
        ];
        for (input, millis) in ok {
            assert_eq!(
                HumanDuration::parse(input).unwrap().get(),
                Duration::from_millis(millis)
            );
        }
        for bad in ["", "10", "s", "1.5s", "10 s", "10S", "-1s", "1w"] {
            assert!(HumanDuration::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            HumanDuration::parse("99999999999999999d"),
            Err(HumanDurationError::Overflow)
        );
    }
}
