use std::borrow::Cow;
use std::fmt;
use std::time::Duration;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::Deserialize;

/// A request rate: `10/s`, `30/min`, `1000/h`, `5000/day`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Rate {
    count: u32,
    period: Duration,
}

/// Why a rate could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("rate must look like 10/s, 30/min, 1000/h or 5000/day (1 to 1000000), got {0:?}")]
pub struct RateError(String);

/// Highest count accepted, so token arithmetic never overflows.
const MAX_COUNT: u32 = 1_000_000;

impl Rate {
    /// Parses `"<count>/<unit>"`.
    ///
    /// # Errors
    /// Returns [`RateError`] on a bad count or unit.
    pub fn parse(input: &str) -> Result<Self, RateError> {
        let error = || RateError(input.to_owned());
        let (count, unit) = input.split_once('/').ok_or_else(error)?;
        let count: u32 = count.trim().parse().map_err(|_| error())?;
        if !(1..=MAX_COUNT).contains(&count) {
            return Err(error());
        }
        let secs = match unit.trim() {
            "s" | "sec" | "second" => 1,
            "m" | "min" | "minute" => 60,
            "h" | "hour" => 3_600,
            "d" | "day" => 86_400,
            _ => return Err(error()),
        };
        Ok(Self {
            count,
            period: Duration::from_secs(secs),
        })
    }

    /// Requests allowed per period.
    #[must_use]
    pub const fn count(self) -> u32 {
        self.count
    }

    /// The period.
    #[must_use]
    pub const fn period(self) -> Duration {
        self.period
    }

    /// Time between two requests at a steady rate.
    #[must_use]
    pub fn interval(self) -> Duration {
        self.period / self.count
    }
}

impl TryFrom<String> for Rate {
    type Error = RateError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unit = match self.period.as_secs() {
            1 => "s",
            60 => "min",
            3_600 => "h",
            _ => "day",
        };
        write!(f, "{}/{unit}", self.count)
    }
}

impl JsonSchema for Rate {
    fn schema_name() -> Cow<'static, str> {
        "Rate".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "type": "string",
            "pattern": "^[0-9]+/(s|sec|second|m|min|minute|h|hour|d|day)$",
            "description": "Requests per period: 10/s, 30/min, 1000/h, 5000/day."
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        let ok = [
            ("10/s", 10, 1),
            ("30/min", 30, 60),
            ("1000/h", 1000, 3600),
            ("5/day", 5, 86_400),
        ];
        for (text, count, secs) in ok {
            let rate = Rate::parse(text).unwrap();
            assert_eq!((rate.count(), rate.period().as_secs()), (count, secs), "{text}");
        }
        assert_eq!(Rate::parse("30/min").unwrap().to_string(), "30/min");
        assert_eq!(Rate::parse("4/s").unwrap().interval(), Duration::from_millis(250));
        for bad in ["", "10", "0/s", "-1/s", "10/week", "1000001/s", "x/s"] {
            assert!(Rate::parse(bad).is_err(), "{bad:?}");
        }
    }
}
