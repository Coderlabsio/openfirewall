use schemars::JsonSchema;
use serde::Deserialize;

/// Log output settings. Read at startup; changes need a restart.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    /// Line format on stdout.
    pub format: LogFormat,
    /// Minimum level of event logs.
    pub level: LogLevel,
    /// Which requests get an access log line. Applied on reload.
    pub decisions: LogDecisions,
}

/// Line format.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// One JSON object per line.
    #[default]
    Json,
    /// Human-readable text, for development.
    Text,
}

/// Minimum level.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// Normal operation.
    #[default]
    Info,
    /// Verbose.
    Debug,
}

/// Which requests are logged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogDecisions {
    /// Every request.
    #[default]
    All,
    /// Denied requests and upstream errors only.
    DenyOnly,
}
