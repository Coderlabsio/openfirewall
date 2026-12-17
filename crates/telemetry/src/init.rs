use tracing::Level;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt;

/// Line format for stdout.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogOutput {
    /// One JSON object per line, fields at the top level.
    Json,
    /// Human-readable, for development.
    Text,
}

/// Why logging could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// A global subscriber is already installed.
    #[error("a global log subscriber is already installed")]
    AlreadyInstalled,
}

/// Installs the global subscriber writing to stdout. Call once, at startup.
///
/// # Errors
/// Returns [`TelemetryError::AlreadyInstalled`] if called twice.
pub fn init(output: LogOutput, level: Level) -> Result<(), TelemetryError> {
    let builder = fmt()
        .with_writer(std::io::stdout)
        .with_max_level(LevelFilter::from_level(level));
    let result = match output {
        LogOutput::Json => builder
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .try_init(),
        LogOutput::Text => builder.try_init(),
    };
    result.map_err(|_| TelemetryError::AlreadyInstalled)
}
