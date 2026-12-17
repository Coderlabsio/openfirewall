use std::path::Path;

use anyhow::Context;
use openfirewall_config::model::{LogFormat, LogLevel};
use openfirewall_telemetry::LogOutput;
use tracing::Level;

pub(crate) fn run(config_path: &Path) -> anyhow::Result<()> {
    // Logging settings are needed before the proxy starts; the proxy loads the file again
    // itself, so this first read only picks the log format.
    let config = openfirewall_config::load(config_path)?;
    let output = match config.logging.format {
        LogFormat::Json => LogOutput::Json,
        LogFormat::Text => LogOutput::Text,
    };
    let level = match config.logging.level {
        LogLevel::Error => Level::ERROR,
        LogLevel::Warn => Level::WARN,
        LogLevel::Info => Level::INFO,
        LogLevel::Debug => Level::DEBUG,
    };
    openfirewall_telemetry::init(output, level)?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("cannot start the async runtime")?;
    runtime.block_on(openfirewall_proxy::run(config_path))?;
    Ok(())
}
