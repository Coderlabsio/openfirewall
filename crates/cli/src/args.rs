use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Parser)]
#[command(
    name = "openfirewall",
    version,
    about = "Allowlist application firewall and reverse proxy"
)]
pub(crate) struct Args {
    /// Main config file, or a directory containing `openfirewall.yml`.
    #[arg(
        long,
        short,
        env = "OPENFIREWALL_CONFIG",
        default_value = "/etc/openfirewall",
        global = true
    )]
    pub(crate) config: PathBuf,

    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Start the proxy. SIGHUP or a file change reloads; SIGTERM/SIGINT drain and stop.
    Run,
    /// Validate the configuration and certificates, then exit (0 = valid).
    Check,
    /// Print the JSON Schema of a config file.
    Schema {
        /// Which file the schema describes.
        #[arg(long, value_enum, default_value_t = SchemaFile::Global)]
        file: SchemaFile,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum SchemaFile {
    /// `openfirewall.yml`.
    Global,
    /// An included site file (`sites/*.yml`).
    Sites,
}
