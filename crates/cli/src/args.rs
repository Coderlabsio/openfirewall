use std::net::IpAddr;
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
    /// List what each site lets through, in evaluation order.
    Routes {
        /// Only this site.
        #[arg(long)]
        site: Option<String>,
    },
    /// Show the decision and the response for a request, without sending anything.
    Test {
        /// Evaluate against this site (otherwise the host picks it).
        #[arg(long)]
        site: Option<String>,
        /// Address the request comes from (the TCP peer).
        #[arg(long, default_value = "127.0.0.1")]
        peer: IpAddr,
        /// Request header, `Name: value`. Repeatable.
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Request body, checked like the proxy checks it.
        #[arg(short = 'd', long, conflicts_with = "data_file")]
        data: Option<String>,
        /// Request body read from a file.
        #[arg(long)]
        data_file: Option<std::path::PathBuf>,
        /// Request method.
        method: String,
        /// Path and query (`/users/1?x=y`) or absolute URL (`https://api.example.com/users/1`).
        target: String,
    },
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
