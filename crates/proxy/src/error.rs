use std::net::SocketAddr;
use std::path::PathBuf;

use openfirewall_config::ConfigError;
use openfirewall_policy::PolicyError;

/// Why the proxy could not start or reload.
#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    /// The configuration could not be loaded.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The configuration could not be compiled.
    #[error(transparent)]
    Policy(#[from] PolicyError),
    /// A site certificate or key could not be loaded.
    #[error("site {site:?}: {}: {problem}", path.display())]
    Certificate {
        /// The site.
        site: String,
        /// The certificate or key file.
        path: PathBuf,
        /// What is wrong.
        problem: CertProblem,
    },
    /// A listener's TLS settings were refused by the TLS library.
    #[error("listener {listener:?}: {source}")]
    Tls {
        /// The listener.
        listener: String,
        /// The TLS library error.
        source: rustls::Error,
    },
    /// An upstream's TLS settings could not be loaded.
    #[error("upstream {upstream:?}: {problem}")]
    UpstreamTls {
        /// The upstream.
        upstream: String,
        /// What is wrong.
        problem: String,
    },
    /// A listener address could not be bound.
    #[error("listener {listener:?}: cannot bind {addr}: {source}")]
    Bind {
        /// The listener.
        listener: String,
        /// The address.
        addr: SocketAddr,
        /// The OS error.
        source: std::io::Error,
    },
    /// Configuration files could not be watched.
    #[error("cannot watch configuration files: {0}")]
    Watch(#[from] notify::Error),
    /// A signal handler could not be installed.
    #[error("cannot install signal handler: {0}")]
    Signal(std::io::Error),
    /// A background loading task panicked or was cancelled.
    #[error("configuration loading task failed: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Why a certificate or key file was refused.
#[derive(Debug, thiserror::Error)]
pub enum CertProblem {
    /// The file could not be read.
    #[error("{0}")]
    Read(std::io::Error),
    /// The file is larger than allowed.
    #[error("file is larger than {0} bytes")]
    TooLarge(u64),
    /// The PEM text is malformed.
    #[error("invalid PEM: {0}")]
    Pem(rustls::pki_types::pem::Error),
    /// The certificate file contains no certificate.
    #[error("no certificate found")]
    NoCertificate,
    /// The key is unsupported or does not match the certificate.
    #[error("{0}")]
    Key(rustls::Error),
}
