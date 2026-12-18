//! The OpenFirewall runtime: binds listeners, terminates TLS, applies the snapshot to each
//! request, forwards allowed requests upstream and reloads configuration without restarting.
#![warn(missing_docs)]

mod error;
mod metrics;
mod request;
mod runtime;
mod server;
mod tls;
mod upstream;

pub use error::{CertProblem, ProxyError};
pub use runtime::Runtime;
pub use server::{Server, run};
