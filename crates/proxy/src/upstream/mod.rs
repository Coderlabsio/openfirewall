//! Connections to upstream targets (TCP, TLS or unix socket), pooled per target, and their
//! health checks.

mod clients;
mod connector;
mod health;
mod tls_client;

pub(crate) use clients::{HttpClient, UpstreamClients};
pub(crate) use health::start_health_checks;
