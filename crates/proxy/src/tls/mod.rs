//! TLS termination: certificates per site, chosen by SNI from the live runtime.

mod cert_expiry;
mod cert_store;
mod server_config;
mod sni_resolver;

pub(crate) use cert_store::CertStore;
pub(crate) use server_config::server_config;
