use std::sync::Arc;

use openfirewall_config::model::{AlpnProtocol, TlsSettings, TlsVersion};
use rustls::ServerConfig;
use rustls::version::{TLS12, TLS13};

use super::sni_resolver::SniResolver;
use crate::runtime::SharedRuntime;

/// Builds the rustls config of one TLS listener.
pub(crate) fn server_config(
    settings: &TlsSettings,
    protocols: &[AlpnProtocol],
    shared: SharedRuntime,
) -> Result<Arc<ServerConfig>, rustls::Error> {
    let versions: &[_] = match settings.min_version {
        TlsVersion::V1_2 => &[&TLS13, &TLS12],
        TlsVersion::V1_3 => &[&TLS13],
    };
    let mut config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(versions)?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniResolver { shared }));
    config.alpn_protocols = protocols
        .iter()
        .map(|protocol| match protocol {
            AlpnProtocol::H2 => b"h2".to_vec(),
            AlpnProtocol::Http11 => b"http/1.1".to_vec(),
        })
        .collect();
    Ok(Arc::new(config))
}
