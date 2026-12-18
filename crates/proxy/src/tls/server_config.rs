use std::sync::Arc;

use std::fs::File;
use std::io::Read;

use openfirewall_config::model::{AlpnProtocol, ClientAuth, ClientAuthMode, TlsSettings, TlsVersion};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::WebPkiClientVerifier;
use rustls::server::danger::ClientCertVerifier;
use rustls::version::{TLS12, TLS13};
use rustls::{RootCertStore, ServerConfig};

/// Largest client CA file read.
const MAX_CA_BYTES: u64 = 1024 * 1024;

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
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(provider.clone()).with_protocol_versions(versions)?;
    let builder = match client_verifier(&settings.client_auth, provider)? {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(SniResolver { shared }));
    config.alpn_protocols = protocols
        .iter()
        .map(|protocol| match protocol {
            AlpnProtocol::H2 => b"h2".to_vec(),
            AlpnProtocol::Http11 => b"http/1.1".to_vec(),
        })
        .collect();
    Ok(Arc::new(config))
}

/// The client certificate verifier for `client_auth`, or `None` for `mode: off`.
fn client_verifier(
    auth: &ClientAuth,
    provider: Arc<CryptoProvider>,
) -> Result<Option<Arc<dyn ClientCertVerifier>>, rustls::Error> {
    if auth.mode == ClientAuthMode::Off {
        return Ok(None);
    }
    let path = auth
        .ca_file
        .as_ref()
        .ok_or_else(|| rustls::Error::General("client_auth needs ca_file".to_owned()))?;
    let general = |e: &dyn std::fmt::Display| rustls::Error::General(format!("{}: {e}", path.display()));
    let mut pem = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAX_CA_BYTES).read_to_end(&mut pem))
        .map_err(|e| general(&e))?;
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pem) {
        roots.add(cert.map_err(|e| general(&e))?)?;
    }
    if roots.is_empty() {
        return Err(general(&"no CA certificate"));
    }
    let builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    let builder = if auth.mode == ClientAuthMode::Optional {
        builder.allow_unauthenticated()
    } else {
        builder
    };
    builder.build().map(Some).map_err(|e| general(&e))
}
