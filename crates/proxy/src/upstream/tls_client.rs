use std::fs::File;
use std::io::Read;
use std::sync::Arc;

use openfirewall_config::model::UpstreamProtocol;
use openfirewall_policy::CompiledUpstream;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

use crate::ProxyError;

/// Largest CA file accepted.
const MAX_CA_BYTES: u64 = 4 * 1024 * 1024;

/// The TLS client config of an upstream with `https://` targets. Reads files: blocking.
pub(crate) fn client_config(upstream: &CompiledUpstream) -> Result<Arc<ClientConfig>, ProxyError> {
    let error = |problem: String| ProxyError::UpstreamTls {
        upstream: upstream.name.clone(),
        problem,
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| error(e.to_string()))?;
    let mut config = if upstream.tls.verify {
        builder
            .with_root_certificates(roots(upstream).map_err(error)?)
            .with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerification(provider)))
            .with_no_client_auth()
    };
    config.alpn_protocols = match upstream.protocol {
        UpstreamProtocol::Http1 => vec![b"http/1.1".to_vec()],
        UpstreamProtocol::Http2 => vec![b"h2".to_vec()],
    };
    Ok(Arc::new(config))
}

/// The name a target's certificate must carry.
pub(crate) fn server_name(upstream: &CompiledUpstream, host: &str) -> Option<ServerName<'static>> {
    let name = upstream.tls.server_name.as_deref().unwrap_or(host);
    ServerName::try_from(name.to_owned()).ok()
}

fn roots(upstream: &CompiledUpstream) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    if let Some(path) = &upstream.tls.ca_file {
        let mut pem = Vec::new();
        File::open(path)
            .and_then(|file| file.take(MAX_CA_BYTES).read_to_end(&mut pem))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        for cert in CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| format!("{}: {e}", path.display()))?;
            store.add(cert).map_err(|e| format!("{}: {e}", path.display()))?;
        }
    } else {
        let found = rustls_native_certs::load_native_certs();
        store.add_parsable_certificates(found.certs);
    }
    if store.is_empty() {
        return Err("no CA certificate to verify the upstream with".to_owned());
    }
    Ok(store)
}

/// `verify: false`: accepts any certificate, still checking handshake signatures.
#[derive(Debug)]
struct NoVerification(Arc<CryptoProvider>);

impl ServerCertVerifier for NoVerification {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}
