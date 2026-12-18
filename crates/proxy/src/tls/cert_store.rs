use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use super::cert_expiry::not_after;

use openfirewall_config::model::SiteTls;
use openfirewall_policy::{CompiledSite, Snapshot};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

use crate::{CertProblem, ProxyError};

/// Largest certificate or key file accepted.
const MAX_PEM_BYTES: u64 = 1024 * 1024;

/// One certified key per site, indexed like [`Snapshot::sites`].
#[derive(Debug)]
pub(crate) struct CertStore {
    by_site: Vec<Option<Arc<CertifiedKey>>>,
    /// The leaf certificate's `notAfter`, by site name.
    expiry: Vec<(String, SystemTime)>,
}

impl CertStore {
    /// Reads and checks every site certificate. Blocking.
    pub(crate) fn load(snapshot: &Snapshot) -> Result<Self, ProxyError> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let by_site = snapshot
            .sites
            .iter()
            .map(|site| {
                site.tls
                    .as_ref()
                    .map(|tls| load_pair(site, tls, &provider).map(Arc::new))
                    .transpose()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let expiry = snapshot
            .sites
            .iter()
            .zip(&by_site)
            .filter_map(|(site, key)| {
                let leaf = key.as_ref()?.end_entity_cert().ok()?;
                Some((site.id.to_string(), not_after(leaf)?))
            })
            .collect();
        Ok(Self { by_site, expiry })
    }

    /// Logs certificates that expired or expire within `warning`.
    pub(crate) fn warn_expiring(&self, warning: Duration, now: SystemTime) {
        for (site, end) in &self.expiry {
            match end.duration_since(now) {
                Err(_) => tracing::error!(site = %site, "TLS certificate has expired"),
                Ok(left) if left <= warning => tracing::warn!(
                    site = %site,
                    days_left = left.as_secs() / 86_400,
                    "TLS certificate expires soon"
                ),
                Ok(_) => {}
            }
        }
    }

    /// Seconds until each site's certificate expires (negative once expired), for metrics.
    pub(crate) fn expiry(&self) -> &[(String, SystemTime)] {
        &self.expiry
    }

    pub(crate) fn get(&self, site: usize) -> Option<Arc<CertifiedKey>> {
        self.by_site.get(site).cloned().flatten()
    }
}

fn load_pair(
    site: &CompiledSite,
    tls: &SiteTls,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, ProxyError> {
    let error = |path: &Path, problem| ProxyError::Certificate {
        site: site.id.to_string(),
        path: path.to_owned(),
        problem,
    };
    let cert_pem = read_pem(&tls.cert_file).map_err(|p| error(&tls.cert_file, p))?;
    let certs = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| error(&tls.cert_file, CertProblem::Pem(e)))?;
    if certs.is_empty() {
        return Err(error(&tls.cert_file, CertProblem::NoCertificate));
    }
    let key_pem = read_pem(&tls.key_file).map_err(|p| error(&tls.key_file, p))?;
    let key =
        PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| error(&tls.key_file, CertProblem::Pem(e)))?;
    // `from_der` also checks that the key belongs to the leaf certificate.
    CertifiedKey::from_der(certs, key, provider).map_err(|e| error(&tls.key_file, CertProblem::Key(e)))
}

fn read_pem(path: &Path) -> Result<Vec<u8>, CertProblem> {
    let file = File::open(path).map_err(CertProblem::Read)?;
    let mut bytes = Vec::new();
    file.take(MAX_PEM_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(CertProblem::Read)?;
    if bytes.len() as u64 > MAX_PEM_BYTES {
        return Err(CertProblem::TooLarge(MAX_PEM_BYTES));
    }
    Ok(bytes)
}
