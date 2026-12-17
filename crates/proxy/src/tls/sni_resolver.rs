use std::fmt;
use std::sync::Arc;

use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

use crate::runtime::SharedRuntime;

/// Picks the site certificate for the SNI name from the live runtime, so certificate
/// changes take effect on reload. No SNI, or an unknown name, fails the handshake.
pub(crate) struct SniResolver {
    pub(crate) shared: SharedRuntime,
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?;
        let runtime = self.shared.load();
        let site = runtime.snapshot.route_server_name(name)?;
        runtime.certs.get(site)
    }
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SniResolver")
    }
}
