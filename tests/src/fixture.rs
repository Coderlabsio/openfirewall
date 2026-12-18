//! Config directories in temporary folders.

use std::path::PathBuf;

use openfirewall_proxy::Server;
use rcgen::CertifiedKey;
use rustls::pki_types::CertificateDer;
use tempfile::TempDir;

/// A config directory holding `openfirewall.yml`.
pub struct Fixture {
    pub dir: TempDir,
}

impl Fixture {
    pub fn new(main: &str) -> Self {
        let fixture = Self {
            dir: tempfile::tempdir().unwrap(),
        };
        fixture.write("openfirewall.yml", main);
        fixture
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    pub fn write(&self, name: &str, text: &str) {
        let path = self.path(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    /// Writes a self-signed certificate for `host` as `<stem>.pem`/`<stem>.key`.
    pub fn write_cert(&self, stem: &str, host: &str) -> CertificateDer<'static> {
        let CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
        self.write(&format!("{stem}.pem"), &cert.pem());
        self.write(&format!("{stem}.key"), &signing_key.serialize_pem());
        cert.der().clone()
    }

    /// Writes a CA as `<stem>.pem` and returns a client certificate it signed, with its key.
    pub fn write_client_ca(&self, stem: &str) -> crate::client::ClientIdentity {
        use rcgen::{
            BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
        };
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = CertifiedIssuer::self_signed(ca_params, KeyPair::generate().unwrap()).unwrap();
        self.write(&format!("{stem}.pem"), &ca.pem());
        let mut params = CertificateParams::new(vec!["client.test".to_owned()]).unwrap();
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        (vec![cert.der().clone()], key)
    }

    /// Reads a file written into the fixture.
    pub fn read(&self, name: &str) -> String {
        std::fs::read_to_string(self.path(name)).unwrap()
    }

    pub async fn start(&self) -> Server {
        Server::start(&self.path("openfirewall.yml")).await.unwrap()
    }
}

/// The first bound address of the first listener.
pub fn addr(server: &Server) -> std::net::SocketAddr {
    server.local_addrs()[0].1
}
