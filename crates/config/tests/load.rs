//! Loading real files from a temporary directory.
// Test helpers may panic: a failed setup is a failed test.
#![allow(clippy::unwrap_used)]

use std::path::Path;

use openfirewall_config::model::{IpSource, OnUntrusted};
use openfirewall_config::values::{TargetUrl, UpstreamRef};
use openfirewall_config::{ConfigError, Violation, load_with_env};

fn env(name: &str) -> Option<String> {
    (name == "APP_PORT").then(|| "9000".to_owned())
}

fn write(dir: &Path, name: &str, text: &str) {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

const MAIN: &str = r#"
version: 1
listeners:
  - name: internal
    bind: ["127.0.0.1:8080"]
    tls: off
  - name: public
    bind: ["0.0.0.0:8443"]
    tls: { min_version: "1.3" }
client_ip:
  trusted_proxies: [{ preset: cloudflare }, { cidr: 10.0.0.0/8 }]
  sources: [cf-connecting-ip, x-forwarded-for]
  on_untrusted: reject
upstreams:
  app:
    targets: [{ url: "http://app:${ENV:APP_PORT}" }, { url: "unix:///run/app.sock" }]
    timeouts: { connect: 2s }
    host_header: upstream
include: ["sites/*.yml"]
sites:
  - name: api
    hosts: [api.example.com]
    upstream: app
"#;

#[test]
fn loads_main_file_includes_and_expansions() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "openfirewall.yml", MAIN);
    write(
        dir.path(),
        "sites/web.yml",
        "version: 1\nsites:\n  - name: web\n    hosts: [{ pattern: '*.example.com', exclude: [api.example.com] }]\n    \
         tls: { cert_file: certs/web.pem, key_file: certs/web.key }\n    upstream: http://frontend\n",
    );

    let config = load_with_env(&dir.path().join("openfirewall.yml"), &env).unwrap();

    assert_eq!(config.listeners.len(), 2);
    assert_eq!(config.client_ip.on_untrusted, OnUntrusted::Reject);
    assert_eq!(
        config.client_ip.sources,
        [IpSource::CfConnectingIp, IpSource::XForwardedFor]
    );
    let app = &config.upstreams["app"];
    assert_eq!(app.targets[0].url, TargetUrl::parse("http://app:9000").unwrap());
    assert_eq!(app.timeouts.connect.get().as_secs(), 2);
    assert_eq!(app.timeouts.response_headers.get().as_secs(), 60);
    let names: Vec<_> = config.sites.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["api", "web"]);
    let web = &config.sites[1];
    assert_eq!(
        web.upstream,
        UpstreamRef::Url(TargetUrl::parse("http://frontend:80").unwrap())
    );
    let tls = web.tls.as_ref().unwrap();
    assert!(tls.cert_file.is_absolute());
    assert!(tls.cert_file.ends_with("sites/certs/web.pem"));
    assert_eq!(config.files.len(), 2);
}

#[test]
fn reports_field_path_on_unknown_field() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = "version: 1\nlisteners: [{ name: a, bind: ['127.0.0.1:1'], tls: off, extra: 1 }]\n";
    write(dir.path(), "main.yml", yaml);
    let error = load_with_env(&dir.path().join("main.yml"), &env).unwrap_err();
    assert!(
        matches!(&error, ConfigError::Field { field, .. } if field.starts_with("listeners[0]")),
        "{error}"
    );
}

#[test]
fn rejects_unsupported_version() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "main.yml", "version: 2\n");
    let error = load_with_env(&dir.path().join("main.yml"), &env).unwrap_err();
    assert!(matches!(error, ConfigError::UnsupportedVersion { found: 2, .. }));
}

#[test]
fn collects_every_violation() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = r#"
version: 1
listeners:
  - { name: Bad, bind: ["0.0.0.0:80"], tls: off }
  - { name: dup, bind: ["0.0.0.0:80"] }
  - { name: dup, bind: [] }
client_ip: { on_untrusted: reject }
upstreams:
  empty: { targets: [] }
defaults:
  limits: { header_bytes: 1KiB }
sites:
  - { name: a, hosts: [], upstream: missing }
"#;
    write(dir.path(), "main.yml", yaml);
    let ConfigError::Invalid { violations } = load_with_env(&dir.path().join("main.yml"), &env).unwrap_err()
    else {
        panic!("expected violations");
    };
    let expected = [
        Violation::InvalidName {
            kind: "listener",
            name: "Bad".into(),
        },
        Violation::DuplicateName {
            kind: "listener",
            name: "dup".into(),
        },
        Violation::PlainHttpOnPublicBind {
            listener: "Bad".into(),
            addr: "0.0.0.0:80".parse().unwrap(),
        },
        Violation::DuplicateBind {
            addr: "0.0.0.0:80".parse().unwrap(),
        },
        Violation::EmptyBind {
            listener: "dup".into(),
        },
        Violation::RejectWithoutTrustedProxies,
        Violation::UpstreamWithoutTargets {
            upstream: "empty".into(),
        },
        Violation::SiteWithoutHosts { site: "a".into() },
        Violation::UnknownUpstream {
            site: "a".into(),
            upstream: "missing".into(),
        },
    ];
    for violation in &expected {
        assert!(
            violations.contains(violation),
            "missing {violation:?} in {violations:#?}"
        );
    }
    assert!(
        violations
            .iter()
            .any(|v| matches!(v, Violation::OutOfRange { field, .. } if field.contains("header_bytes")))
    );
}

#[test]
fn plain_http_on_public_bind_is_fine_behind_trusted_proxies() {
    let dir = tempfile::tempdir().unwrap();
    let yaml = "version: 1\nlisteners: [{ name: a, bind: ['0.0.0.0:80'], tls: off }]\n\
                client_ip: { trusted_proxies: [{ cidr: 10.0.0.0/8 }] }\n";
    write(dir.path(), "main.yml", yaml);
    assert!(load_with_env(&dir.path().join("main.yml"), &env).is_ok());
}

#[test]
fn rejects_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "main.yml",
        &format!("version: 1\n#{}\n", "x".repeat(1024 * 1024)),
    );
    let error = load_with_env(&dir.path().join("main.yml"), &env).unwrap_err();
    assert!(matches!(error, ConfigError::TooLarge { .. }));
}
