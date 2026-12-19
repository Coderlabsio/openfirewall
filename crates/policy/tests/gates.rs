//! Site gates (`pre_rules`) and `passthrough` sites.
#![allow(clippy::unwrap_used, clippy::panic)]

use http::{HeaderMap, Method, Uri, Version};
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{BodyHint, RequestHead, Snapshot, Verdict, compile};

const MAIN: &str = r#"
version: 1
listeners: [{ name: internal, bind: ["127.0.0.1:8080"], tls: off }]
sites:
  - name: grafana
    hosts: [obs.test]
    upstream: http://grafana
    mode: monitor
    policy:
      type: passthrough
      pre_rules:
        - { name: vpn-only, match: { client_ip_not_in: [10.8.0.0/16] }, action: deny }
      rules:
        - { name: no-admin, match: { path_prefix: /admin/ }, action: deny }
  - name: staging
    hosts: [stg.test]
    upstream: http://web
    policy:
      type: spa
      pre_rules:
        - name: access
          require_header: { name: X-Env-Access, equals: s3cret }
          strip_after_check: true
        - { name: no-office, match: { path_prefix: /ops/, client_ip_in: [192.0.2.0/24] }, action: deny }
  - name: shop
    hosts: [shop.test]
    upstream: http://shop
    policy:
      type: spa
      pre_rules:
        - { name: login, match: { path: /wp-login.php }, action: deny }
        - { name: admin, match: { path_prefix: /Admin }, action: deny }
        - { name: php-admin, match: { path_prefix: /index.php/admin }, action: deny }
        - { name: internal, match: { path: /api.php/internal }, action: deny }
"#;

fn snapshot() -> (tempfile::TempDir, Snapshot) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("openfirewall.yml"), MAIN).unwrap();
    let config = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap();
    (dir, compile(&config).unwrap())
}

fn eval<'s>(
    snapshot: &'s Snapshot,
    peer: &str,
    host: &str,
    target: &str,
    extra: &[(&str, &str)],
) -> Verdict<'s> {
    let mut headers = HeaderMap::new();
    headers.insert("host", host.parse().unwrap());
    for (name, value) in extra {
        headers.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    let head = RequestHead {
        peer: peer.parse().unwrap(),
        proxy: openfirewall_policy::ProxyOrigin::None,
        client_cert: false,
        method: Box::leak(Box::new(Method::GET)),
        uri: Box::leak(Box::new(target.parse::<Uri>().unwrap())),
        version: Version::HTTP_11,
        headers: Box::leak(Box::new(headers)),
        sni: None,
        body: BodyHint::default(),
        now: std::time::Instant::now(),
    };
    snapshot.evaluate(&head)
}

#[test]
fn passthrough_behind_an_ip_gate() {
    let (_dir, snapshot) = snapshot();
    let vpn = eval(&snapshot, "10.8.1.2", "obs.test", "/d/anything?x=1", &[]);
    assert_eq!(vpn.decision, Decision::Allow);
    // Gates enforce even in monitor mode.
    let outside = eval(&snapshot, "203.0.113.9", "obs.test", "/", &[]);
    assert_eq!(outside.decision, Decision::Deny(Reason::GateDenied));
    assert_eq!(outside.route.unwrap().rule(), Some("vpn-only"));
    // Rules still run on a passthrough site (monitor here, so would_deny).
    let admin = eval(&snapshot, "10.8.1.2", "obs.test", "/admin/users", &[]);
    assert_eq!(admin.decision, Decision::WouldDeny(Reason::PathNotDeclared));
}

#[test]
fn header_gate_with_strip() {
    let (_dir, snapshot) = snapshot();
    let ok = eval(
        &snapshot,
        "127.0.0.1",
        "stg.test",
        "/",
        &[("x-env-access", "s3cret")],
    );
    assert_eq!(ok.decision, Decision::Allow);
    assert_eq!(ok.strip_headers.len(), 1);
    assert_eq!(ok.strip_headers[0], "x-env-access");
    for headers in [
        vec![],
        vec![("x-env-access", "s3cre")],
        vec![("x-env-access", "s3cret"), ("x-env-access", "s3cret")],
    ] {
        let verdict = eval(&snapshot, "127.0.0.1", "stg.test", "/", &headers);
        assert_eq!(
            verdict.decision,
            Decision::Deny(Reason::GateDenied),
            "{headers:?}"
        );
    }
    let office = [("x-env-access", "s3cret")];
    assert_eq!(
        eval(&snapshot, "192.0.2.7", "stg.test", "/ops/x", &office).decision,
        Decision::Deny(Reason::GateDenied)
    );
    assert_eq!(
        eval(&snapshot, "192.0.2.7", "stg.test", "/app", &office).decision,
        Decision::Allow
    );
    // A path that does not normalize cannot step around a path-scoped gate.
    assert_eq!(
        eval(&snapshot, "192.0.2.7", "stg.test", "/ops/%2e%2e/ops/x", &office).decision,
        Decision::Deny(Reason::GateDenied)
    );
}

#[test]
fn passthrough_needs_a_gate() {
    let dir = tempfile::tempdir().unwrap();
    let main = MAIN.replace("client_ip_not_in: [10.8.0.0/16]", "path_prefix: /x/");
    std::fs::write(dir.path().join("openfirewall.yml"), main).unwrap();
    let error = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap_err();
    assert!(
        error.to_string().contains("passthrough site needs a pre_rule"),
        "{error}"
    );
}

#[test]
fn gate_paths_match_as_the_backend_routes_them() {
    let (_dir, snapshot) = snapshot();
    let gate = |target| eval(&snapshot, "127.0.0.1", "shop.test", target, &[]);
    for (target, name) in [
        ("/wp-login.php", "login"),
        ("/WP-LOGIN.PHP", "login"),
        ("/wp-login.php/x", "login"),
        ("/wp-login.php;x", "login"),
        ("/admin/x", "admin"),
        ("/Admin;a/x", "admin"),
        ("/index.php/admin/dashboard", "php-admin"),
        ("/INDEX.PHP;x/Admin/dashboard", "php-admin"),
        ("/api.php/internal", "internal"),
        ("/api.php/Internal;x", "internal"),
    ] {
        let verdict = gate(target);
        assert_eq!(verdict.decision, Decision::Deny(Reason::GateDenied), "{target}");
        assert_eq!(verdict.route.unwrap().rule(), Some(name), "{target}");
    }
    assert_eq!(gate("/shop").decision, Decision::Allow);
    assert_eq!(gate("/index.php/shop").decision, Decision::Allow);
    assert_eq!(gate("/api.php/public").decision, Decision::Allow);
}
