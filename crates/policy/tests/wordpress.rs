//! `cms: wordpress` sites.
#![allow(clippy::unwrap_used, clippy::panic)]

use http::{HeaderMap, Method, Uri, Version};
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{BodyHint, RequestHead, Snapshot, Verdict, compile};

const MAIN: &str = r#"
version: 1
listeners: [{ name: internal, bind: ["127.0.0.1:8080"], tls: off }]
sites:
  - name: blog
    hosts: [blog.test]
    upstream: http://wp
    policy:
      type: cms
      preset: wordpress
      admin:
        allow_ips: [10.0.0.0/8]
        rate_limit: { rate: 2/minute, burst: 2, key: [client_ip] }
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
    method: &str,
    target: &str,
    extra: &[(&str, &str)],
) -> Verdict<'s> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "blog.test".parse().unwrap());
    for (name, value) in extra {
        headers.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.parse().unwrap(),
        );
    }
    let head = RequestHead {
        peer: peer.parse().unwrap(),
        proxied_client: None,
        client_cert: false,
        method: Box::leak(Box::new(method.parse::<Method>().unwrap())),
        uri: Box::leak(Box::new(target.parse::<Uri>().unwrap())),
        version: Version::HTTP_11,
        headers: Box::leak(Box::new(headers)),
        sni: None,
        body: BodyHint::default(),
        now: std::time::Instant::now(),
    };
    snapshot.evaluate(&head)
}

fn reason(verdict: &Verdict<'_>) -> Option<Reason> {
    match verdict.decision {
        Decision::Allow => None,
        Decision::Deny(reason) | Decision::WouldDeny(reason) => Some(reason),
    }
}

const LOGGED_IN: &[(&str, &str)] = &[("cookie", "wordpress_logged_in_abc=x")];

/// Method, target, extra headers, and the refusal expected (`None`: allowed).
type Case = (
    &'static str,
    &'static str,
    &'static [(&'static str, &'static str)],
    Option<Reason>,
);

#[test]
fn public_surface() {
    use Reason::{ParamUnknown, PathNotDeclared, SecurityMissing};
    let (_dir, snapshot) = snapshot();
    let cases: [Case; 22] = [
        ("GET", "/", &[], None),
        ("GET", "/2026/12/hello-world/?replytocom=3", &[], None),
        ("GET", "/wp-content/themes/t/style.css", &[], None),
        ("POST", "/wp-comments-post.php", &[], None),
        ("POST", "/wp-admin/admin-ajax.php", &[], None),
        ("POST", "/xmlrpc.php", &[], Some(PathNotDeclared)),
        ("GET", "/XMLRPC.php", &[], Some(PathNotDeclared)),
        ("GET", "/wp-config.php", &[], Some(PathNotDeclared)),
        ("GET", "/.env", &[], Some(PathNotDeclared)),
        (
            "GET",
            "/wp-content/uploads/2026/shell.php",
            &[],
            Some(PathNotDeclared),
        ),
        ("GET", "/wp-content/uploads/a.jpg", &[], None),
        ("GET", "/wp-includes/version.php", &[], Some(PathNotDeclared)),
        ("GET", "/?author=1", &[], Some(ParamUnknown)),
        ("GET", "/wp-json/wp/v2/posts", &[], None),
        ("GET", "/wp-json/", &[], Some(PathNotDeclared)),
        ("GET", "/wp-json/evil-plugin/v1/run", &[], Some(PathNotDeclared)),
        ("GET", "/wp-json/wp/v2/users", &[], Some(SecurityMissing)),
        ("GET", "/WP-JSON/WP/V2/Users", &[], Some(SecurityMissing)),
        (
            "GET",
            "/index.php/wp-json/wp/v2/users",
            &[],
            Some(SecurityMissing),
        ),
        ("GET", "/?rest_route=/wp/v2/users", &[], Some(SecurityMissing)),
        (
            "GET",
            "/wp-json/wp/v2/posts?rest_route=/evil/v1/x",
            &[],
            Some(ParamUnknown),
        ),
        ("GET", "/wp-json/wp/v2/users", LOGGED_IN, None),
    ];
    for (method, target, headers, want) in cases {
        let verdict = eval(&snapshot, "203.0.113.5", method, target, headers);
        assert_eq!(reason(&verdict), want, "{method} {target}");
    }
}

#[test]
fn rest_writes_need_credentials_even_through_overrides() {
    let (_dir, snapshot) = snapshot();
    let ip = "203.0.113.5";
    let post = "/wp-json/wp/v2/posts";
    assert_eq!(
        reason(&eval(&snapshot, ip, "POST", post, &[])),
        Some(Reason::SecurityMissing)
    );
    let overridden = "/wp-json/wp/v2/posts/1?_method=DELETE";
    assert_eq!(
        reason(&eval(&snapshot, ip, "GET", overridden, &[])),
        Some(Reason::SecurityMissing)
    );
    let header = [("x-http-method-override", "DELETE")];
    assert_eq!(
        reason(&eval(&snapshot, ip, "GET", post, &header)),
        Some(Reason::SecurityMissing)
    );
    let auth = [("authorization", "Basic YTpi")];
    assert_eq!(reason(&eval(&snapshot, ip, "POST", post, &auth)), None);
}

#[test]
fn admin_by_address_and_rate() {
    let (_dir, snapshot) = snapshot();
    let outside = eval(&snapshot, "203.0.113.5", "GET", "/wp-login.php", &[]);
    assert_eq!(reason(&outside), Some(Reason::IpDenied));
    assert_eq!(
        reason(&eval(&snapshot, "203.0.113.5", "GET", "/wp-admin/", &[])),
        Some(Reason::IpDenied)
    );
    for _ in 0..2 {
        assert_eq!(
            reason(&eval(&snapshot, "10.1.2.3", "POST", "/wp-login.php", &[])),
            None
        );
    }
    let limited = eval(&snapshot, "10.1.2.3", "POST", "/wp-login.php", &[]);
    assert_eq!(reason(&limited), Some(Reason::RateLimited));
    assert!(limited.retry_after.is_some());
}
