//! `cms: wordpress` sites.
#![allow(clippy::unwrap_used, clippy::panic)]

use http::{HeaderMap, Method, Uri, Version};
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{BodyHint, CmsArea, RequestHead, Route, Snapshot, Verdict, compile};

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
        proxy: openfirewall_policy::ProxyOrigin::None,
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

#[test]
fn path_info_runs_the_script_before_it() {
    use Reason::PathNotDeclared;
    let (_dir, snapshot) = snapshot();
    let ip = "203.0.113.5";
    for target in [
        "/xmlrpc.php/x",
        "/XMLRPC.PHP/x",
        "/wp-trackback.php/a",
        "/wp-config.php/x",
    ] {
        assert_eq!(
            reason(&eval(&snapshot, ip, "POST", target, &[])),
            Some(PathNotDeclared),
            "{target}"
        );
    }
    let login = eval(&snapshot, ip, "GET", "/wp-login.php/x", &[]);
    assert_eq!(login.route, Some(Route::Cms(CmsArea::Admin)));
    assert_eq!(reason(&login), Some(Reason::IpDenied));
    let rest = eval(&snapshot, ip, "GET", "/index.php/wp-json/wp/v2/posts", &[]);
    assert_eq!(rest.route, Some(Route::Cms(CmsArea::Rest { users: false })));
    let comments = eval(&snapshot, ip, "POST", "/wp-comments-post.php", &[]);
    assert_eq!(comments.route, Some(Route::Cms(CmsArea::Page)));
}

#[test]
fn query_names_are_read_as_php_registers_them() {
    let (_dir, snapshot) = snapshot();
    for target in [
        "/?rest.route=/wp/v2/users",
        "/?rest_route[]=/wp/v2/users",
        "/?rest_route%00x=/wp/v2/users",
        "/?author[]=1",
        "/?+author=1",
        "/?rest_route=/wp/v2/posts&rest.route=/wp/v2/users",
        "/wp-json/wp/v2/posts?rest.route=/x",
        "/wp-json/wp/v2/posts?_method=GET&_method=DELETE",
    ] {
        let verdict = eval(&snapshot, "203.0.113.5", "GET", target, &[]);
        assert_eq!(reason(&verdict), Some(Reason::ParamUnknown), "{target}");
    }
    // `.method` is `_method` to PHP: the write needs credentials.
    for (method, target) in [
        ("GET", "/wp-json/wp/v2/posts?.method=DELETE"),
        ("GET", "/wp-json/wp/v2/posts?_method=DELETE"),
        ("POST", "/wp-json/wp/v2/posts?.method=PUT"),
    ] {
        let verdict = eval(&snapshot, "203.0.113.5", method, target, &[]);
        assert_eq!(reason(&verdict), Some(Reason::SecurityMissing), "{target}");
    }
}

#[test]
fn author_only_where_wordpress_needs_it() {
    let (_dir, snapshot) = snapshot();
    let visitor = "203.0.113.5";
    assert_eq!(
        reason(&eval(
            &snapshot,
            "10.1.2.3",
            "GET",
            "/wp-admin/edit.php?author=1",
            &[]
        )),
        None
    );
    for (method, target) in [
        ("GET", "/wp-json/wp/v2/posts?author=1"),
        ("POST", "/wp-admin/admin-ajax.php?author=1"),
    ] {
        assert_eq!(
            reason(&eval(&snapshot, visitor, method, target, &[])),
            None,
            "{target}"
        );
    }
    for target in [
        "/?author=1",
        "/page/?author=1",
        "/index.php?author=1",
        "/wp-signup.php?author=1",
        "/wp-activate.php?author=1",
    ] {
        let verdict = eval(&snapshot, visitor, "GET", target, &[]);
        assert_eq!(reason(&verdict), Some(Reason::ParamUnknown), "{target}");
    }
}

/// The head decision, then the body's, for a POST with `content_type` headers.
fn post(snapshot: &Snapshot, target: &str, content_types: &[&[u8]], body: &[u8]) -> Result<(), Reason> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "blog.test".parse().unwrap());
    for value in content_types {
        headers.append("content-type", http::HeaderValue::from_bytes(value).unwrap());
    }
    let uri: Uri = target.parse().unwrap();
    let head = RequestHead {
        peer: "203.0.113.5".parse().unwrap(),
        proxy: openfirewall_policy::ProxyOrigin::None,
        client_cert: false,
        method: &Method::POST,
        uri: &uri,
        version: Version::HTTP_11,
        headers: &headers,
        sni: None,
        body: BodyHint {
            empty: false,
            length: Some(body.len() as u64),
        },
        now: std::time::Instant::now(),
    };
    let verdict = snapshot.evaluate(&head);
    if let Decision::Deny(reason) = verdict.decision {
        return Err(reason);
    }
    let mut inspector = verdict.body.inspector();
    for chunk in body.chunks(1) {
        inspector.feed(chunk)?;
    }
    inspector.finish()
}

const FORM: &[u8] = b"application/x-www-form-urlencoded";

fn part(disposition: &str) -> Vec<u8> {
    format!("--b\r\nContent-Disposition: form-data; {disposition}\r\n\r\nx\r\n--b--\r\n").into_bytes()
}

#[test]
fn form_bodies_are_read_as_php_registers_them() {
    let (_dir, snapshot) = snapshot();
    let form = |body: &[u8]| post(&snapshot, "/", &[FORM], body);
    let spaces = format!("{}rest_route=/wp/v2/users", "+".repeat(100));
    let nul = format!("rest_route%00{}=/wp/v2/users", "x".repeat(1000));
    let index = format!("rest_route[{}]=/wp/v2/users", "x".repeat(1000));
    for body in [
        &b"rest.route=/wp/v2/users"[..],
        spaces.as_bytes(),
        nul.as_bytes(),
        index.as_bytes(),
        b"rest_route[%ff]=/wp/v2/users",
        b"author=1",
    ] {
        assert_eq!(
            form(body),
            Err(Reason::ParamUnknown),
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    assert_eq!(form(b"comment=hi"), Ok(()));
    let comment = post(
        &snapshot,
        "/wp-comments-post.php",
        &[FORM],
        b"author=Ana&comment=x",
    );
    assert_eq!(comment, Ok(()));
    let ajax = post(&snapshot, "/wp-admin/admin-ajax.php", &[FORM], b"author=1");
    assert_eq!(ajax, Ok(()));
}

#[test]
fn multipart_names_are_read_as_php_reads_them() {
    let (_dir, snapshot) = snapshot();
    let multipart = |body: &[u8]| post(&snapshot, "/", &[b"multipart/form-data; boundary=b"], body);
    assert_eq!(multipart(&part("name=\"comment\"")), Ok(()));
    for disposition in [
        "name=\"rest.route\"",
        "name=\"rest_route[]\"",
        "name='rest_route'",
        "name=rest_route x",
        "name=\"rest_route[\\]\"",
        "name==rest_route",
        "name='author'",
        "name=\"author\"",
    ] {
        assert_eq!(
            multipart(&part(disposition)),
            Err(Reason::ParamUnknown),
            "{disposition}"
        );
    }
    let folded = b"--b\r\nContent-Disposition: form-data; name=safe\r\n\x0bX: ; name=rest_route\r\n\r\n/wp/v2/users\r\n--b--\r\n";
    assert!(multipart(folded).is_err());
}

#[test]
fn content_types_php_reads_as_forms() {
    let (_dir, snapshot) = snapshot();
    let body = b"rest_route=/wp/v2/users";
    for content_type in [
        &b"application/x-www-form-urlencoded,x"[..],
        b"application/x-www-form-urlencoded x",
        b"application/x-www-form-urlencoded;\xff",
    ] {
        let refused = post(&snapshot, "/", &[content_type], body);
        assert_eq!(
            refused,
            Err(Reason::ParamUnknown),
            "{}",
            String::from_utf8_lossy(content_type)
        );
    }
    let two = post(&snapshot, "/", &[b"text/plain", FORM], body);
    assert_eq!(two, Err(Reason::ContentTypeNotAllowed));
    for content_type in [
        &b"multipart/form-data; xboundary=a; boundary=b"[..],
        b"multipart/form-data; boundary=\"a\\\"b\"",
    ] {
        let refused = post(&snapshot, "/", &[content_type], &part("name=\"comment\""));
        assert_eq!(refused, Err(Reason::ContentTypeNotAllowed));
    }
    // Boundaries PHP accepts but the scanner cannot follow are refused, not let through.
    let long = "a".repeat(71);
    for boundary in [long.as_str(), "ab!c"] {
        let content_type = format!("multipart/form-data; boundary={boundary}");
        let body = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=rest_route\r\n\r\n/wp/v2/users\r\n--{boundary}--\r\n"
        );
        let refused = post(&snapshot, "/", &[content_type.as_bytes()], body.as_bytes());
        assert_eq!(refused, Err(Reason::ContentTypeNotAllowed), "{boundary}");
    }
    let inspected = post(
        &snapshot,
        "/",
        &[b"multipart/form-data; boundary=b"],
        &part("name=rest_route"),
    );
    assert_eq!(inspected, Err(Reason::ParamUnknown));
}
