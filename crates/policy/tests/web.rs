//! `web` sites: page and form routes, with an OpenAPI part mounted under a prefix.
#![allow(clippy::unwrap_used, clippy::panic)]

use http::{HeaderMap, Method, Uri, Version};
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{BodyHint, RequestHead, Snapshot, Verdict, compile};

const MAIN: &str = r#"
version: 1
listeners: [{ name: internal, bind: ["127.0.0.1:8080"], tls: off }]
sites:
  - name: shop
    hosts: [shop.test]
    upstream: http://app
    presets: [spring]
    limits: { body_bytes: 1KiB }
    policy:
      type: web
      openapi: { spec: api.yml, servers: { override: /api } }
      routes:
        - { path: / }
        - { path: "/products/{slug}", params: { slug: "[a-z0-9-]{1,20}" } }
        - { path: "/{page}" }
        - path: /contact
          methods: [GET, POST]
          body: { content_types: [application/x-www-form-urlencoded] }
        - path: /upload
          methods: [POST]
          body: { content_types: [multipart/form-data], max: 10KiB }
        - { path_prefix: /assets/ }
"#;

const API: &str = r"
openapi: 3.1.0
info: { title: t, version: '1' }
paths:
  /cart:
    get: { operationId: getCart }
";

fn snapshot() -> (tempfile::TempDir, Snapshot) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("openfirewall.yml"), MAIN).unwrap();
    std::fs::write(dir.path().join("api.yml"), API).unwrap();
    let config = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap();
    (dir, compile(&config).unwrap())
}

fn eval<'s>(
    snapshot: &'s Snapshot,
    method: &str,
    target: &str,
    body: Option<(&'static str, u64)>,
) -> Verdict<'s> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "shop.test".parse().unwrap());
    let mut hint = BodyHint::default();
    if let Some((content_type, length)) = body {
        headers.insert("content-type", content_type.parse().unwrap());
        hint = BodyHint {
            empty: false,
            length: Some(length),
        };
    }
    let head = RequestHead {
        peer: "127.0.0.1".parse().unwrap(),
        proxy: openfirewall_policy::ProxyOrigin::None,
        client_cert: false,
        method: Box::leak(Box::new(method.parse::<Method>().unwrap())),
        uri: Box::leak(Box::new(target.parse::<Uri>().unwrap())),
        version: Version::HTTP_11,
        headers: Box::leak(Box::new(headers)),
        sni: None,
        body: hint,
        now: std::time::Instant::now(),
    };
    snapshot.evaluate(&head)
}

/// Method, target, body (content type and length), and the route or refusal expected.
type Case = (
    &'static str,
    &'static str,
    Option<(&'static str, u64)>,
    Result<&'static str, Reason>,
);

#[test]
fn routes_table() {
    use Reason::{BodyTooLarge, ContentTypeNotAllowed, MethodNotAllowed, ParamInvalid, PathNotDeclared};
    let (_dir, snapshot) = snapshot();
    let form = "application/x-www-form-urlencoded";
    let cases: [Case; 17] = [
        ("GET", "/", None, Ok("/")),
        ("HEAD", "/", None, Ok("/")),
        ("GET", "/?utm_source=x", None, Ok("/")),
        ("GET", "/products/blue-mug", None, Ok("/products/{slug}")),
        ("GET", "/products/Blue_Mug", None, Err(ParamInvalid)),
        ("GET", "/products/a/b", None, Err(PathNotDeclared)),
        ("GET", "/about", None, Ok("/{page}")),
        ("POST", "/", None, Err(MethodNotAllowed)),
        ("POST", "/contact", Some((form, 20)), Ok("/contact")),
        (
            "POST",
            "/contact",
            Some(("application/json", 2)),
            Err(ContentTypeNotAllowed),
        ),
        ("POST", "/contact", Some((form, 2048)), Err(BodyTooLarge)),
        ("GET", "/about", Some((form, 2)), Err(ContentTypeNotAllowed)),
        (
            "POST",
            "/upload",
            Some(("multipart/form-data; boundary=x", 5000)),
            Ok("/upload"),
        ),
        ("GET", "/assets/app.js", None, Ok("/assets/**")),
        ("GET", "/api/cart", None, Ok("/api/cart")),
        ("POST", "/api/cart", None, Err(MethodNotAllowed)),
        // `/{page}` matches /actuator, but a template is not an exact declaration.
        ("GET", "/actuator", None, Err(PathNotDeclared)),
    ];
    for (method, target, body, want) in cases {
        let verdict = eval(&snapshot, method, target, body);
        let got = match verdict.decision {
            Decision::Allow => Ok(verdict.route.unwrap().path_template().unwrap().to_owned()),
            Decision::Deny(reason) | Decision::WouldDeny(reason) => Err(reason),
        };
        assert_eq!(got, want.map(str::to_owned), "{method} {target}");
    }
}
