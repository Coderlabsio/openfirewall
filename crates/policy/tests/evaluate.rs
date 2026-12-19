//! The whole request-head pipeline, from YAML files to verdicts and deny responses.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::Path;

use http::{HeaderMap, Method, StatusCode, Uri, Version};
use openfirewall_core::{Decision, Mode, Reason};
use openfirewall_policy::{BodyHint, ProxyOrigin, RequestHead, Snapshot, Verdict, compile};
use openfirewall_responses::RenderContext;

const MAIN: &str = r#"
version: 1
listeners: [{ name: internal, bind: ["127.0.0.1:8080"], tls: off }]
client_ip:
  trusted_proxies: [{ cidr: 10.0.0.0/8 }]
  on_untrusted: reject
defaults:
  limits: { uri_bytes: 256 }
responses:
  templates:
    json: { file: pages/deny.json, content_type: application/json }
  by_class:
    forbidden: { status: 403 }
sites:
  - name: api
    hosts: [api.test]
    upstream: http://app
    policy:
      type: api
      openapi: { spec: specs/api.yml }
      rules:
        - { name: health, match: { path: /health, methods: [GET] }, action: allow }
        - { name: no-admin, match: { path_prefix: /admin/ }, action: deny }
    responses:
      deny: { status: 404, template: json }
      by_class:
        invalid_request: { status: 400, template: json, expose_reason: true }
  - name: web
    hosts: [www.test]
    upstream: http://web
    mode: monitor
    presets: [spring]
    policy: { type: spa, options: { asset_prefixes: [/assets/] } }
  - name: hooks
    hosts: [hooks.test]
    upstream: http://hooks
    policy:
      type: rules
      rules:
        - { name: github, match: { path: /github, methods: [POST] }, action: allow }
        - { name: slow, match: { path: /github }, rate_limit: { key: client_ip, rate: 1/min } }
"#;

const SPEC: &str = r"
openapi: 3.0.3
info: { title: t, version: '1' }
paths:
  /todos:
    get: { operationId: listTodos }
    post:
      operationId: createTodo
      x-openfirewall: { limits: { body_bytes: 100 } }
      requestBody:
        required: true
        content: { application/json: { schema: { type: object } } }
  /todos/{id}:
    get:
      operationId: getTodo
      parameters: [{ name: id, in: path, required: true, schema: { type: integer } }]
";

fn snapshot() -> (tempfile::TempDir, Snapshot) {
    let dir = tempfile::tempdir().unwrap();
    let write = |name: &str, text: &str| {
        let path = dir.path().join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    write("openfirewall.yml", MAIN);
    write("specs/api.yml", SPEC);
    write(
        "pages/deny.json",
        r#"{"status":{{status}},"reason":"{{reason}}"}"#,
    );
    let config = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap();
    let snapshot = compile(&config).unwrap();
    (dir, snapshot)
}

struct Req {
    method: &'static str,
    target: &'static str,
    headers: Vec<(&'static str, &'static str)>,
    peer: &'static str,
    version: Version,
    sni: Option<&'static str>,
    body: BodyHint,
}

fn with_body(mut req: Req, length: u64, content_type: &'static str) -> Req {
    req.body = BodyHint {
        empty: false,
        length: Some(length),
    };
    req.headers.push(("content-type", content_type));
    req
}

fn req(method: &'static str, host: &'static str, target: &'static str) -> Req {
    Req {
        method,
        target,
        headers: vec![("host", host)],
        peer: "10.0.0.1",
        version: Version::HTTP_11,
        sni: None,
        body: BodyHint::default(),
    }
}

fn eval<'s>(snapshot: &'s Snapshot, req: &Req) -> Verdict<'s> {
    let method: Method = req.method.parse().unwrap();
    let uri: Uri = req.target.parse().unwrap();
    let mut headers = HeaderMap::new();
    for (name, value) in &req.headers {
        headers.append(*name, value.parse().unwrap());
    }
    // The verdict borrows only the snapshot; leak the per-call request parts.
    let head = RequestHead {
        peer: req.peer.parse().unwrap(),
        proxy: ProxyOrigin::None,
        client_cert: false,
        method: Box::leak(Box::new(method)),
        uri: Box::leak(Box::new(uri)),
        version: req.version,
        headers: Box::leak(Box::new(headers)),
        sni: req.sni,
        body: req.body,
        now: std::time::Instant::now(),
    };
    snapshot.evaluate(&head)
}

#[test]
fn decisions_table() {
    let (_dir, snapshot) = snapshot();
    let allow = Decision::Allow;
    let deny = Decision::Deny;
    let would = Decision::WouldDeny;
    let long = Box::leak(format!("/todos/{}", "1".repeat(300)).into_boxed_str());
    let cases = [
        (req("GET", "api.test", "/todos"), allow),
        (req("GET", "api.test", "/todos/7?x=1"), deny(Reason::ParamUnknown)),
        (req("GET", "api.test", "/todos/abc"), deny(Reason::ParamInvalid)),
        (req("POST", "api.test", "/todos"), deny(Reason::BodySchemaInvalid)),
        (
            with_body(req("POST", "api.test", "/todos"), 2, "application/json"),
            allow,
        ),
        (
            with_body(req("POST", "api.test", "/todos"), 2, "text/plain"),
            deny(Reason::ContentTypeNotAllowed),
        ),
        (
            with_body(req("POST", "api.test", "/todos"), 101, "application/json"),
            deny(Reason::BodyTooLarge),
        ),
        (
            with_body(req("GET", "api.test", "/todos"), 2, "application/json"),
            deny(Reason::ContentTypeNotAllowed),
        ),
        (
            req("GET", "www.test", "/actuator/env"),
            would(Reason::PathNotDeclared),
        ),
        (req("HEAD", "api.test", "/todos/7"), allow),
        (req("GET", "api.test", "/health"), allow),
        (
            req("DELETE", "api.test", "/todos/7"),
            deny(Reason::MethodNotAllowed),
        ),
        (req("POST", "api.test", "/health"), deny(Reason::MethodNotAllowed)),
        (req("GET", "api.test", "/users"), deny(Reason::PathNotDeclared)),
        (req("GET", "api.test", "/admin/x"), deny(Reason::PathNotDeclared)),
        (
            req("GET", "api.test", "/todos/../admin"),
            deny(Reason::NormalizationFailed),
        ),
        (
            req("GET", "api.test", "/todos/%2e%2e/x"),
            deny(Reason::NormalizationFailed),
        ),
        (req("GET", "api.test", long), deny(Reason::UriTooLong)),
        (req("GET", "nope.test", "/todos"), deny(Reason::HostUnknown)),
        (req("GET", "www.test", "/"), allow),
        (req("GET", "www.test", "/assets/app.js"), allow),
        (req("GET", "www.test", "/.env"), would(Reason::PathNotDeclared)),
        (req("POST", "www.test", "/login"), would(Reason::MethodNotAllowed)),
        (
            req("GET", "www.test", "/a//b"),
            would(Reason::NormalizationFailed),
        ),
        (req("POST", "hooks.test", "/github"), allow),
        (req("POST", "hooks.test", "/github"), deny(Reason::RateLimited)),
        (
            req("GET", "hooks.test", "/github"),
            deny(Reason::MethodNotAllowed),
        ),
        (
            req("POST", "hooks.test", "/gitlab"),
            deny(Reason::PathNotDeclared),
        ),
    ];
    for (request, want) in cases {
        let verdict = eval(&snapshot, &request);
        assert_eq!(
            verdict.decision, want,
            "{} {} {:?}",
            request.method, request.target, request.headers
        );
    }
}

#[test]
fn protocol_checks_ignore_monitor_mode() {
    let (_dir, snapshot) = snapshot();
    let with = |mut request: Req, extra: &[(&'static str, &'static str)]| {
        request.headers.extend_from_slice(extra);
        eval(&snapshot, &request).decision
    };
    let smuggling = Decision::Deny(Reason::SmugglingSuspected);
    let get = || req("GET", "www.test", "/");
    assert_eq!(
        with(
            get(),
            &[("content-length", "1"), ("transfer-encoding", "chunked")]
        ),
        smuggling
    );
    assert_eq!(with(get(), &[("host", "www.test")]), smuggling, "repeated Host");
    let mut absolute = req("GET", "api.test", "http://www.test/");
    absolute.headers = vec![("host", "api.test")];
    assert_eq!(
        eval(&snapshot, &absolute).decision,
        smuggling,
        "Host differs from authority"
    );
    assert_eq!(
        with(get(), &[("upgrade", "websocket")]),
        Decision::Deny(Reason::UpgradeNotAllowed)
    );
    let mut outsider = get();
    outsider.peer = "8.8.8.8";
    assert_eq!(
        eval(&snapshot, &outsider).decision,
        Decision::Deny(Reason::IpDenied)
    );
    let mut fronted = get();
    fronted.sni = Some("api.test");
    assert_eq!(
        eval(&snapshot, &fronted).decision,
        Decision::Deny(Reason::HostUnknown)
    );
    fronted.sni = Some("www.test");
    assert_eq!(eval(&snapshot, &fronted).decision, Decision::Allow);
}

#[test]
fn verdict_carries_route_and_mode() {
    let (_dir, snapshot) = snapshot();
    let verdict = eval(&snapshot, &req("GET", "api.test", "/todos/7"));
    let route = verdict.route.unwrap();
    assert_eq!(route.operation_id(), Some("getTodo"));
    assert_eq!(route.path_template(), Some("/todos/{id}"));
    assert_eq!(verdict.mode, Some(Mode::Enforce));
    let denied = eval(&snapshot, &req("GET", "api.test", "/admin/x"));
    assert_eq!(denied.route.unwrap().rule(), Some("no-admin"));
    assert_eq!(
        eval(&snapshot, &req("GET", "www.test", "/x")).mode,
        Some(Mode::Monitor)
    );
}

#[test]
fn deny_responses_follow_site_and_class() {
    let (dir, snapshot) = snapshot();
    let respond = |site: Option<&str>, reason| {
        let site = site.map(|name| snapshot.site_by_name(name).unwrap());
        let context = RenderContext {
            reason,
            request_id: "r",
            host: "api.test",
            timestamp: "t",
            retry_after: None,
        };
        snapshot.respond(site, &context)
    };
    let not_declared = respond(Some("api"), Reason::PathNotDeclared);
    assert_eq!(not_declared.status, StatusCode::NOT_FOUND);
    assert_eq!(not_declared.body, r#"{"status":404,"reason":""}"#);
    let invalid = respond(Some("api"), Reason::NormalizationFailed);
    assert_eq!(invalid.body, r#"{"status":400,"reason":"normalization_failed"}"#);
    let forbidden = respond(Some("web"), Reason::IpDenied);
    assert_eq!(
        (forbidden.status, forbidden.body.len()),
        (StatusCode::FORBIDDEN, 0)
    );
    assert_eq!(
        respond(None, Reason::HostUnknown).status,
        StatusCode::MISDIRECTED_REQUEST
    );
    let smuggling = respond(Some("api"), Reason::SmugglingSuspected);
    assert_eq!(smuggling.status, StatusCode::BAD_REQUEST);
    assert_eq!(smuggling.headers["connection"], "close");
    assert_eq!(
        respond(Some("api"), Reason::UpstreamTimeout).status,
        StatusCode::GATEWAY_TIMEOUT
    );
    assert_eq!(
        respond(None, Reason::UpgradeNotAllowed).status,
        StatusCode::NOT_FOUND
    );
    let files = &snapshot.files;
    assert!(
        files.contains(&dir.path().join("specs/api.yml"))
            && files.contains(&dir.path().join("pages/deny.json"))
    );
    assert!(Path::new(&files[0]).is_absolute());
}

#[test]
fn bad_spec_fails_compile() {
    let (dir, _) = snapshot();
    std::fs::write(dir.path().join("specs/api.yml"), "openapi: 2.0\n").unwrap();
    let config = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap();
    let error = compile(&config).unwrap_err();
    assert!(error.to_string().contains("site \"api\""), "{error}");
}

#[test]
fn a_proxy_protocol_connection_ignores_forwarding_headers() {
    let (_dir, snapshot) = snapshot();
    let mut headers = HeaderMap::new();
    headers.insert("host", "www.test".parse().unwrap());
    headers.insert("x-forwarded-for", "1.2.3.4".parse().unwrap());
    let uri: Uri = "/".parse().unwrap();
    let client = |proxy| {
        let head = RequestHead {
            peer: "10.0.0.1".parse().unwrap(),
            proxy,
            client_cert: false,
            method: &Method::GET,
            uri: &uri,
            version: Version::HTTP_11,
            headers: &headers,
            sni: None,
            body: BodyHint::default(),
            now: std::time::Instant::now(),
        };
        snapshot.evaluate(&head).client
    };
    let balancer = client(ProxyOrigin::Balancer);
    assert_eq!(balancer.ip, "10.0.0.1".parse::<std::net::IpAddr>().unwrap());
    assert!(!balancer.via_trusted_proxy);
    let proxied = client(ProxyOrigin::Client("::ffff:198.51.100.7".parse().unwrap()));
    assert_eq!(proxied.ip, "198.51.100.7".parse::<std::net::IpAddr>().unwrap());
    assert!(!proxied.via_trusted_proxy);
    // Without PROXY protocol, the trusted peer's header names the client.
    assert_eq!(
        client(ProxyOrigin::None).ip,
        "1.2.3.4".parse::<std::net::IpAddr>().unwrap()
    );
}
