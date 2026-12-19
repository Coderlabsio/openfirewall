//! Framework presets on a site that otherwise lets everything through: path parameters,
//! unparsable queries and body fields must not get around them.
#![allow(clippy::unwrap_used, clippy::panic)]

use http::{HeaderMap, Method, Uri, Version};
use openfirewall_core::{Decision, Reason};
use openfirewall_policy::{BodyHint, RequestHead, Snapshot, compile};

const MAIN: &str = r#"
version: 1
listeners: [{ name: internal, bind: ["127.0.0.1:8080"], tls: off }]
sites:
  - name: app
    hosts: [app.test]
    upstream: http://app
    presets: [laravel, spring, php]
    policy:
      type: rules
      rules: [{ name: all, match: { path_prefix: / }, action: allow }]
"#;

fn snapshot() -> (tempfile::TempDir, Snapshot) {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("openfirewall.yml"), MAIN).unwrap();
    let config = openfirewall_config::load(&dir.path().join("openfirewall.yml")).unwrap();
    let snapshot = compile(&config).unwrap();
    (dir, snapshot)
}

/// The head decision, then the body decision when the head passed.
fn decide(
    snapshot: &Snapshot,
    method: &str,
    target: &str,
    body: Option<(&str, &[u8])>,
) -> Result<(), Reason> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "app.test".parse().unwrap());
    if let Some((content_type, _)) = body {
        headers.insert("content-type", content_type.parse().unwrap());
    }
    let method: Method = method.parse().unwrap();
    let uri: Uri = target.parse().unwrap();
    let head = RequestHead {
        peer: "127.0.0.1".parse().unwrap(),
        proxy: openfirewall_policy::ProxyOrigin::None,
        client_cert: false,
        method: &method,
        uri: &uri,
        version: Version::HTTP_11,
        headers: &headers,
        sni: None,
        body: body.map_or_else(BodyHint::default, |(_, bytes)| BodyHint {
            empty: false,
            length: Some(bytes.len() as u64),
        }),
        now: std::time::Instant::now(),
    };
    let verdict = snapshot.evaluate(&head);
    if let Decision::Deny(reason) = verdict.decision {
        return Err(reason);
    }
    let Some((_, bytes)) = body else { return Ok(()) };
    let mut inspector = verdict.body.inspector();
    for chunk in bytes.chunks(3) {
        inspector.feed(chunk)?;
    }
    inspector.finish()
}

#[test]
fn path_parameters_do_not_hide_debug_paths() {
    let (_dir, snapshot) = snapshot();
    let get = |target| decide(&snapshot, "GET", target, None);
    assert_eq!(get("/posts/1"), Ok(()));
    for target in [
        "/actuator;x/env",
        "/actuator;jsessionid=1",
        "/telescope;a/requests",
        "/x/index.php;x",
    ] {
        assert_eq!(get(target), Err(Reason::PathNotDeclared), "{target}");
    }
}

#[test]
fn an_unparsable_query_does_not_hide_a_method_override() {
    let (_dir, snapshot) = snapshot();
    assert_eq!(
        decide(&snapshot, "POST", "/posts/1?_method=DELETE&x=%zz", None),
        Err(Reason::ParamUnknown)
    );
}

#[test]
fn method_override_fields_are_refused_in_bodies() {
    let (_dir, snapshot) = snapshot();
    let form = "application/x-www-form-urlencoded";
    let post = |content_type, body: &[u8]| decide(&snapshot, "POST", "/posts/1", Some((content_type, body)));
    assert_eq!(post(form, b"title=a&body=b"), Ok(()));
    assert_eq!(post(form, b"title=a&_method=DELETE"), Err(Reason::ParamUnknown));
    assert_eq!(post(form, b"%5Fmethod=DELETE"), Err(Reason::ParamUnknown));
    assert_eq!(post(form, b"title=a&_method"), Err(Reason::ParamUnknown));
    let multipart = "multipart/form-data; boundary=b";
    let part = |name: &str| {
        format!("--b\r\ncontent-disposition: form-data; name=\"{name}\"\r\n\r\nDELETE\r\n--b--\r\n")
    };
    assert_eq!(post(multipart, part("title").as_bytes()), Ok(()));
    assert_eq!(
        post(multipart, part("_method").as_bytes()),
        Err(Reason::ParamUnknown)
    );
}

#[test]
fn method_overrides_are_read_as_php_registers_them() {
    let (_dir, snapshot) = snapshot();
    for target in [
        "/posts/1?.method=DELETE",
        "/posts/1?_method[]=DELETE",
        "/posts/1?+_method=DELETE",
    ] {
        assert_eq!(
            decide(&snapshot, "POST", target, None),
            Err(Reason::ParamUnknown),
            "{target}"
        );
    }
    let form = "application/x-www-form-urlencoded";
    let post = |content_type, body: &[u8]| decide(&snapshot, "POST", "/posts/1", Some((content_type, body)));
    assert_eq!(post(form, b"title=a&.method=PUT"), Err(Reason::ParamUnknown));
    assert_eq!(post(form, b"_method[]=PUT"), Err(Reason::ParamUnknown));
    let multipart = "multipart/form-data; boundary=b";
    let quoted = b"--b\r\ncontent-disposition: form-data; name='_method'\r\n\r\nPUT\r\n--b--\r\n";
    assert_eq!(post(multipart, quoted), Err(Reason::ParamUnknown));
}
