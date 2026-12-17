//! Loading specs from an in-memory file set.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use http::Method;
use openfirewall_config::model::ServersMode;
use openfirewall_openapi::{RouteMatch, Spec, SpecError, load_spec_with};

fn load(files: &[(&str, &str)], servers: &ServersMode) -> Result<Spec, SpecError> {
    let files: HashMap<PathBuf, String> = files
        .iter()
        .map(|(name, text)| (Path::new("/specs").join(name), (*text).to_owned()))
        .collect();
    let read = move |path: &Path| {
        files.get(path).cloned().ok_or_else(|| SpecError::Io {
            path: path.to_owned(),
            source: std::io::ErrorKind::NotFound.into(),
        })
    };
    load_spec_with(Path::new("/specs/api.yml"), servers, true, &read)
}

fn find<'s>(spec: &'s Spec, method: &str, path: &str) -> Result<Option<&'s str>, RouteMatch> {
    let segments: Vec<&str> = path[1..].split('/').collect();
    spec.find(&segments, &method.parse::<Method>().unwrap())
        .map(|op| op.operation_id.as_deref())
}

const API: &str = r"
openapi: 3.1.0
info: { title: t, version: '1' }
servers: [{ url: https://api.example.com/v1 }]
paths:
  /health:
    get: { operationId: health, responses: { 200: { description: ok } } }
  /todos/{id}:
    $ref: 'paths/todos.yml#/item'
  /users:
    $ref: '#/components/pathItems/Users'
  x-extension: { ignored: true }
components:
  pathItems:
    Users:
      post: { operationId: createUser }
      head: { operationId: headUsers }
";

const TODOS: &str = r"
item:
  parameters: [{ name: id, in: path, required: true }]
  get: { operationId: getTodo }
  delete: { operationId: deleteTodo }
";

#[test]
fn loads_paths_methods_and_refs() {
    let spec = load(
        &[("api.yml", API), ("paths/todos.yml", TODOS)],
        &ServersMode::Ignore,
    )
    .unwrap();
    assert_eq!(find(&spec, "GET", "/health"), Ok(Some("health")));
    assert_eq!(
        find(&spec, "HEAD", "/health"),
        Ok(Some("health")),
        "implicit HEAD"
    );
    assert_eq!(find(&spec, "DELETE", "/todos/7"), Ok(Some("deleteTodo")));
    assert_eq!(find(&spec, "POST", "/users"), Ok(Some("createUser")));
    assert_eq!(find(&spec, "HEAD", "/users"), Ok(Some("headUsers")));
    assert_eq!(find(&spec, "PUT", "/todos/7"), Err(RouteMatch::MethodNotAllowed));
    assert_eq!(find(&spec, "GET", "/v1/health"), Err(RouteMatch::NotFound));
    assert_eq!(spec.files().len(), 2);
    let implicit = spec.operations().iter().filter(|op| op.implicit).count();
    assert_eq!(implicit, 2, "HEAD for /health and /todos/{{id}}");
}

#[test]
fn server_prefixes_apply() {
    let spec = load(&[("api.yml", API), ("paths/todos.yml", TODOS)], &ServersMode::Use).unwrap();
    assert_eq!(find(&spec, "GET", "/v1/health"), Ok(Some("health")));
    assert_eq!(find(&spec, "GET", "/health"), Err(RouteMatch::NotFound));
}

type Check = fn(&SpecError) -> bool;

#[test]
fn refuses_bad_specs() {
    let cases: [(&str, Check); 8] = [
        ("swagger: '2.0'", |e| {
            matches!(e, SpecError::Version { found: None, .. })
        }),
        ("openapi: 3.2.0", |e| matches!(e, SpecError::Version { .. })),
        (
            "openapi: 3.0.3\npaths: { /a: { $ref: 'https://evil/x.yml' } }",
            |e| matches!(e, SpecError::Invalid { .. }),
        ),
        ("openapi: 3.0.3\npaths: { /a: { $ref: '/etc/passwd' } }", |e| {
            matches!(e, SpecError::Invalid { .. })
        }),
        ("openapi: 3.0.3\npaths: { /a: { $ref: '#/nope' } }", |e| {
            matches!(e, SpecError::Invalid { .. })
        }),
        ("openapi: 3.0.3\npaths: { /a: { $ref: '#/paths/~1a' } }", |e| {
            matches!(e, SpecError::Invalid { .. })
        }),
        (
            "openapi: 3.0.3\npaths: { '/a/{x}': { get: {} }, '/a/{y}': { put: {} } }",
            |e| matches!(e, SpecError::Invalid { .. }),
        ),
        ("openapi: 3.0.3\npaths: { /a/../b: { get: {} } }", |e| {
            matches!(e, SpecError::Invalid { .. })
        }),
    ];
    for (text, check) in cases {
        let error = load(&[("api.yml", text)], &ServersMode::Ignore).unwrap_err();
        assert!(check(&error), "{text}: {error}");
    }
    let missing = load(
        &[("api.yml", "openapi: 3.0.3\npaths: { /a: { $ref: 'x.yml' } }")],
        &ServersMode::Ignore,
    );
    assert!(matches!(missing, Err(SpecError::Io { .. })));
}

#[test]
fn accepts_json_and_empty_paths() {
    let spec = load(
        &[("api.yml", r#"{"openapi": "3.0.3", "paths": {"/a": {"get": {}}}}"#)],
        &ServersMode::Ignore,
    )
    .unwrap();
    assert_eq!(find(&spec, "GET", "/a"), Ok(None));
    let spec = load(
        &[("api.yml", "openapi: 3.1.0\nwebhooks: {}")],
        &ServersMode::Ignore,
    )
    .unwrap();
    assert_eq!(spec.operations().len(), 0);
}
