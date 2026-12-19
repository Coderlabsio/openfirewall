//! Parameter, body and security checks of compiled operations.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use http::header::HeaderName;
use http::{HeaderMap, HeaderValue, Method};
use openfirewall_config::model::{ServersMode, UnknownQueryParams};
use openfirewall_core::Reason;
use openfirewall_http::MultipartScanner;
use openfirewall_openapi::{
    BodyKind, HeadInput, HeadOptions, MultipartCheck, Operation, Spec, SpecError, load_spec_with,
    multipart_reason,
};

const API: &str = r"
openapi: 3.0.3
info: { title: t, version: '1' }
security: [{ bearer: [] }]
components:
  securitySchemes:
    bearer: { type: http, scheme: bearer }
    key: { type: apiKey, in: query, name: api_key }
  parameters:
    limit: { name: limit, in: query, schema: { type: integer, minimum: 1, maximum: 100 } }
paths:
  /todos:
    get:
      operationId: listTodos
      security: [{ bearer: [] }, { key: [] }]
      parameters:
        - $ref: '#/components/parameters/limit'
        - { name: tags, in: query, schema: { type: array, items: { type: string, enum: [a, b] } } }
        - { name: filter, in: query, style: deepObject, schema: { type: object, properties: { done: { type: boolean } }, additionalProperties: false } }
        - { name: page, in: query, schema: { type: object, properties: { size: { type: integer } }, additionalProperties: false } }
        - { name: X-Trace, in: header, required: true, schema: { type: string, pattern: '^[0-9a-f]{4}$' } }
        - { name: theme, in: cookie, schema: { type: string, enum: [dark, light] } }
    post:
      operationId: createTodo
      requestBody:
        required: true
        content:
          application/json: { schema: { $ref: 'schemas.yml#/Todo' } }
          application/x-www-form-urlencoded: { schema: { $ref: 'schemas.yml#/Todo' } }
          multipart/form-data:
            schema:
              type: object
              additionalProperties: false
              required: [title]
              properties:
                title: { type: string, maxLength: 5 }
                file: { type: string, format: binary }
            encoding: { file: { contentType: image/png } }
  /todos/{id}:
    parameters: [{ name: id, in: path, required: true, schema: { type: integer, minimum: 1 } }]
    get: { operationId: getTodo, security: [] }
    delete:
      operationId: deleteTodo
      x-openfirewall: { limits: { body_bytes: 1KiB }, mode: monitor }
";

const SCHEMAS: &str = r"
Todo:
  type: object
  additionalProperties: false
  required: [title]
  properties:
    title: { type: string, minLength: 1 }
    done: { type: boolean }
    note: { type: string, nullable: true }
";

fn spec() -> Spec {
    let files: HashMap<PathBuf, String> = [("api.yml", API), ("schemas.yml", SCHEMAS)]
        .iter()
        .map(|(name, text)| (Path::new("/specs").join(name), (*text).to_owned()))
        .collect();
    let read = move |path: &Path| {
        files.get(path).cloned().ok_or_else(|| SpecError::Io {
            path: path.to_owned(),
            source: std::io::ErrorKind::NotFound.into(),
        })
    };
    load_spec_with(Path::new("/specs/api.yml"), &ServersMode::Ignore, true, &read).unwrap()
}

type Case<'a> = (
    Option<&'a str>,
    Vec<(&'a str, &'a str)>,
    Result<Option<String>, Reason>,
);

fn op<'s>(spec: &'s Spec, method: &Method, path: &str) -> &'s Operation {
    let segments: Vec<&str> = path[1..].split('/').collect();
    spec.find(&segments, method).unwrap()
}

fn head(
    op: &Operation,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    unknown: UnknownQueryParams,
) -> Result<Option<String>, Reason> {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let segments: Vec<&str> = path[1..].split('/').collect();
    let input = HeadInput {
        segments: &segments,
        query,
        headers: &map,
    };
    let options = HeadOptions {
        unknown_query: unknown,
        ..HeadOptions::default()
    };
    op.check_head(&input, &options)
}

#[test]
fn parameters_and_security() {
    use Reason::{ParamInvalid, ParamUnknown, SecurityMissing};
    let spec = spec();
    let list = op(&spec, &Method::GET, "/todos");
    let auth = ("authorization", "Bearer t0k");
    let trace = ("x-trace", "00ff");
    let reject = UnknownQueryParams::Reject;
    // 256 cookies first, then a declared one with a value outside its enum.
    let many_cookies = "c=1; ".repeat(256) + "theme=evil";
    let cases: [Case<'_>; 18] = [
        (None, vec![auth, trace], Ok(None)),
        (
            Some("limit=10&tags=a&tags=b&filter[done]=true"),
            vec![auth, trace],
            Ok(None),
        ),
        (Some("limit=0"), vec![auth, trace], Err(ParamInvalid)),
        (Some("limit=x"), vec![auth, trace], Err(ParamInvalid)),
        (Some("limit=1&limit=2"), vec![auth, trace], Err(ParamInvalid)),
        (Some("tags=c"), vec![auth, trace], Err(ParamInvalid)),
        (Some("filter[other]=1"), vec![auth, trace], Err(ParamInvalid)),
        // Repeated object keys: frameworks disagree on which wins (parameter pollution).
        (
            Some("filter[done]=false&filter[done]=true"),
            vec![auth, trace],
            Err(ParamInvalid),
        ),
        (Some("size=1&size=2"), vec![auth, trace], Err(ParamInvalid)),
        (Some("size=1"), vec![auth, trace], Ok(None)),
        (
            None,
            vec![auth, trace, ("cookie", many_cookies.as_str())],
            Err(ParamInvalid),
        ),
        (Some("debug=1"), vec![auth, trace], Err(ParamUnknown)),
        (Some("limit=%zz"), vec![auth, trace], Err(ParamInvalid)),
        (None, vec![auth], Err(ParamInvalid)),
        (None, vec![auth, ("x-trace", "zz")], Err(ParamInvalid)),
        (None, vec![trace], Err(SecurityMissing)),
        (Some("api_key=k"), vec![trace], Ok(None)),
        (
            None,
            vec![auth, trace, ("cookie", "theme=dark; theme=light")],
            Err(ParamInvalid),
        ),
    ];
    for (query, headers, want) in cases {
        assert_eq!(
            head(list, "/todos", query, &headers, reject),
            want,
            "{query:?} {headers:?}"
        );
    }
    let stripped = head(
        list,
        "/todos",
        Some("limit=5&x=1&tags=a"),
        &[auth, trace],
        UnknownQueryParams::Strip,
    );
    assert_eq!(stripped, Ok(Some("limit=5&tags=a".to_owned())));

    let get = op(&spec, &Method::GET, "/todos/7");
    assert_eq!(head(get, "/todos/7", None, &[], reject), Ok(None));
    assert_eq!(head(get, "/todos/0", None, &[], reject), Err(ParamInvalid));
    assert_eq!(head(get, "/todos/abc", None, &[], reject), Err(ParamInvalid));
    let implicit = op(&spec, &Method::HEAD, "/todos/7");
    assert_eq!(head(implicit, "/todos/x", None, &[], reject), Err(ParamInvalid));
    let delete = op(&spec, &Method::DELETE, "/todos/7");
    assert_eq!(head(delete, "/todos/7", None, &[], reject), Err(SecurityMissing));
    assert_eq!(delete.details.extension.limits.body_bytes.unwrap().bytes(), 1024);
}

#[test]
fn bodies() {
    use Reason::{BodySchemaInvalid, ContentTypeNotAllowed, ParamUnknown};
    let spec = spec();
    let create = op(&spec, &Method::POST, "/todos");
    assert_eq!(create.plan_body(false, None).unwrap_err(), BodySchemaInvalid);
    assert_eq!(
        create.plan_body(true, Some("text/plain")).unwrap_err(),
        ContentTypeNotAllowed
    );
    assert_eq!(create.plan_body(true, None).unwrap_err(), ContentTypeNotAllowed);
    let get = op(&spec, &Method::GET, "/todos/1");
    assert_eq!(
        get.plan_body(true, Some("application/json")).unwrap_err(),
        ContentTypeNotAllowed
    );
    assert!(get.plan_body(false, None).unwrap().is_none());

    let json = create
        .plan_body(true, Some("application/json; charset=utf-8"))
        .unwrap()
        .unwrap();
    assert_eq!(json.kind, BodyKind::Json);
    assert_eq!(json.entry.check_json(br#"{"title":"x","note":null}"#), Ok(()));
    for bad in [
        &br#"{"title":""}"#[..],
        br#"{"title":"x","admin":true}"#,
        br#"{"title":"x","title":"y"}"#,
        b"nope",
    ] {
        assert_eq!(
            json.entry.check_json(bad),
            Err(BodySchemaInvalid),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }

    let form = create
        .plan_body(true, Some("application/x-www-form-urlencoded"))
        .unwrap()
        .unwrap();
    assert_eq!(form.entry.check_form(b"title=x&done=true", &[]), Ok(()));
    assert_eq!(
        form.entry.check_form(b"title=x&done=maybe", &[]),
        Err(BodySchemaInvalid)
    );
    assert_eq!(
        form.entry.check_form(b"title=x&title=y", &[]),
        Err(BodySchemaInvalid)
    );
    assert_eq!(
        form.entry.check_form(b"title=x&_method=DELETE", &["_method"]),
        Err(ParamUnknown)
    );
    // PHP registers `.method` as `_method`.
    assert_eq!(
        form.entry.check_form(b"title=x&.method=DELETE", &["_method"]),
        Err(ParamUnknown)
    );
}

fn multipart(body: &str) -> Result<(), Reason> {
    let spec = spec();
    let create = op(&spec, &Method::POST, "/todos");
    let plan = create
        .plan_body(true, Some("multipart/form-data; boundary=b"))
        .unwrap()
        .unwrap();
    let BodyKind::Multipart { boundary } = &plan.kind else {
        panic!("multipart expected")
    };
    let mut scanner = MultipartScanner::new(boundary, 10).unwrap();
    let mut check = MultipartCheck::new(plan.entry, &["_method"]);
    let body = body.replace('\n', "\r\n");
    check.feed(&mut scanner, body.as_bytes())?;
    scanner.finish().map_err(multipart_reason)?;
    check.finish()
}

#[test]
fn multipart_bodies() {
    let part = |name: &str, extra: &str, content: &str| {
        format!("--b\nContent-Disposition: form-data; name=\"{name}\"{extra}\n\n{content}\n")
    };
    let png = "; filename=\"a.png\"\nContent-Type: image/png";
    let ok = format!(
        "{}{}--b--",
        part("title", "", "hi"),
        part("file", png, "\u{1}PNG")
    );
    assert_eq!(multipart(&ok), Ok(()));
    let long = format!("{}--b--", part("title", "", "too long"));
    assert_eq!(multipart(&long), Err(Reason::BodySchemaInvalid));
    let missing = format!("{}--b--", part("file", png, "x"));
    assert_eq!(multipart(&missing), Err(Reason::BodySchemaInvalid));
    let extra = format!("{}{}--b--", part("title", "", "hi"), part("admin", "", "1"));
    assert_eq!(multipart(&extra), Err(Reason::ParamUnknown));
    let gif = format!(
        "{}{}--b--",
        part("title", "", "hi"),
        part("file", "; filename=\"a.gif\"\nContent-Type: image/gif", "x")
    );
    assert_eq!(multipart(&gif), Err(Reason::ContentTypeNotAllowed));
    let traversal = format!(
        "{}{}--b--",
        part("title", "", "hi"),
        part("file", "; filename=\"../a.png\"\nContent-Type: image/png", "x")
    );
    assert_eq!(multipart(&traversal), Err(Reason::BodySchemaInvalid));
    let truncated = part("title", "", "hi");
    assert_eq!(multipart(&truncated), Err(Reason::BodySchemaInvalid));
    let dotted = format!("{}{}--b--", part("title", "", "hi"), part(".method", "", "PUT"));
    assert_eq!(multipart(&dotted), Err(Reason::ParamUnknown));
    let single_quoted = "--b\nContent-Disposition: form-data; name='_method'\n\nPUT\n--b--";
    assert_eq!(multipart(single_quoted), Err(Reason::ParamUnknown));
    // PHP reads `title` here too, but `title x` for the strict parser: not the same field.
    let spaced = "--b\nContent-Disposition: form-data; name=title x\n\nhi\n--b--";
    assert_eq!(multipart(spaced), Err(Reason::ParamUnknown));
}
