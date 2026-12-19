use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

use anyhow::{Context, bail};
use http::header::{HOST, HeaderName, HeaderValue};
use http::{HeaderMap, Method, Uri, Version};
use openfirewall_config::Config;
use openfirewall_config::values::HostPatternKind;
use openfirewall_core::{Decision, Mode};
use openfirewall_policy::{BodyHint, ProxyOrigin, RequestHead, Snapshot, Verdict, compile};
use openfirewall_responses::{RenderContext, RenderedResponse};

/// Request id shown in rendered deny pages.
const TEST_REQUEST_ID: &str = "test";
/// `{{timestamp}}` in rendered deny pages: fixed, so the output is reproducible.
const TEST_TIMESTAMP: &str = "Thu, 01 Jan 1970 00:00:00 GMT";

/// The request `openfirewall test` evaluates.
pub(crate) struct TestRequest {
    pub(crate) site: Option<String>,
    pub(crate) peer: IpAddr,
    pub(crate) headers: Vec<String>,
    pub(crate) body: Option<Vec<u8>>,
    pub(crate) method: String,
    pub(crate) target: String,
}

pub(crate) fn test(config_path: &Path, request: &TestRequest) -> anyhow::Result<()> {
    let config = openfirewall_config::load(config_path)?;
    let snapshot = compile(&config)?;
    let method: Method = request
        .method
        .to_ascii_uppercase()
        .parse()
        .context("invalid method")?;
    let uri: Uri = request
        .target
        .parse()
        .context("target must be a path or an absolute URL")?;
    let mut headers = parse_headers(&request.headers)?;
    if uri.authority().is_none() && !headers.contains_key(HOST) {
        let host = default_host(&config, request.site.as_deref())?;
        headers.insert(HOST, HeaderValue::from_str(&host)?);
    }
    // An https URL stands for a TLS connection, whose server name is the URL's host.
    let sni = (uri.scheme_str() == Some("https")).then(|| uri.host()).flatten();
    let verdict = snapshot.evaluate(&RequestHead {
        peer: request.peer,
        proxy: ProxyOrigin::None,
        client_cert: false,
        method: &method,
        uri: &uri,
        version: Version::HTTP_11,
        headers: &headers,
        sni,
        body: request
            .body
            .as_ref()
            .map_or_else(BodyHint::default, |body| BodyHint {
                empty: false,
                length: Some(body.len() as u64),
            }),
        now: Instant::now(),
    });
    let mut verdict = verdict;
    if let Some(body) = &request.body {
        check_body(&mut verdict, body);
    }
    if let Some(name) = &request.site {
        let chosen = verdict.site.and_then(|index| snapshot.sites.get(index));
        if chosen.is_some_and(|site| site.id.as_str() != name) {
            println!(
                "note: the host routes to site {:?}, not {name:?}",
                chosen.map(|s| s.id.as_str())
            );
        }
    }
    print_verdict(&snapshot, &verdict);
    let host = uri.authority().map(|a| a.as_str().to_owned()).or_else(|| {
        let value = headers.get(HOST)?;
        value.to_str().ok().map(str::to_owned)
    });
    print_response(&snapshot, &verdict, host.as_deref().unwrap_or_default());
    Ok(())
}

/// The body of `--data` or `--data-file`, if any.
pub(crate) fn read_body(data: Option<String>, file: Option<&Path>) -> anyhow::Result<Option<Vec<u8>>> {
    match (data, file) {
        (Some(text), _) => Ok(Some(text.into_bytes())),
        (None, Some(path)) => std::fs::read(path)
            .map(Some)
            .with_context(|| format!("cannot read {}", path.display())),
        (None, None) => Ok(None),
    }
}

/// Runs the body through the same checks as the proxy, if the head was let through.
fn check_body(verdict: &mut Verdict<'_>, body: &[u8]) {
    if !verdict.decision.forwards() {
        return;
    }
    let reason = {
        let mut inspector = verdict.body.inspector();
        body.chunks(16 * 1024)
            .try_for_each(|chunk| inspector.feed(chunk))
            .and_then(|()| inspector.finish())
            .err()
    };
    if let (Some(reason), Decision::Allow) = (reason, verdict.decision) {
        verdict.decision = if verdict.mode == Some(Mode::Monitor) {
            Decision::WouldDeny(reason)
        } else {
            Decision::Deny(reason)
        };
    }
}

fn parse_headers(lines: &[String]) -> anyhow::Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line
            .split_once(':')
            .with_context(|| format!("header {line:?} is not `Name: value`"))?;
        let name =
            HeaderName::try_from(name.trim()).with_context(|| format!("bad header name in {line:?}"))?;
        let value =
            HeaderValue::from_str(value.trim()).with_context(|| format!("bad header value in {line:?}"))?;
        headers.append(name, value);
    }
    Ok(headers)
}

/// The first exact host of the named site.
fn default_host(config: &Config, site: Option<&str>) -> anyhow::Result<String> {
    let Some(name) = site else {
        bail!("give an absolute URL, a Host header (-H 'Host: …') or --site");
    };
    let site = config
        .sites
        .iter()
        .find(|site| site.name == name)
        .with_context(|| format!("no site named {name:?}"))?;
    site.hosts
        .iter()
        .find_map(|pattern| match pattern.kind() {
            HostPatternKind::Exact(host) => Some(host.to_string()),
            HostPatternKind::Wildcard(_) => None,
        })
        .with_context(|| format!("site {name:?} has only wildcard hosts; give a Host header"))
}

fn print_verdict(snapshot: &Snapshot, verdict: &Verdict<'_>) {
    let site = verdict.site.and_then(|index| snapshot.sites.get(index));
    match site {
        Some(site) => println!(
            "site       {} ({}, {})",
            site.id,
            site.policy_type,
            site.mode.as_str()
        ),
        None => println!("site       -"),
    }
    println!("client     {}", verdict.client.ip);
    println!("decision   {}", verdict.decision.as_str());
    if let Some(reason) = verdict.decision.reason() {
        println!("reason     {} ({})", reason.as_str(), reason.class().as_str());
    }
    if let Some(route) = &verdict.route {
        println!("route      {}", route.describe());
    }
    if let Some(query) = &verdict.query {
        println!("query      forwarded as {query:?} (undeclared parameters stripped)");
    }
}

fn print_response(snapshot: &Snapshot, verdict: &Verdict<'_>, host: &str) {
    let site = verdict.site.and_then(|index| snapshot.sites.get(index));
    if let (Decision::Allow | Decision::WouldDeny(_), Some(site)) = (verdict.decision, site) {
        let upstream = snapshot.upstreams.get(site.upstream);
        let targets: Vec<String> =
            upstream.map_or_else(Vec::new, |u| u.targets.iter().map(ToString::to_string).collect());
        let name = upstream.map_or("?", |u| u.name.as_str());
        println!("response   forwarded to upstream {name} ({})", targets.join(", "));
    }
    let Some(reason) = verdict.decision.reason() else {
        return;
    };
    let rendered = snapshot.respond(
        verdict.site,
        &RenderContext {
            reason,
            request_id: TEST_REQUEST_ID,
            host,
            timestamp: TEST_TIMESTAMP,
            retry_after: verdict.retry_after,
        },
    );
    let label = if verdict.decision.forwards() {
        "in enforce"
    } else {
        "response"
    };
    print_rendered(label, &rendered);
}

fn print_rendered(label: &str, rendered: &RenderedResponse) {
    println!("{label:<10} {}", rendered.status);
    for (name, value) in &rendered.headers {
        println!("           {name}: {}", value.to_str().unwrap_or("<binary>"));
    }
    println!("           x-request-id: {TEST_REQUEST_ID}");
    if !rendered.body.is_empty() {
        println!();
        println!("{}", String::from_utf8_lossy(&rendered.body));
    }
}
