use std::net::IpAddr;
use std::time::Duration;

use http::header::CONTENT_TYPE;
use openfirewall_config::model::{Buffer, Limits, RequestLimits};
use openfirewall_config::values::HumanDuration;
use openfirewall_core::{Mode, Reason};
use openfirewall_http::{MediaType, NormalizedPath, parse_query};
use openfirewall_openapi::{HeadInput, Location, Operation};

use crate::presets::Declared;
use crate::site_policy::{ApiProfile, limiter_key};
use crate::{BodyRules, CompiledWebRoute, FieldScan, RateLimiter, RequestHead, Route, SitePolicy};

/// What a site decided about a request head.
#[derive(Debug, Clone)]
pub(crate) struct SiteOutcome<'s> {
    /// Why it is refused, if it is.
    pub(crate) refusal: Option<Reason>,
    /// What declared it, or what refused it.
    pub(crate) route: Option<Route<'s>>,
    /// The query to forward instead, when undeclared parameters were stripped.
    pub(crate) query: Option<String>,
    /// What the body must respect.
    pub(crate) body: BodyRules<'s>,
    /// Deadline until the upstream's response headers.
    pub(crate) request_timeout: Option<Duration>,
    /// Seconds until a rate-limited client may retry.
    pub(crate) retry_after: Option<u64>,
    /// The operation's own mode, if it sets one.
    pub(crate) mode: Option<Mode>,
}

impl SiteOutcome<'_> {
    fn refuse(mut self, reason: Reason) -> Self {
        self.refusal = Some(reason);
        self
    }
}

impl SitePolicy {
    /// PLAN §9 steps 6–11 for a normalized request: match, presets, parameters, body
    /// media type and size, security, rate limits.
    pub(crate) fn check<'s>(
        &'s self,
        head: &RequestHead<'_>,
        path: &NormalizedPath<'_>,
        defaults: &Limits,
        client: IpAddr,
    ) -> SiteOutcome<'s> {
        let mut out = SiteOutcome {
            refusal: None,
            route: None,
            query: None,
            body: BodyRules::size_only(defaults.body_bytes.bytes()),
            request_timeout: defaults.request_timeout.map(HumanDuration::get),
            retry_after: None,
            mode: None,
        };
        let (route, exact) = match self.match_route(head.method, path, head.uri.query()) {
            Ok(matched) => matched,
            Err((reason, route)) => {
                out.route = route;
                return out.refuse(reason);
            }
        };
        out.route = Some(route);
        if let (Route::Cms(area), Some(cms)) = (route, self.wordpress())
            && let Err((reason, wait)) = cms.check(area, head, client)
        {
            out.retry_after = wait.map(retry_seconds);
            return out.refuse(reason);
        }
        let operation = match route {
            Route::Operation(operation) => Some(operation),
            _ => None,
        };
        let rule_settings: Vec<_> = self
            .rules
            .settings(
                head.method,
                path.decoded(),
                operation.and_then(|op| op.operation_id.as_deref()),
            )
            .collect();
        let mut limits = RequestLimits::default();
        for settings in &rule_settings {
            limits = limits.or(settings.limits.unwrap_or_default());
        }
        if let Some(operation) = operation {
            limits = limits.or(operation.details.extension.limits);
            out.mode = operation.details.extension.mode;
        }
        if let Route::Web(web) = route {
            limits = limits.or(RequestLimits {
                body_bytes: web.body().and_then(|body| body.max),
                request_timeout: None,
            });
        }
        limits = limits.or(self.limits);
        if let Some(bytes) = limits.body_bytes {
            out.body.limit = bytes.bytes();
        }
        if let Some(timeout) = limits.request_timeout {
            out.request_timeout = Some(timeout.get());
        }
        if let Err((reason, preset)) = self.check_presets(head, path, operation, exact) {
            out.route = Some(Route::Preset(preset));
            return out.refuse(reason);
        }
        out.body.forbidden = self.presets.forbidden_fields();
        if self.wordpress().is_some() {
            out.body.forbidden = if out.body.forbidden.is_empty() {
                &crate::wordpress::FORBIDDEN_FIELDS
            } else {
                &crate::wordpress::FORBIDDEN_FIELDS_WITH_OVERRIDE
            };
        }
        if !out.body.forbidden.is_empty() && head.body.present() {
            out.body.fields = field_scan(head.headers);
        }
        if let (Some(operation), Some(api)) = (operation, self.api())
            && let Err(reason) = check_operation(head, path, operation, api, &mut out)
        {
            return out.refuse(reason);
        }
        if let Route::Web(web) = route
            && let Err(reason) = check_web_body(head, web)
        {
            return out.refuse(reason);
        }
        if head.body.length.is_some_and(|length| length > out.body.limit) {
            return out.refuse(Reason::BodyTooLarge);
        }
        let op_limiter = operation
            .zip(self.api())
            .and_then(|(operation, api)| api.limiters.get(&limiter_key(operation)));
        let limiters = rule_settings
            .iter()
            .filter_map(|s| s.rate_limiter)
            .chain(op_limiter);
        if let Some(wait) = first_wait(limiters, head, client) {
            out.retry_after = Some(retry_seconds(wait));
            return out.refuse(Reason::RateLimited);
        }
        out
    }

    fn check_presets(
        &self,
        head: &RequestHead<'_>,
        path: &NormalizedPath<'_>,
        operation: Option<&Operation>,
        exact: bool,
    ) -> Result<(), (Reason, &'static str)> {
        let names = |location: Location| -> Vec<&str> {
            operation.map_or_default(|op| {
                op.details
                    .parameters
                    .iter()
                    .filter(|p| p.location == location)
                    .map(|p| p.name.as_str())
                    .collect()
            })
        };
        let (headers, query) = (names(Location::Header), names(Location::Query));
        let declared = Declared {
            path: exact,
            headers: &headers,
            query: &query,
        };
        let keys: Vec<String> = match parse_query(head.uri.query().unwrap_or_default()) {
            Ok(pairs) => pairs.into_iter().map(|pair| pair.key).collect(),
            // A query this parser refuses may still carry `_method` for a lenient one.
            Err(_) => match self.presets.method_override_preset() {
                Some(preset) => return Err((Reason::ParamUnknown, preset.as_str())),
                None => Vec::new(),
            },
        };
        self.presets
            .check(path.decoded(), head.headers, &keys, &declared)
            .map_err(|(reason, preset)| (reason, preset.as_str()))
    }
}

/// Parameters, security and the body's media type, for an OpenAPI operation.
fn check_operation<'s>(
    head: &RequestHead<'_>,
    path: &NormalizedPath<'_>,
    operation: &'s Operation,
    api: &'s ApiProfile,
    out: &mut SiteOutcome<'s>,
) -> Result<(), Reason> {
    let segments: Vec<&str> = path.segments().collect();
    let input = HeadInput {
        segments: &segments,
        query: head.uri.query(),
        headers: head.headers,
    };
    out.query = operation.check_head(&input, &api.head)?;
    let content_type = head.headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok());
    out.body.plan = operation.plan_body(head.body.present(), content_type)?;
    out.body.validate_schema = api.body.schema;
    out.body.json_max = api.body.json_max_bytes.bytes();
    out.body.oversize = api.body.oversize;
    out.body.buffer_full = operation.details.extension.buffer == Buffer::Full;
    Ok(())
}

/// Counts the request in every limiter; returns the longest wait if any refuses.
fn first_wait<'a>(
    limiters: impl Iterator<Item = &'a RateLimiter>,
    head: &RequestHead<'_>,
    client: IpAddr,
) -> Option<Duration> {
    limiters
        .filter_map(|limiter| limiter.check(client, head.headers, head.now).err())
        .max()
}

/// How to scan a body for forbidden form fields, from its `Content-Type`.
fn field_scan(headers: &http::HeaderMap) -> FieldScan {
    let media = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(MediaType::parse);
    match media {
        Some(media) if media.is_form() => FieldScan::Form,
        Some(media) if media.is_multipart_form() => {
            media.param("boundary").map_or(FieldScan::None, |boundary| {
                FieldScan::Multipart(boundary.to_owned())
            })
        }
        _ => FieldScan::None,
    }
}

/// A `web` route accepts a body only of a declared media type.
fn check_web_body(head: &RequestHead<'_>, route: &CompiledWebRoute) -> Result<(), Reason> {
    if !head.body.present() {
        return Ok(());
    }
    let declared = route.body().ok_or(Reason::ContentTypeNotAllowed)?;
    let media = head
        .headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(MediaType::parse)
        .ok_or(Reason::ContentTypeNotAllowed)?;
    if declared.content_types.iter().any(|t| t == media.essence()) {
        Ok(())
    } else {
        Err(Reason::ContentTypeNotAllowed)
    }
}

/// A wait rounded up to whole seconds, for `Retry-After`.
fn retry_seconds(wait: Duration) -> u64 {
    wait.as_secs() + u64::from(wait.subsec_nanos() > 0)
}
