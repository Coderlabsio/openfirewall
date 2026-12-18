use std::sync::Arc;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderName, HeaderValue, RETRY_AFTER};
use http::{HeaderMap, StatusCode};
use openfirewall_config::model::{DenyResponse, Responses, SiteResponses};
use openfirewall_core::{Reason, ReasonClass};

use crate::render_context::Values;
use crate::{RenderContext, RenderedResponse, ResponsesError, Template, Templates};

/// How one site answers denied requests, resolved once per reason class.
///
/// Precedence, most specific first: the site's `by_class`, the global `by_class`, the
/// site's `deny`, the global `deny`, then `404` with an empty body. A class setting wins
/// over a catch-all at any level, so e.g. a global `rate_limited: 429` still applies to a
/// site that only changes its default page.
///
/// `upstream_error` and `maintenance` are not denials: only a `by_class` entry changes them.
/// Without one they get an empty `502`/`504` (by reason) and `503`, never the catch-all.
#[derive(Debug, Clone)]
pub struct DenyPolicy {
    /// Indexed like [`ReasonClass::ALL`]; `None` for the fixed answer.
    by_class: Vec<Option<CompiledDeny>>,
}

#[derive(Debug, Clone)]
struct CompiledDeny {
    status: StatusCode,
    template: Option<Arc<Template>>,
    headers: HeaderMap,
    expose_reason: bool,
}

impl DenyPolicy {
    /// Resolves and compiles the responses for one site.
    ///
    /// # Errors
    /// Returns [`ResponsesError::Response`] for a status, template or header that
    /// validation should already have refused.
    pub fn compile(
        global: &Responses,
        site: &SiteResponses,
        templates: &Templates,
        site_name: &str,
    ) -> Result<Self, ResponsesError> {
        let default = DenyResponse::default();
        let by_class = ReasonClass::ALL
            .iter()
            .map(|class| {
                let explicit = site.by_class.get(class).or_else(|| global.by_class.get(class));
                let chosen = if is_operational(*class) {
                    explicit
                } else {
                    Some(
                        explicit
                            .or(site.deny.as_ref())
                            .or(global.deny.as_ref())
                            .unwrap_or(&default),
                    )
                };
                let scope = format!("site {site_name:?} responses for {}", class.as_str());
                chosen
                    .map(|deny| compile_one(deny, templates, &scope))
                    .transpose()
            })
            .collect::<Result<_, _>>()?;
        Ok(Self { by_class })
    }

    /// The status a reason class is answered with.
    #[must_use]
    pub fn status(&self, class: ReasonClass) -> StatusCode {
        self.for_class(class)
            .map_or_else(|| fixed_status(class, None), |deny| deny.status)
    }

    /// Renders the response for a denied request.
    #[must_use]
    pub fn render(&self, context: &RenderContext<'_>) -> RenderedResponse {
        let Some(deny) = self.for_class(context.reason.class()) else {
            let status = fixed_status(context.reason.class(), Some(context.reason));
            let mut headers = HeaderMap::new();
            if let Some(secs) = context
                .retry_after
                .filter(|_| status == StatusCode::SERVICE_UNAVAILABLE)
            {
                headers.insert(RETRY_AFTER, HeaderValue::from(secs));
            }
            return RenderedResponse {
                status,
                headers,
                body: Bytes::new(),
            };
        };
        let mut headers = deny.headers.clone();
        let body = match &deny.template {
            None => Bytes::new(),
            Some(template) => {
                headers.insert(CONTENT_TYPE, template.content_type().clone());
                let values = Values {
                    context,
                    status: deny.status,
                    expose_reason: deny.expose_reason,
                };
                Bytes::from(template.render(&values))
            }
        };
        // RFC 6585 §4 and RFC 9110 §10.2.3.
        if matches!(deny.status.as_u16(), 429 | 503)
            && let Some(secs) = context.retry_after
        {
            headers.insert(RETRY_AFTER, HeaderValue::from(secs));
        }
        RenderedResponse {
            status: deny.status,
            headers,
            body,
        }
    }

    fn for_class(&self, class: ReasonClass) -> Option<&CompiledDeny> {
        let index = ReasonClass::ALL.iter().position(|c| *c == class)?;
        self.by_class.get(index)?.as_ref()
    }
}

/// Classes about the service rather than the request: the catch-all `deny` (often a `404`)
/// would misreport an outage as a missing page.
fn is_operational(class: ReasonClass) -> bool {
    matches!(class, ReasonClass::UpstreamError | ReasonClass::Maintenance)
}

/// The answer when nothing is configured for a class.
fn fixed_status(class: ReasonClass, reason: Option<Reason>) -> StatusCode {
    match (class, reason) {
        (ReasonClass::Maintenance, _) => StatusCode::SERVICE_UNAVAILABLE,
        (_, Some(Reason::UpstreamTimeout)) => StatusCode::GATEWAY_TIMEOUT,
        (ReasonClass::UpstreamError, _) => StatusCode::BAD_GATEWAY,
        _ => StatusCode::NOT_FOUND,
    }
}

fn compile_one(
    deny: &DenyResponse,
    templates: &Templates,
    scope: &str,
) -> Result<CompiledDeny, ResponsesError> {
    let error = |problem: String| ResponsesError::Response {
        scope: scope.to_owned(),
        problem,
    };
    let status = StatusCode::from_u16(deny.status)
        .ok()
        .filter(|status| status.is_client_error() || status.is_server_error())
        .ok_or_else(|| error(format!("status {} must be within 400..=599", deny.status)))?;
    let template = match &deny.template {
        None => None,
        Some(name) => Some(
            templates
                .get(name)
                .cloned()
                .ok_or_else(|| error(format!("unknown template {name:?}")))?,
        ),
    };
    let mut headers = HeaderMap::new();
    for (name, value) in &deny.headers {
        let name =
            HeaderName::try_from(name.as_str()).map_err(|_| error(format!("bad header name {name:?}")))?;
        let value =
            HeaderValue::from_str(value).map_err(|_| error(format!("bad value for header {name}")))?;
        headers.append(name, value);
    }
    Ok(CompiledDeny {
        status,
        template,
        headers,
        expose_reason: deny.expose_reason,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use openfirewall_config::model::TemplateFile;
    use openfirewall_core::Reason;

    use super::*;
    use crate::load_templates;

    fn deny(status: u16, template: Option<&str>) -> DenyResponse {
        DenyResponse {
            status,
            template: template.map(str::to_owned),
            ..DenyResponse::default()
        }
    }

    fn context(reason: Reason) -> RenderContext<'static> {
        RenderContext {
            reason,
            request_id: "r",
            host: "h.test",
            timestamp: "t",
            retry_after: None,
        }
    }

    #[test]
    fn precedence_and_rendering() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("deny.json"),
            r#"{"status":{{status}},"reason":"{{reason}}"}"#,
        )
        .unwrap();
        let templates = load_templates(&BTreeMap::from([(
            "json".to_owned(),
            TemplateFile {
                file: dir.path().join("deny.json"),
                content_type: "application/json".into(),
            },
        )]))
        .unwrap();
        let global = Responses {
            deny: Some(deny(410, None)),
            by_class: BTreeMap::from([(ReasonClass::Forbidden, deny(403, None))]),
            ..Responses::default()
        };
        let mut invalid = deny(400, Some("json"));
        invalid.expose_reason = true;
        invalid.headers.insert("Cache-Control".into(), "no-store".into());
        let site = SiteResponses {
            deny: Some(deny(404, Some("json"))),
            by_class: BTreeMap::from([(ReasonClass::InvalidRequest, invalid)]),
        };

        let policy = DenyPolicy::compile(&global, &site, &templates, "s").unwrap();
        assert_eq!(
            policy.status(ReasonClass::InvalidRequest),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            policy.status(ReasonClass::Forbidden),
            StatusCode::FORBIDDEN,
            "global class beats site deny"
        );
        assert_eq!(
            policy.status(ReasonClass::NotDeclared),
            StatusCode::NOT_FOUND,
            "site deny beats global deny"
        );

        let rendered = policy.render(&context(Reason::NormalizationFailed));
        assert_eq!(rendered.status, StatusCode::BAD_REQUEST);
        assert_eq!(rendered.body, r#"{"status":400,"reason":"normalization_failed"}"#);
        assert_eq!(rendered.headers["content-type"], "application/json");
        assert_eq!(rendered.headers["cache-control"], "no-store");
        let hidden = policy.render(&context(Reason::PathNotDeclared));
        assert_eq!(
            hidden.body, r#"{"status":404,"reason":""}"#,
            "reason hidden by default"
        );

        let only_global = DenyPolicy::compile(&global, &SiteResponses::default(), &templates, "s").unwrap();
        assert_eq!(only_global.status(ReasonClass::Forbidden), StatusCode::FORBIDDEN);
        assert_eq!(only_global.status(ReasonClass::NotDeclared), StatusCode::GONE);
        let plain =
            DenyPolicy::compile(&Responses::default(), &SiteResponses::default(), &templates, "s").unwrap();
        let rendered = plain.render(&context(Reason::PathNotDeclared));
        assert_eq!(
            (rendered.status, rendered.body.len(), rendered.headers.len()),
            (StatusCode::NOT_FOUND, 0, 0)
        );
    }

    #[test]
    fn refuses_unknown_template_and_bad_status() {
        let templates = Templates::default();
        for bad in [deny(404, Some("nope")), deny(302, None)] {
            let global = Responses {
                deny: Some(bad),
                ..Responses::default()
            };
            assert!(DenyPolicy::compile(&global, &SiteResponses::default(), &templates, "s").is_err());
        }
    }
}
