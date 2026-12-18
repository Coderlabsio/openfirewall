use std::collections::HashMap;
use std::path::PathBuf;

use http::Method;
use openfirewall_config::model::{BodyValidation, OpenApiSource, Policy, RequestLimits, Site};
use openfirewall_core::Reason;
use openfirewall_http::NormalizedPath;
use openfirewall_openapi::{HeadOptions, Operation, RouteMatch, Spec, load_spec};

use crate::gates::Gates;
use crate::presets::Presets;
use crate::web_profile::WebProfile;
use crate::wordpress::WordpressProfile;
use crate::{PolicyError, RateLimiter, Route, RuleOutcome, RuleSet, StaticProfile};

/// What a site lets through: its rules first, then its type profile, then its presets.
#[derive(Debug)]
pub struct SitePolicy {
    pub(crate) gates: Gates,
    pub(crate) rules: RuleSet,
    pub(crate) profile: Profile,
    pub(crate) presets: Presets,
    /// The site's `limits`, before `defaults.limits`.
    pub(crate) limits: RequestLimits,
}

#[derive(Debug)]
pub(crate) enum Profile {
    Api(ApiProfile),
    Static(StaticProfile),
    RulesOnly,
    Passthrough,
    /// Pages and forms, with an optional API part checked first.
    Web(WebProfile, Option<ApiProfile>),
    /// `cms: wordpress`.
    Wordpress(WordpressProfile),
}

/// An `api` site's spec and checks.
#[derive(Debug)]
pub(crate) struct ApiProfile {
    pub(crate) spec: Spec,
    pub(crate) head: HeadOptions,
    pub(crate) body: BodyValidation,
    /// Rate limiters of operations with `x-openfirewall.rate_limit`, by `METHOD path`.
    pub(crate) limiters: HashMap<String, RateLimiter>,
}

/// The route that let a request through, and whether it names the path exactly.
pub(crate) type Matched<'s> = (Route<'s>, bool);

impl SitePolicy {
    /// Compiles a site's policy, loading its OpenAPI document if it has one.
    ///
    /// # Errors
    /// Returns [`PolicyError::Spec`] if the document cannot be loaded.
    pub fn compile(site: &Site) -> Result<Self, PolicyError> {
        let profile = match &site.policy {
            Policy::Api { openapi, .. } => Profile::Api(api_profile(&site.name, openapi)?),
            Policy::Web { routes, openapi, .. } => {
                let web = WebProfile::new(routes).map_err(|problem| PolicyError::Web {
                    site: site.name.clone(),
                    problem,
                })?;
                let api = openapi
                    .as_ref()
                    .map(|openapi| api_profile(&site.name, openapi))
                    .transpose()?;
                Profile::Web(web, api)
            }
            Policy::Cms { admin, rest_api, .. } => Profile::Wordpress(WordpressProfile::new(admin, rest_api)),
            Policy::Static { options, .. } => Profile::Static(StaticProfile::new(options, false)),
            Policy::Spa { options, .. } => Profile::Static(StaticProfile::new(options, true)),
            Policy::Rules { .. } => Profile::RulesOnly,
            Policy::Passthrough { .. } => Profile::Passthrough,
        };
        Ok(Self {
            gates: Gates::new(site.policy.pre_rules()),
            rules: RuleSet::new(site.policy.rules()),
            profile,
            presets: Presets::new(&site.presets),
            limits: site.limits,
        })
    }

    /// Finds what declares a request. A deny rule yields its route along with the reason.
    ///
    /// # Errors
    /// Returns the deny reason and, for a deny rule, the rule.
    pub(crate) fn match_route(
        &self,
        method: &Method,
        path: &NormalizedPath<'_>,
        query: Option<&str>,
    ) -> Result<Matched<'_>, (Reason, Option<Route<'_>>)> {
        let rule_path_matched = match self.rules.evaluate(method, path.decoded()) {
            RuleOutcome::Matched {
                name,
                allow: true,
                exact,
            } => return Ok((Route::Rule(name), exact)),
            RuleOutcome::Matched {
                name, allow: false, ..
            } => {
                return Err((Reason::PathNotDeclared, Some(Route::Rule(name))));
            }
            RuleOutcome::PathOnly => true,
            RuleOutcome::NoMatch => false,
        };
        let result = match &self.profile {
            Profile::Api(api) => {
                let segments: Vec<&str> = path.segments().collect();
                match api.spec.find(&segments, method) {
                    Ok(operation) => Ok((Route::Operation(operation), true)),
                    Err(RouteMatch::MethodNotAllowed) => Err(Reason::MethodNotAllowed),
                    Err(_) => Err(Reason::PathNotDeclared),
                }
            }
            Profile::Static(profile) => profile.evaluate(method, path, query).map(|route| (route, false)),
            Profile::RulesOnly => Err(Reason::PathNotDeclared),
            Profile::Passthrough => Ok((Route::Passthrough, false)),
            Profile::Wordpress(cms) => cms.classify(path, query).map(|area| (Route::Cms(area), false)),
            Profile::Web(web, api) => {
                let segments: Vec<&str> = path.segments().collect();
                match api.as_ref().map(|api| api.spec.find(&segments, method)) {
                    Some(Ok(operation)) => Ok((Route::Operation(operation), true)),
                    Some(Err(RouteMatch::MethodNotAllowed)) => Err(Reason::MethodNotAllowed),
                    _ => web
                        .find(method, path)
                        .map(|route| (Route::Web(route), route.is_literal())),
                }
            }
        };
        result.map_err(|reason| match reason {
            Reason::PathNotDeclared if rule_path_matched => (Reason::MethodNotAllowed, None),
            reason => (reason, None),
        })
    }

    /// The OpenAPI document, for an `api` site.
    #[must_use]
    pub fn spec(&self) -> Option<&Spec> {
        self.api().map(|api| &api.spec)
    }

    pub(crate) fn wordpress(&self) -> Option<&WordpressProfile> {
        match &self.profile {
            Profile::Wordpress(cms) => Some(cms),
            _ => None,
        }
    }

    pub(crate) fn api(&self) -> Option<&ApiProfile> {
        match &self.profile {
            Profile::Api(api) | Profile::Web(_, Some(api)) => Some(api),
            _ => None,
        }
    }

    /// Spec files this policy was built from.
    #[must_use]
    pub fn files(&self) -> Vec<PathBuf> {
        self.spec().map_or_default(|spec| spec.files().to_vec())
    }

    /// One line per declaration, in evaluation order, for `openfirewall routes`.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        let mut lines = self.gates.describe();
        lines.extend(self.rules.describe());
        match &self.profile {
            Profile::Api(api) => lines.extend(describe_operations(&api.spec)),
            Profile::Static(profile) => lines.extend(profile.describe()),
            Profile::RulesOnly => {}
            Profile::Passthrough => lines.push("allow *            everything else (passthrough)".to_owned()),
            Profile::Wordpress(cms) => lines.extend(cms.describe()),
            Profile::Web(web, api) => {
                if let Some(api) = api {
                    lines.extend(describe_operations(&api.spec));
                }
                lines.extend(web.describe());
            }
        }
        lines.extend(self.presets.describe());
        lines
    }
}

/// Key of an operation's rate limiter.
pub(crate) fn limiter_key(operation: &Operation) -> String {
    format!("{} {}", operation.method, operation.path)
}

/// Loads an OpenAPI document and its checks.
fn api_profile(site: &str, openapi: &OpenApiSource) -> Result<ApiProfile, PolicyError> {
    let spec = load_spec(&openapi.spec, &openapi.servers, openapi.implicit_head).map_err(|source| {
        PolicyError::Spec {
            site: site.to_owned(),
            source: Box::new(source),
        }
    })?;
    let limiters = spec
        .operations()
        .iter()
        .filter_map(|op| {
            let limit = op.details.extension.rate_limit.as_ref()?;
            Some((limiter_key(op), RateLimiter::new(limit)))
        })
        .collect();
    Ok(ApiProfile {
        spec,
        head: HeadOptions {
            validation: openapi.validate,
            unknown_query: openapi.unknown_query_params,
            security: openapi.security,
        },
        body: openapi.validate.request_body,
        limiters,
    })
}

fn describe_operations(spec: &Spec) -> impl Iterator<Item = String> + '_ {
    spec.operations().iter().map(|op| {
        let id = op.operation_id.as_deref().unwrap_or("-");
        let implicit = if op.implicit { "  (implicit HEAD)" } else { "" };
        format!("allow {:<12} {}  {id}{implicit}", op.method.as_str(), op.path)
    })
}
