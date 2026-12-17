use std::path::PathBuf;

use http::Method;
use openfirewall_config::model::Policy;
use openfirewall_core::Reason;
use openfirewall_http::NormalizedPath;
use openfirewall_openapi::{RouteMatch, Spec, load_spec};

use crate::{PolicyError, Route, RuleOutcome, RuleSet, StaticProfile};

/// What a site lets through: its rules first, then its type profile.
#[derive(Debug)]
pub struct SitePolicy {
    rules: RuleSet,
    profile: Profile,
}

#[derive(Debug)]
enum Profile {
    Api(Spec),
    Static(StaticProfile),
    RulesOnly,
}

impl SitePolicy {
    /// Compiles a site's policy, loading its OpenAPI document if it has one.
    ///
    /// # Errors
    /// Returns [`PolicyError::Spec`] if the document cannot be loaded.
    pub fn compile(site: &str, policy: &Policy) -> Result<Self, PolicyError> {
        let profile = match policy {
            Policy::Api { openapi, .. } => {
                let spec =
                    load_spec(&openapi.spec, &openapi.servers, openapi.implicit_head).map_err(|source| {
                        PolicyError::Spec {
                            site: site.to_owned(),
                            source: Box::new(source),
                        }
                    })?;
                Profile::Api(spec)
            }
            Policy::Static { options, .. } => Profile::Static(StaticProfile::new(options, false)),
            Policy::Spa { options, .. } => Profile::Static(StaticProfile::new(options, true)),
            Policy::Rules { .. } => Profile::RulesOnly,
        };
        Ok(Self {
            rules: RuleSet::new(policy.rules()),
            profile,
        })
    }

    /// Checks a request. A deny rule yields its route along with the reason.
    ///
    /// # Errors
    /// Returns the deny reason and, for a deny rule, the rule.
    pub fn evaluate(
        &self,
        method: &Method,
        path: &NormalizedPath<'_>,
        query: Option<&str>,
    ) -> Result<Route<'_>, (Reason, Option<Route<'_>>)> {
        let rule_path_matched = match self.rules.evaluate(method, path.decoded()) {
            RuleOutcome::Matched { name, allow: true } => return Ok(Route::Rule(name)),
            RuleOutcome::Matched { name, allow: false } => {
                return Err((Reason::PathNotDeclared, Some(Route::Rule(name))));
            }
            RuleOutcome::PathOnly => true,
            RuleOutcome::NoMatch => false,
        };
        let result = match &self.profile {
            Profile::Api(spec) => {
                let segments: Vec<&str> = path.segments().collect();
                match spec.find(&segments, method) {
                    Ok(operation) => Ok(Route::Operation(operation)),
                    Err(RouteMatch::MethodNotAllowed) => Err(Reason::MethodNotAllowed),
                    Err(_) => Err(Reason::PathNotDeclared),
                }
            }
            Profile::Static(profile) => profile.evaluate(method, path, query),
            Profile::RulesOnly => Err(Reason::PathNotDeclared),
        };
        result.map_err(|reason| match reason {
            Reason::PathNotDeclared if rule_path_matched => (Reason::MethodNotAllowed, None),
            reason => (reason, None),
        })
    }

    /// The OpenAPI document, for an `api` site.
    #[must_use]
    pub fn spec(&self) -> Option<&Spec> {
        match &self.profile {
            Profile::Api(spec) => Some(spec),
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
        let mut lines = self.rules.describe();
        match &self.profile {
            Profile::Api(spec) => lines.extend(spec.operations().iter().map(|op| {
                let id = op.operation_id.as_deref().unwrap_or("-");
                let implicit = if op.implicit { "  (implicit HEAD)" } else { "" };
                format!("allow {:<12} {}  {id}{implicit}", op.method.as_str(), op.path)
            })),
            Profile::Static(profile) => lines.extend(profile.describe()),
            Profile::RulesOnly => {}
        }
        lines
    }
}
