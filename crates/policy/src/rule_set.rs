use http::Method;
use openfirewall_config::model::{RequestLimits, Rule, RuleAction};

use crate::RateLimiter;

/// A site's rules, checked in order; the first rule whose path and method match decides.
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    /// `None` for limit-only rules that match by `operation_id`.
    path: Option<RulePath>,
    /// Empty means every method.
    methods: Vec<Method>,
    /// `None` for rules that only set limits.
    allow: Option<bool>,
    operation_ids: Vec<String>,
    limits: Option<RequestLimits>,
    rate_limiter: Option<RateLimiter>,
}

/// A rule's settings for a request it matches.
#[derive(Debug, Clone, Copy)]
pub struct RuleSettings<'r> {
    /// The rule name.
    pub name: &'r str,
    /// Its limits.
    pub limits: Option<RequestLimits>,
    /// Its rate limiter.
    pub rate_limiter: Option<&'r RateLimiter>,
}

#[derive(Debug)]
enum RulePath {
    Exact(String),
    Prefix(String),
}

/// What the rules say about a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOutcome<'r> {
    /// A rule matched: its name, and whether it allows.
    Matched {
        /// Rule name.
        name: &'r str,
        /// `true` for `allow`, `false` for `deny`.
        allow: bool,
        /// The rule names the path exactly (`path`, not `path_prefix`).
        exact: bool,
    },
    /// No rule matched, but some rule's path did (with other methods).
    PathOnly,
    /// No rule's path matched.
    NoMatch,
}

impl RuleSet {
    /// Compiles validated rules. A rule with neither `path` nor `path_prefix` (refused by
    /// validation) never matches.
    #[must_use]
    pub fn new(rules: &[Rule]) -> Self {
        let rules = rules
            .iter()
            .map(|rule| {
                let path = match (&rule.matcher.path, &rule.matcher.path_prefix) {
                    (Some(path), _) => Some(RulePath::Exact(path.as_str().to_owned())),
                    (None, Some(prefix)) => Some(RulePath::Prefix(prefix.as_str().to_owned())),
                    (None, None) => None,
                };
                let methods = rule
                    .matcher
                    .methods
                    .iter()
                    .filter_map(|m| Method::from_bytes(m.as_str().as_bytes()).ok())
                    .collect();
                CompiledRule {
                    name: rule.name.clone(),
                    path,
                    methods,
                    allow: rule.action.map(|action| action == RuleAction::Allow),
                    operation_ids: rule.matcher.operation_id.clone(),
                    limits: rule.limits,
                    rate_limiter: rule.rate_limit.as_ref().map(RateLimiter::new),
                }
            })
            .collect();
        Self { rules }
    }

    /// Checks a method and decoded path.
    #[must_use]
    pub fn evaluate(&self, method: &Method, decoded_path: &str) -> RuleOutcome<'_> {
        let mut path_only = false;
        for rule in &self.rules {
            let (Some(allow), Some(path)) = (rule.allow, &rule.path) else {
                continue;
            };
            if !path.matches(decoded_path) {
                continue;
            }
            if rule.methods.is_empty() || rule.methods.contains(method) {
                return RuleOutcome::Matched {
                    name: &rule.name,
                    allow,
                    exact: matches!(path, RulePath::Exact(_)),
                };
            }
            path_only = true;
        }
        if path_only {
            RuleOutcome::PathOnly
        } else {
            RuleOutcome::NoMatch
        }
    }

    /// The limits and rate limits of every rule matching the request, in rule order.
    pub fn settings<'r>(
        &'r self,
        method: &'r Method,
        decoded_path: &'r str,
        operation_id: Option<&'r str>,
    ) -> impl Iterator<Item = RuleSettings<'r>> + 'r {
        self.rules
            .iter()
            .filter(|rule| rule.limits.is_some() || rule.rate_limiter.is_some())
            .filter(move |rule| {
                let path = rule.path.as_ref().is_none_or(|path| path.matches(decoded_path));
                let methods = rule.methods.is_empty() || rule.methods.contains(method);
                let operation = rule.operation_ids.is_empty()
                    || operation_id.is_some_and(|id| rule.operation_ids.iter().any(|o| o == id));
                path && methods && operation
            })
            .map(|rule| RuleSettings {
                name: &rule.name,
                limits: rule.limits,
                rate_limiter: rule.rate_limiter.as_ref(),
            })
    }

    /// One line per rule, for `openfirewall routes`.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|rule| {
                let action = match rule.allow {
                    Some(true) => "allow",
                    Some(false) => "deny",
                    None => "limit",
                };
                let methods = if rule.methods.is_empty() {
                    "*".to_owned()
                } else {
                    rule.methods
                        .iter()
                        .map(Method::as_str)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let path = match &rule.path {
                    Some(RulePath::Exact(path)) => path.clone(),
                    Some(RulePath::Prefix(prefix)) => format!("{prefix}*"),
                    None => format!("operation {}", rule.operation_ids.join(",")),
                };
                format!("{action:<5} {methods:<12} {path}  (rule {})", rule.name)
            })
            .collect()
    }
}

impl RulePath {
    fn matches(&self, decoded_path: &str) -> bool {
        match self {
            Self::Exact(path) => decoded_path == path,
            Self::Prefix(prefix) => decoded_path.starts_with(prefix.as_str()),
        }
    }
}

#[cfg(test)]
mod tests {
    use openfirewall_config::model::RuleMatch;
    use openfirewall_config::values::{MethodName, UrlPath};

    use super::*;

    fn rule(
        name: &str,
        path: Option<&str>,
        prefix: Option<&str>,
        methods: &[&str],
        action: RuleAction,
    ) -> Rule {
        Rule {
            name: name.into(),
            matcher: RuleMatch {
                path: path.map(|p| UrlPath::parse(p).unwrap()),
                path_prefix: prefix.map(|p| UrlPath::parse(p).unwrap()),
                methods: methods.iter().map(|m| MethodName::parse(m).unwrap()).collect(),
                operation_id: vec![],
            },
            action: Some(action),
            limits: None,
            rate_limit: None,
        }
    }

    #[test]
    fn first_match_wins() {
        let rules = RuleSet::new(&[
            rule("block-admin", None, Some("/admin/"), &[], RuleAction::Deny),
            rule(
                "health",
                Some("/health"),
                None,
                &["GET", "HEAD"],
                RuleAction::Allow,
            ),
            rule("all-admin", None, Some("/admin/"), &[], RuleAction::Allow),
        ]);
        let get = Method::GET;
        let matched = |name, allow| RuleOutcome::Matched {
            name,
            allow,
            exact: name == "health",
        };
        assert_eq!(rules.evaluate(&get, "/health"), matched("health", true));
        assert_eq!(rules.evaluate(&Method::POST, "/health"), RuleOutcome::PathOnly);
        assert_eq!(rules.evaluate(&get, "/admin/x"), matched("block-admin", false));
        assert_eq!(rules.evaluate(&get, "/healthz"), RuleOutcome::NoMatch);
        assert_eq!(rules.evaluate(&get, "/admin"), RuleOutcome::NoMatch);
        assert_eq!(rules.describe().len(), 3);
    }
}
