use http::Method;
use openfirewall_config::model::{Rule, RuleAction};

/// A site's rules, checked in order; the first rule whose path and method match decides.
#[derive(Debug, Default)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

#[derive(Debug)]
struct CompiledRule {
    name: String,
    path: RulePath,
    /// Empty means every method.
    methods: Vec<Method>,
    allow: bool,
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
            .filter_map(|rule| {
                let path = match (&rule.matcher.path, &rule.matcher.path_prefix) {
                    (Some(path), _) => RulePath::Exact(path.as_str().to_owned()),
                    (None, Some(prefix)) => RulePath::Prefix(prefix.as_str().to_owned()),
                    (None, None) => return None,
                };
                let methods = rule
                    .matcher
                    .methods
                    .iter()
                    .filter_map(|m| Method::from_bytes(m.as_str().as_bytes()).ok())
                    .collect();
                Some(CompiledRule {
                    name: rule.name.clone(),
                    path,
                    methods,
                    allow: rule.action == RuleAction::Allow,
                })
            })
            .collect();
        Self { rules }
    }

    /// Checks a method and decoded path.
    #[must_use]
    pub fn evaluate(&self, method: &Method, decoded_path: &str) -> RuleOutcome<'_> {
        let mut path_only = false;
        for rule in &self.rules {
            let path_matches = match &rule.path {
                RulePath::Exact(path) => decoded_path == path,
                RulePath::Prefix(prefix) => decoded_path.starts_with(prefix.as_str()),
            };
            if !path_matches {
                continue;
            }
            if rule.methods.is_empty() || rule.methods.contains(method) {
                return RuleOutcome::Matched {
                    name: &rule.name,
                    allow: rule.allow,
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

    /// One line per rule, for `openfirewall routes`.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        self.rules
            .iter()
            .map(|rule| {
                let action = if rule.allow { "allow" } else { "deny" };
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
                    RulePath::Exact(path) => path.clone(),
                    RulePath::Prefix(prefix) => format!("{prefix}*"),
                };
                format!("{action:<5} {methods:<12} {path}  (rule {})", rule.name)
            })
            .collect()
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
            },
            action,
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
        let matched = |name, allow| RuleOutcome::Matched { name, allow };
        assert_eq!(rules.evaluate(&get, "/health"), matched("health", true));
        assert_eq!(rules.evaluate(&Method::POST, "/health"), RuleOutcome::PathOnly);
        assert_eq!(rules.evaluate(&get, "/admin/x"), matched("block-admin", false));
        assert_eq!(rules.evaluate(&get, "/healthz"), RuleOutcome::NoMatch);
        assert_eq!(rules.evaluate(&get, "/admin"), RuleOutcome::NoMatch);
        assert_eq!(rules.describe().len(), 3);
    }
}
