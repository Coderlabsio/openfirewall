use super::limit_rules::{limit_problems, rate_limit_problems};
use super::names::name_problems;
use crate::Violation;
use crate::model::{Policy, Rule, Site, StaticOptions};

/// Longest file extension accepted in `allowed_extensions`.
const MAX_EXTENSION_LEN: usize = 16;

pub(super) fn check_policy(site: &Site, out: &mut Vec<Violation>) {
    let rules = site.policy.rules();
    let is_api = matches!(site.policy, Policy::Api { .. });
    check_rules(&site.name, rules, is_api, out);
    match &site.policy {
        Policy::Rules { rules } if !rules.iter().any(|rule| rule.action.is_some()) => {
            out.push(Violation::EmptyRules {
                site: site.name.clone(),
            });
        }
        Policy::Static { options, .. } | Policy::Spa { options, .. } => {
            check_static_options(&site.name, options, out);
        }
        Policy::Api { .. } | Policy::Rules { .. } => {}
    }
}

fn check_rules(site: &str, rules: &[Rule], is_api: bool, out: &mut Vec<Violation>) {
    let problem = |rule: &str, problem: &str| Violation::InvalidRule {
        site: site.to_owned(),
        rule: rule.to_owned(),
        problem: problem.to_owned(),
    };
    let (invalid, repeated) = name_problems(rules.iter().map(|rule| rule.name.as_str()));
    for name in invalid {
        out.push(problem(name, "name must match [a-z0-9][a-z0-9_-]* (max 64)"));
    }
    for name in repeated {
        out.push(problem(name, "name is used twice"));
    }
    for rule in rules {
        for text in rule_problems(rule, is_api) {
            out.push(problem(&rule.name, &text));
        }
    }
}

fn rule_problems(rule: &Rule, is_api: bool) -> Vec<String> {
    let matcher = &rule.matcher;
    let has_path = matcher.path.is_some() || matcher.path_prefix.is_some();
    let has_operation = !matcher.operation_id.is_empty();
    let mut problems = Vec::new();
    if matcher.path.is_some() && matcher.path_prefix.is_some() {
        problems.push("match takes `path` or `path_prefix`, not both".to_owned());
    }
    if rule.action.is_some() {
        if !has_path {
            problems.push("a rule with an action needs `path` or `path_prefix`".to_owned());
        }
        if has_operation {
            problems.push("`operation_id` is only for rules without an action".to_owned());
        }
    } else {
        if rule.limits.is_none() && rule.rate_limit.is_none() {
            problems.push("a rule needs an `action`, `limits` or `rate_limit`".to_owned());
        }
        if !has_path && !has_operation {
            problems.push("match needs `path`, `path_prefix` or `operation_id`".to_owned());
        }
    }
    if has_operation && !is_api {
        problems.push("`operation_id` needs a site of type `api`".to_owned());
    }
    if let Some(limits) = &rule.limits {
        problems.extend(limit_problems(limits));
    }
    if let Some(limit) = &rule.rate_limit {
        problems.extend(rate_limit_problems(limit));
    }
    problems
}

fn check_static_options(site: &str, options: &StaticOptions, out: &mut Vec<Violation>) {
    let mut problem = |text: String| {
        out.push(Violation::InvalidStaticOptions {
            site: site.to_owned(),
            problem: text,
        });
    };
    for ext in &options.allowed_extensions {
        let valid = !ext.is_empty()
            && ext.len() <= MAX_EXTENSION_LEN
            && ext.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !valid {
            problem(format!(
                "extension {ext:?} must be lower-case letters and digits, without the dot"
            ));
        }
    }
    if options.asset_prefixes.is_empty() {
        problem("asset_prefixes is empty, so no file would be served".to_owned());
    }
    for prefix in &options.asset_prefixes {
        if !prefix.as_str().ends_with('/') {
            problem(format!("asset prefix {:?} must end with `/`", prefix.as_str()));
        }
    }
}
