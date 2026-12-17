use super::names::name_problems;
use crate::Violation;
use crate::model::{Policy, Rule, Site, StaticOptions};

/// Longest file extension accepted in `allowed_extensions`.
const MAX_EXTENSION_LEN: usize = 16;

pub(super) fn check_policy(site: &Site, out: &mut Vec<Violation>) {
    let rules = site.policy.rules();
    check_rules(&site.name, rules, out);
    match &site.policy {
        Policy::Rules { rules } if rules.is_empty() => out.push(Violation::EmptyRules {
            site: site.name.clone(),
        }),
        Policy::Static { options, .. } | Policy::Spa { options, .. } => {
            check_static_options(&site.name, options, out);
        }
        Policy::Api { .. } | Policy::Rules { .. } => {}
    }
}

fn check_rules(site: &str, rules: &[Rule], out: &mut Vec<Violation>) {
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
        let matcher = &rule.matcher;
        if matcher.path.is_some() == matcher.path_prefix.is_some() {
            out.push(problem(
                &rule.name,
                "match needs exactly one of `path` and `path_prefix`",
            ));
        }
    }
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
