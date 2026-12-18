use super::header_text::{is_header_name, is_header_value};
use super::names::name_problems;
use crate::Violation;
use crate::model::{Policy, PreRule, Site};

/// Headers a gate cannot be built on: they are rewritten or consumed on the way.
const RESERVED_GATE_HEADERS: [&str; 6] = [
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "x-forwarded-for",
    "x-request-id",
];

pub(super) fn check_gates(site: &Site, out: &mut Vec<Violation>) {
    let gates = site.policy.pre_rules();
    let problem = |rule: &str, problem: &str| Violation::InvalidRule {
        site: site.name.clone(),
        rule: rule.to_owned(),
        problem: problem.to_owned(),
    };
    let (invalid, repeated) = name_problems(gates.iter().map(|gate| gate.name.as_str()));
    for name in invalid {
        out.push(problem(name, "name must match [a-z0-9][a-z0-9_-]* (max 64)"));
    }
    for name in repeated {
        out.push(problem(name, "name is used twice"));
    }
    for gate in gates {
        for text in gate_problems(gate) {
            out.push(problem(&gate.name, &text));
        }
    }
    if matches!(site.policy, Policy::Passthrough { .. }) && !gates.iter().any(guards_everything) {
        out.push(Violation::Invalid {
            scope: format!("site {:?}", site.name),
            problem: "a passthrough site needs a pre_rule on every path that requires a header \
                      or a client certificate, or denies clients outside `client_ip_not_in`"
                .to_owned(),
        });
    }
}

fn gate_problems(gate: &PreRule) -> Vec<String> {
    let mut problems = Vec::new();
    if gate.matcher.path.is_some() && gate.matcher.path_prefix.is_some() {
        problems.push("match takes `path` or `path_prefix`, not both".to_owned());
    }
    let checks = [
        gate.action.is_some(),
        gate.require_header.is_some(),
        gate.require_client_cert,
    ];
    match checks.iter().filter(|set| **set).count() {
        1 => {}
        0 => problems
            .push("a pre_rule needs `action: deny`, `require_header` or `require_client_cert`".to_owned()),
        _ => problems
            .push("a pre_rule takes one of `action`, `require_header`, `require_client_cert`".to_owned()),
    }
    if gate.strip_after_check && gate.require_header.is_none() {
        problems.push("`strip_after_check` needs `require_header`".to_owned());
    }
    if let Some(header) = &gate.require_header {
        let name = header.name.to_ascii_lowercase();
        if !is_header_name(&name) {
            problems.push(format!("{:?} is not a valid header name", header.name));
        } else if RESERVED_GATE_HEADERS.contains(&name.as_str()) {
            problems.push(format!("{:?} cannot carry a gate secret", header.name));
        }
        if header.equals.is_empty() {
            problems.push("`require_header.equals` is empty".to_owned());
        } else if !is_header_value(&header.equals) {
            problems.push("`require_header.equals` is not a valid header value".to_owned());
        }
    }
    problems
}

/// A gate that keeps strangers out of every path: a required header, or an IP allowlist.
fn guards_everything(gate: &PreRule) -> bool {
    gate.matcher.covers_every_path()
        && gate.matcher.client_ip_in.is_empty()
        && (gate.require_header.is_some()
            || gate.require_client_cert
            || (gate.action.is_some() && !gate.matcher.client_ip_not_in.is_empty()))
}
