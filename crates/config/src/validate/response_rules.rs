use std::collections::BTreeMap;

use super::header_text::{is_header_name, is_header_value};
use super::names::valid_name;
use crate::Violation;
use crate::model::{DenyResponse, Responses, Site, TemplateFile};

/// Headers OpenFirewall sets itself, or that would break message framing.
const RESERVED_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "content-type",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-request-id",
];

pub(super) fn check_global_responses(responses: &Responses, out: &mut Vec<Violation>) {
    for (name, template) in &responses.templates {
        check_template(name, template, out);
    }
    let templates = &responses.templates;
    if let Some(deny) = &responses.deny {
        check_deny("responses.deny", deny, templates, out);
    }
    for (class, deny) in &responses.by_class {
        check_deny(
            &format!("responses.by_class.{}", class.as_str()),
            deny,
            templates,
            out,
        );
    }
}

pub(super) fn check_site_responses(
    site: &Site,
    templates: &BTreeMap<String, TemplateFile>,
    out: &mut Vec<Violation>,
) {
    if let Some(deny) = &site.responses.deny {
        check_deny(
            &format!("site {:?} responses.deny", site.name),
            deny,
            templates,
            out,
        );
    }
    for (class, deny) in &site.responses.by_class {
        let scope = format!("site {:?} responses.by_class.{}", site.name, class.as_str());
        check_deny(&scope, deny, templates, out);
    }
}

fn check_template(name: &str, template: &TemplateFile, out: &mut Vec<Violation>) {
    let mut problem = |text: &str| {
        out.push(Violation::InvalidTemplate {
            template: name.to_owned(),
            problem: text.to_owned(),
        });
    };
    if !valid_name(name) {
        problem("name must match [a-z0-9][a-z0-9_-]* (max 64)");
    }
    if template.content_type.is_empty() || !is_header_value(&template.content_type) {
        problem("content_type must be a non-empty ASCII header value");
    }
}

fn check_deny(
    scope: &str,
    deny: &DenyResponse,
    templates: &BTreeMap<String, TemplateFile>,
    out: &mut Vec<Violation>,
) {
    let mut problem = |text: String| {
        out.push(Violation::InvalidResponse {
            scope: scope.to_owned(),
            problem: text,
        });
    };
    if !(400..=599).contains(&deny.status) {
        problem(format!("status {} must be within 400..=599", deny.status));
    }
    if let Some(template) = &deny.template
        && !templates.contains_key(template)
    {
        problem(format!("template {template:?} is not in responses.templates"));
    }
    for (name, value) in &deny.headers {
        if !is_header_name(name) {
            problem(format!("{name:?} is not a valid header name"));
        } else if RESERVED_HEADERS.contains(&name.to_ascii_lowercase().as_str()) {
            problem(format!(
                "header {name:?} is set by OpenFirewall and cannot be configured"
            ));
        }
        if !is_header_value(value) {
            problem(format!("header {name:?} has an invalid value"));
        }
    }
}
