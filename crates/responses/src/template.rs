use http::HeaderValue;

use crate::escape::Escape;
use crate::render_context::Values;
use crate::variable::Variable;

/// Largest template accepted.
pub(crate) const MAX_TEMPLATE_BYTES: usize = 256 * 1024;

/// A body template: text with `{{variable}}` placeholders, and nothing else (no logic,
/// no includes). Values are escaped for the content type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
    content_type: HeaderValue,
    escape: Escape,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Value(Variable),
}

impl Template {
    /// Parses a template.
    ///
    /// # Errors
    /// Returns what is wrong: an unknown variable, an unclosed `{{`, a bad content type or
    /// a template over 256 KiB.
    pub fn parse(text: &str, content_type: &str) -> Result<Self, String> {
        if text.len() > MAX_TEMPLATE_BYTES {
            return Err(format!("template is larger than {MAX_TEMPLATE_BYTES} bytes"));
        }
        let header =
            HeaderValue::from_str(content_type).map_err(|_| "content_type is not a valid header value")?;
        let mut pieces = Vec::new();
        let mut rest = text;
        while let Some(start) = rest.find("{{") {
            if start > 0 {
                pieces.push(Piece::Text(rest[..start].to_owned()));
            }
            let after = &rest[start + 2..];
            let end = after.find("}}").ok_or("unclosed `{{`")?;
            let name = after[..end].trim();
            let variable = Variable::parse(name).ok_or_else(|| format!("unknown variable {name:?}"))?;
            pieces.push(Piece::Value(variable));
            rest = &after[end + 2..];
        }
        if !rest.is_empty() {
            pieces.push(Piece::Text(rest.to_owned()));
        }
        Ok(Self {
            pieces,
            content_type: header,
            escape: Escape::for_content_type(content_type),
        })
    }

    /// `Content-Type` of the rendered body.
    #[must_use]
    pub fn content_type(&self) -> &HeaderValue {
        &self.content_type
    }

    pub(crate) fn render(&self, values: &Values<'_>) -> String {
        let mut out = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => out.push_str(text),
                Piece::Value(variable) => self.escape.push(&mut out, &value_of(*variable, values)),
            }
        }
        out
    }
}

fn value_of(variable: Variable, values: &Values<'_>) -> String {
    let context = values.context;
    let reason = |text: &str| {
        if values.expose_reason {
            text.to_owned()
        } else {
            String::new()
        }
    };
    match variable {
        Variable::Status => values.status.as_u16().to_string(),
        Variable::StatusText => values.status.canonical_reason().unwrap_or_default().to_owned(),
        Variable::RequestId => context.request_id.to_owned(),
        Variable::Host => context.host.to_owned(),
        Variable::Timestamp => context.timestamp.to_owned(),
        Variable::Reason => reason(context.reason.as_str()),
        Variable::ReasonClass => reason(context.reason.class().as_str()),
        Variable::RetryAfter => context.retry_after.map_or_default(|secs| secs.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use http::StatusCode;
    use openfirewall_core::Reason;
    use proptest::prelude::*;

    use super::*;
    use crate::RenderContext;

    fn render(template: &Template, expose_reason: bool) -> String {
        let context = RenderContext {
            reason: Reason::PathNotDeclared,
            request_id: "r-1",
            host: "<x>.test",
            timestamp: "T",
            retry_after: None,
        };
        template.render(&Values {
            context: &context,
            status: StatusCode::NOT_FOUND,
            expose_reason,
        })
    }

    #[test]
    fn renders_and_escapes() {
        let html = Template::parse(
            "<p>{{status}} {{ status_text }} {{host}} {{request_id}}{{reason}}</p>",
            "text/html",
        )
        .unwrap();
        assert_eq!(render(&html, false), "<p>404 Not Found &lt;x&gt;.test r-1</p>");
        assert_eq!(
            render(&html, true),
            "<p>404 Not Found &lt;x&gt;.test r-1path_not_declared</p>"
        );
        let json = Template::parse(
            r#"{"host":"{{host}}","class":"{{reason_class}}","at":"{{timestamp}}"}"#,
            "application/json",
        )
        .unwrap();
        assert_eq!(
            render(&json, true),
            r#"{"host":"\u003cx\u003e.test","class":"not_declared","at":"T"}"#
        );
        assert_eq!(render(&Template::parse("", "text/plain").unwrap(), true), "");
    }

    #[test]
    fn refuses_bad_templates() {
        for bad in ["{{nope}}", "{{status", "a {{ }}"] {
            assert!(Template::parse(bad, "text/html").is_err(), "{bad}");
        }
        assert!(Template::parse("x", "text/html\n").is_err());
        assert!(Template::parse(&"x".repeat(MAX_TEMPLATE_BYTES + 1), "text/plain").is_err());
    }

    proptest! {
        #[test]
        fn parse_never_panics(text in "\\PC{0,64}") {
            let _ = Template::parse(&text, "text/html");
        }
    }
}
