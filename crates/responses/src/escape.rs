use std::fmt::Write;

/// How inserted values are escaped, chosen from the template's content type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Escape {
    /// `text/html`, `*/xml`, `*+xml`: the five XML special characters.
    Markup,
    /// `application/json`, `*+json`: as the inside of a JSON string.
    JsonString,
    /// Anything else: inserted as is.
    Plain,
}

impl Escape {
    pub(crate) fn for_content_type(content_type: &str) -> Self {
        let media_type = content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        if media_type == "text/html" || media_type.ends_with("/xml") || media_type.ends_with("+xml") {
            Self::Markup
        } else if media_type.ends_with("/json") || media_type.ends_with("+json") {
            Self::JsonString
        } else {
            Self::Plain
        }
    }

    pub(crate) fn push(self, out: &mut String, value: &str) {
        match self {
            Self::Plain => out.push_str(value),
            Self::Markup => {
                for c in value.chars() {
                    match c {
                        '&' => out.push_str("&amp;"),
                        '<' => out.push_str("&lt;"),
                        '>' => out.push_str("&gt;"),
                        '"' => out.push_str("&quot;"),
                        '\'' => out.push_str("&#39;"),
                        _ => out.push(c),
                    }
                }
            }
            Self::JsonString => {
                for c in value.chars() {
                    match c {
                        '"' => out.push_str("\\\""),
                        '\\' => out.push_str("\\\\"),
                        // `<`, `>` and `&` too, so the JSON is safe inside HTML as well.
                        c if c.is_control() || matches!(c, '<' | '>' | '&') => {
                            // Writing to a String cannot fail.
                            let _ = write!(out, "\\u{:04x}", u32::from(c));
                        }
                        _ => out.push(c),
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table() {
        let cases = [
            ("text/html; charset=utf-8", Escape::Markup),
            ("application/problem+json", Escape::JsonString),
            ("Application/JSON", Escape::JsonString),
            ("application/xml", Escape::Markup),
            ("text/plain", Escape::Plain),
        ];
        for (content_type, want) in cases {
            assert_eq!(Escape::for_content_type(content_type), want, "{content_type}");
        }
        let mut out = String::new();
        Escape::Markup.push(&mut out, "<a href='x'>&\"");
        assert_eq!(out, "&lt;a href=&#39;x&#39;&gt;&amp;&quot;");
        out.clear();
        Escape::JsonString.push(&mut out, "\"\\\n<");
        assert_eq!(out, "\\\"\\\\\\u000a\\u003c");
    }
}
