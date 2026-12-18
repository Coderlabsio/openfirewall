use std::fmt;

use crate::segment_pattern::{Part, SegmentPattern};

/// Longest path template accepted.
const MAX_LEN: usize = 2048;

/// An OpenAPI path (`/users/{id}/files/{name}.json`) split into segment patterns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathTemplate {
    text: String,
    segments: Vec<SegmentPattern>,
}

impl PathTemplate {
    /// Parses a template. Literal text is compared with the decoded request path, so it may
    /// not contain `%`, `?`, `#`, `\` or control characters, nor `.`/`..`/empty segments.
    ///
    /// # Errors
    /// Returns what is wrong, as text for the spec error.
    pub fn parse(text: &str) -> Result<Self, String> {
        let rest = text.strip_prefix('/').ok_or("path must start with `/`")?;
        if text.len() > MAX_LEN {
            return Err(format!("path is longer than {MAX_LEN} bytes"));
        }
        if text
            .chars()
            .any(|c| matches!(c, '%' | '?' | '#' | '\\') || c.is_control())
        {
            return Err("path may not contain %, ?, #, \\ or control characters".into());
        }
        let raw: Vec<&str> = rest.split('/').collect();
        let last = raw.len() - 1;
        let mut segments = Vec::with_capacity(raw.len());
        for (index, segment) in raw.into_iter().enumerate() {
            if (segment.is_empty() && index != last) || segment == "." || segment == ".." {
                return Err("path has an empty, `.` or `..` segment".into());
            }
            segments.push(parse_segment(segment)?);
        }
        Ok(Self {
            text: text.to_owned(),
            segments,
        })
    }

    /// The template as written (with any server prefix).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) fn segments(&self) -> &[SegmentPattern] {
        &self.segments
    }

    /// Whether decoded path segments match this template.
    #[must_use]
    pub fn matches(&self, segments: &[&str]) -> bool {
        self.segments.len() == segments.len()
            && self
                .segments
                .iter()
                .zip(segments)
                .all(|(pattern, segment)| pattern.matches(segment))
    }

    /// The decoded value of each path parameter in a request matching this template.
    #[must_use]
    pub fn captures<'s>(&self, segments: &[&'s str]) -> Vec<(&str, &'s str)> {
        let mut out = Vec::new();
        for (pattern, segment) in self.segments.iter().zip(segments) {
            pattern.captures(segment, &mut out);
        }
        out
    }
}

impl fmt::Display for PathTemplate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

fn parse_segment(segment: &str) -> Result<SegmentPattern, String> {
    if !segment.contains(['{', '}']) {
        return Ok(SegmentPattern::Literal(segment.to_owned()));
    }
    let mut parts = Vec::new();
    let mut rest = segment;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix('{') {
            let (name, tail) = after.split_once('}').ok_or("unclosed `{` in path")?;
            if name.is_empty() || name.contains('{') {
                return Err("path parameter needs a name between `{` and `}`".into());
            }
            if matches!(parts.last(), Some(Part::Param(_))) {
                return Err("two path parameters in a row cannot be told apart".into());
            }
            parts.push(Part::Param(name.to_owned()));
            rest = tail;
        } else {
            let end = rest.find('{').unwrap_or(rest.len());
            let literal = &rest[..end];
            if literal.contains('}') {
                return Err("unopened `}` in path".into());
            }
            parts.push(Part::Literal(literal.to_owned()));
            rest = &rest[end..];
        }
    }
    Ok(SegmentPattern::Template(parts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        for ok in [
            "/",
            "/users",
            "/users/",
            "/users/{id}",
            "/f/{name}.{ext}",
            "/v1/{name}:cancel",
        ] {
            assert_eq!(PathTemplate::parse(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "", "users", "//", "/a//b", "/a/../b", "/./a", "/{", "/{}", "/a}", "/{a}{b}", "/a%20", "/a?x",
            "/{a{b}}",
        ] {
            assert!(PathTemplate::parse(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn segments() {
        let template = PathTemplate::parse("/users/{id}/").unwrap();
        assert_eq!(template.segments().len(), 3);
        assert_eq!(template.segments()[2], SegmentPattern::Literal(String::new()));
        assert!(template.segments()[1].matches("7"));
        let template = PathTemplate::parse("/f/{name}.{ext}/{id}").unwrap();
        assert_eq!(
            template.captures(&["f", "a.b.json", "7"]),
            [("name", "a"), ("ext", "b.json"), ("id", "7")]
        );
    }
}
