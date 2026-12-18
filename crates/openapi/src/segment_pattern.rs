/// How one path segment of a template matches a request segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SegmentPattern {
    /// The segment must equal this text.
    Literal(String),
    /// Literal text and `{param}`s, never two params in a row. A param matches one or
    /// more characters within the segment.
    Template(Vec<Part>),
}

/// A piece of a templated segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Part {
    Literal(String),
    Param(String),
}

impl SegmentPattern {
    /// The pattern with parameter names erased: two templates with equal shapes match the
    /// same requests.
    pub(crate) fn shape(&self) -> Vec<Option<&str>> {
        match self {
            Self::Literal(text) => vec![Some(text)],
            Self::Template(parts) => parts
                .iter()
                .map(|part| match part {
                    Part::Literal(text) => Some(text.as_str()),
                    Part::Param(_) => None,
                })
                .collect(),
        }
    }

    /// Number of literal characters: more literal text means a more specific pattern.
    pub(crate) fn specificity(&self) -> usize {
        self.shape().iter().flatten().map(|text| text.len()).sum()
    }

    /// Whether a decoded request segment matches.
    pub(crate) fn matches(&self, segment: &str) -> bool {
        match self {
            Self::Literal(text) => text == segment,
            Self::Template(parts) => template_matches(parts, segment, &mut Vec::new()),
        }
    }

    /// Like [`matches`](Self::matches), and pushes each parameter's value to `out`.
    pub(crate) fn captures<'p, 's>(&'p self, segment: &'s str, out: &mut Vec<(&'p str, &'s str)>) -> bool {
        match self {
            Self::Literal(text) => text == segment,
            Self::Template(parts) => template_matches(parts, segment, out),
        }
    }
}

/// Each param takes the shortest non-empty text up to the next literal; the last literal
/// must end the segment. Templates never have two params in a row, so this needs no
/// backtracking.
fn template_matches<'p, 's>(parts: &'p [Part], segment: &'s str, out: &mut Vec<(&'p str, &'s str)>) -> bool {
    let mut rest = segment;
    let mut index = 0;
    while let Some(part) = parts.get(index) {
        match part {
            Part::Literal(text) => {
                let Some(after) = rest.strip_prefix(text.as_str()) else {
                    return false;
                };
                rest = after;
            }
            Part::Param(name) => {
                let next = match parts.get(index + 1) {
                    None => {
                        out.push((name, rest));
                        return !rest.is_empty();
                    }
                    Some(Part::Literal(text)) => text.as_str(),
                    Some(Part::Param(_)) => return false,
                };
                let end = if index + 2 == parts.len() {
                    // The literal ends the segment: the param takes everything before it.
                    match rest.strip_suffix(next) {
                        Some(value) if !value.is_empty() => value.len(),
                        _ => return false,
                    }
                } else {
                    // Search after the first character, so the param is never empty.
                    let skip = rest.chars().next().map_or(0, char::len_utf8);
                    match rest.get(skip..).and_then(|tail| tail.find(next)) {
                        Some(offset) if skip > 0 => offset + skip,
                        _ => return false,
                    }
                };
                out.push((name, &rest[..end]));
                rest = &rest[end..];
            }
        }
        index += 1;
    }
    rest.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(spec: &[(&str, bool)]) -> SegmentPattern {
        SegmentPattern::Template(
            spec.iter()
                .map(|(text, param)| {
                    if *param {
                        Part::Param((*text).into())
                    } else {
                        Part::Literal((*text).into())
                    }
                })
                .collect(),
        )
    }

    #[test]
    fn matches_table() {
        let id = template(&[("id", true)]);
        assert!(id.matches("42"));
        assert!(!id.matches(""));
        let json = template(&[("name", true), (".json", false)]);
        assert!(json.matches("a.b.json"));
        assert!(!json.matches(".json"));
        assert!(!json.matches("a.json.x"));
        let pair = template(&[("a", true), ("-", false), ("b", true)]);
        assert!(pair.matches("-x-y"));
        assert!(pair.matches("x-y-z"));
        assert!(pair.matches("é-ü"));
        assert!(!pair.matches("x-"));
        assert!(!pair.matches("xy"));
        let prefixed = template(&[("report-", false), ("id", true), (":cancel", false)]);
        assert!(prefixed.matches("report-7:cancel"));
        assert!(!prefixed.matches("report-:cancel"));
        assert!(!prefixed.matches("rep-7:cancel"));
        assert!(SegmentPattern::Literal("me".into()).matches("me"));
        assert_eq!(prefixed.specificity(), 14);
        assert_eq!(json.shape(), vec![None, Some(".json")]);
    }
}
