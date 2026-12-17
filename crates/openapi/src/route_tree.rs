use std::collections::HashMap;

use http::Method;

use crate::PathTemplate;
use crate::segment_pattern::SegmentPattern;

/// Path templates and methods compiled into a segment tree.
///
/// Literal segments are tried before templated ones, and more literal text before less
/// (`/users/me` before `/users/{id}`, `{name}.json` before `{name}`). If the preferred
/// branch has no route for the rest of the path, the next one is tried.
#[derive(Debug, Default)]
pub struct RouteTree {
    root: Node,
}

#[derive(Debug, Default)]
struct Node {
    literals: HashMap<String, Node>,
    /// Sorted by decreasing specificity.
    templates: Vec<(SegmentPattern, Node)>,
    methods: Vec<(Method, usize)>,
}

/// Result of looking up a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteMatch {
    /// The value stored for the matching template and method.
    Found(usize),
    /// Some template matches the path, but none for this method.
    MethodNotAllowed,
    /// No template matches the path.
    NotFound,
}

/// Why a route could not be added.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum InsertError {
    /// The same method on an equivalent template, stored with this value.
    Duplicate(usize),
    /// A template equal to another but for parameter names (`/a/{id}` and `/a/{name}`).
    Ambiguous,
}

impl RouteTree {
    /// Adds a route.
    pub(crate) fn insert(
        &mut self,
        template: &PathTemplate,
        method: Method,
        value: usize,
    ) -> Result<(), InsertError> {
        let mut node = &mut self.root;
        for pattern in template.segments() {
            node = match pattern {
                SegmentPattern::Literal(text) => node.literals.entry(text.clone()).or_default(),
                SegmentPattern::Template(_) => node.template_child(pattern)?,
            };
        }
        if let Some((_, existing)) = node.methods.iter().find(|(m, _)| *m == method) {
            return Err(InsertError::Duplicate(*existing));
        }
        node.methods.push((method, value));
        Ok(())
    }

    /// Looks up decoded request segments (as [`NormalizedPath::segments`] yields them).
    ///
    /// [`NormalizedPath::segments`]: https://docs.rs/openfirewall-http
    #[must_use]
    pub fn find(&self, segments: &[&str], method: &Method) -> RouteMatch {
        let mut path_found = false;
        match self.root.search(segments, method, &mut path_found) {
            Some(value) => RouteMatch::Found(value),
            None if path_found => RouteMatch::MethodNotAllowed,
            None => RouteMatch::NotFound,
        }
    }
}

impl Node {
    fn template_child(&mut self, pattern: &SegmentPattern) -> Result<&mut Self, InsertError> {
        let position = self
            .templates
            .iter()
            .position(|(p, _)| p.shape() == pattern.shape());
        let index = match position {
            Some(index) if self.templates[index].0 != *pattern => return Err(InsertError::Ambiguous),
            Some(index) => index,
            None => {
                let at = self
                    .templates
                    .iter()
                    .position(|(p, _)| p.specificity() < pattern.specificity())
                    .unwrap_or(self.templates.len());
                self.templates.insert(at, (pattern.clone(), Self::default()));
                at
            }
        };
        Ok(&mut self.templates[index].1)
    }

    fn search(&self, segments: &[&str], method: &Method, path_found: &mut bool) -> Option<usize> {
        let Some((first, rest)) = segments.split_first() else {
            *path_found |= !self.methods.is_empty();
            return self
                .methods
                .iter()
                .find(|(m, _)| m == method)
                .map(|(_, value)| *value);
        };
        if let Some(found) = self
            .literals
            .get(*first)
            .and_then(|child| child.search(rest, method, path_found))
        {
            return Some(found);
        }
        self.templates
            .iter()
            .filter(|(pattern, _)| pattern.matches(first))
            .find_map(|(_, child)| child.search(rest, method, path_found))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(routes: &[(&str, &str)]) -> RouteTree {
        let mut tree = RouteTree::default();
        for (index, (method, path)) in routes.iter().enumerate() {
            tree.insert(
                &PathTemplate::parse(path).unwrap(),
                method.parse().unwrap(),
                index,
            )
            .unwrap();
        }
        tree
    }

    fn find(tree: &RouteTree, method: &str, path: &str) -> RouteMatch {
        let segments: Vec<&str> = path[1..].split('/').collect();
        tree.find(&segments, &method.parse().unwrap())
    }

    #[test]
    fn find_table() {
        use RouteMatch::{Found, MethodNotAllowed, NotFound};

        let tree = tree(&[
            ("GET", "/users/{id}"),
            ("GET", "/users/me"),
            ("DELETE", "/users/{id}"),
            ("GET", "/users/{id}/posts"),
            ("GET", "/files/{name}.json"),
            ("GET", "/files/{name}"),
            ("GET", "/"),
            ("POST", "/users/"),
        ]);
        let cases = [
            ("GET", "/users/7", Found(0)),
            ("GET", "/users/me", Found(1)),
            ("DELETE", "/users/me", Found(2)),
            ("GET", "/users/me/posts", Found(3)),
            ("GET", "/files/a.json", Found(4)),
            ("GET", "/files/a.txt", Found(5)),
            ("GET", "/", Found(6)),
            ("POST", "/users/", Found(7)),
            ("PUT", "/users/7", MethodNotAllowed),
            ("GET", "/users/", MethodNotAllowed),
            ("GET", "/users", NotFound),
            ("GET", "/users/7/posts/1", NotFound),
            ("GET", "/nope", NotFound),
        ];
        for (method, path, want) in cases {
            assert_eq!(find(&tree, method, path), want, "{method} {path}");
        }
    }

    #[test]
    fn conflicts() {
        let mut tree = tree(&[("GET", "/a/{id}")]);
        let get = Method::GET;
        assert_eq!(
            tree.insert(&PathTemplate::parse("/a/{id}").unwrap(), get.clone(), 9),
            Err(InsertError::Duplicate(0))
        );
        assert_eq!(
            tree.insert(&PathTemplate::parse("/a/{name}").unwrap(), get, 9),
            Err(InsertError::Ambiguous)
        );
    }
}
