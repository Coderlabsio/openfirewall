use std::collections::HashSet;

use http::Method;
use openfirewall_config::model::{QueryPolicy, StaticOptions};
use openfirewall_core::Reason;
use openfirewall_http::NormalizedPath;

use crate::Route;

/// The `static` and `spa` site types: `GET`/`HEAD` of files with allowed extensions under
/// the asset prefixes, directory indexes and, for `spa`, any extensionless path.
#[derive(Debug)]
pub struct StaticProfile {
    extensions: HashSet<String>,
    prefixes: Vec<String>,
    directory_index: bool,
    query: QueryPolicy,
    spa: bool,
}

/// The kind of resource a path names, from its last segment.
enum PathKind<'p> {
    /// Ends with `/`.
    Directory,
    /// Has an extension (`app.js`).
    File(&'p str),
    /// Anything else (`/users/42`).
    Extensionless,
}

impl StaticProfile {
    /// Compiles the options of a `static` (`spa: false`) or `spa` site.
    #[must_use]
    pub fn new(options: &StaticOptions, spa: bool) -> Self {
        let default_query = if spa {
            QueryPolicy::Allow
        } else {
            QueryPolicy::Reject
        };
        Self {
            extensions: options.allowed_extensions.iter().cloned().collect(),
            prefixes: options
                .asset_prefixes
                .iter()
                .map(|p| p.as_str().to_owned())
                .collect(),
            directory_index: options.directory_index,
            query: options.query.unwrap_or(default_query),
            spa,
        }
    }

    /// Checks a request.
    ///
    /// # Errors
    /// Returns the deny reason.
    pub fn evaluate(
        &self,
        method: &Method,
        path: &NormalizedPath<'_>,
        query: Option<&str>,
    ) -> Result<Route<'static>, Reason> {
        let segments: Vec<&str> = path.segments().collect();
        if has_hidden_segment(&segments) {
            return Err(Reason::PathNotDeclared);
        }
        let under_prefix = self
            .prefixes
            .iter()
            .any(|prefix| path.decoded().starts_with(prefix.as_str()));
        let route = match kind(segments.last().copied().unwrap_or_default()) {
            PathKind::Directory if self.directory_index && under_prefix => Route::DirectoryIndex,
            PathKind::File(ext) if under_prefix && self.allows_extension(ext) => Route::StaticFile,
            PathKind::Directory | PathKind::Extensionless if self.spa => Route::SpaRoute,
            _ => return Err(Reason::PathNotDeclared),
        };
        if method != Method::GET && method != Method::HEAD {
            return Err(Reason::MethodNotAllowed);
        }
        if self.query == QueryPolicy::Reject && query.is_some_and(|q| !q.is_empty()) {
            return Err(Reason::ParamUnknown);
        }
        Ok(route)
    }

    /// One line per rule of the profile, for `openfirewall routes`.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        let mut extensions: Vec<&str> = self.extensions.iter().map(String::as_str).collect();
        extensions.sort_unstable();
        let prefixes = self.prefixes.join(", ");
        let query = match self.query {
            QueryPolicy::Allow => "any query",
            QueryPolicy::Reject => "no query",
        };
        let mut lines = vec![format!(
            "allow GET,HEAD     files under {prefixes} with extensions {} ({query})",
            extensions.join(",")
        )];
        if self.directory_index {
            lines.push(format!(
                "allow GET,HEAD     directory indexes (paths ending in /) under {prefixes}"
            ));
        }
        if self.spa {
            lines.push("allow GET,HEAD     any path without an extension (SPA routes)".to_owned());
        }
        lines.push(
            "deny  *            paths with a segment starting with `.`, except /.well-known/".to_owned(),
        );
        lines
    }

    fn allows_extension(&self, ext: &str) -> bool {
        self.extensions.contains(ext) || self.extensions.contains(&ext.to_ascii_lowercase())
    }
}

/// `.env`, `.git/config`… anywhere; `/.well-known/` (RFC 8615) only as the first segment.
fn has_hidden_segment(segments: &[&str]) -> bool {
    segments
        .iter()
        .enumerate()
        .any(|(index, segment)| segment.starts_with('.') && !(index == 0 && *segment == ".well-known"))
}

fn kind(last: &str) -> PathKind<'_> {
    if last.is_empty() {
        return PathKind::Directory;
    }
    match last.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => PathKind::File(ext),
        _ => PathKind::Extensionless,
    }
}

#[cfg(test)]
mod tests {
    use openfirewall_config::values::UrlPath;

    use super::*;

    fn profile(spa: bool, prefixes: &[&str], query: Option<QueryPolicy>) -> StaticProfile {
        let options = StaticOptions {
            asset_prefixes: prefixes.iter().map(|p| UrlPath::parse(p).unwrap()).collect(),
            query,
            ..StaticOptions::default()
        };
        StaticProfile::new(&options, spa)
    }

    fn run(profile: &StaticProfile, method: &str, raw: &str) -> Result<Route<'static>, Reason> {
        let (path, query) = raw.split_once('?').map_or((raw, None), |(p, q)| (p, Some(q)));
        let path = NormalizedPath::parse(path).unwrap();
        profile.evaluate(&method.parse().unwrap(), &path, query)
    }

    #[test]
    fn static_table() {
        let site = profile(false, &["/"], None);
        let cases = [
            ("GET", "/", Ok(Route::DirectoryIndex)),
            ("GET", "/index.html", Ok(Route::StaticFile)),
            ("HEAD", "/assets/App.JS", Ok(Route::StaticFile)),
            ("GET", "/docs/", Ok(Route::DirectoryIndex)),
            ("GET", "/.well-known/security.txt", Ok(Route::StaticFile)),
            ("GET", "/about", Err(Reason::PathNotDeclared)),
            ("GET", "/backup.sql", Err(Reason::PathNotDeclared)),
            ("GET", "/.env", Err(Reason::PathNotDeclared)),
            ("GET", "/.git/config", Err(Reason::PathNotDeclared)),
            ("GET", "/a/.well-known/x.txt", Err(Reason::PathNotDeclared)),
            ("GET", "/.htaccess", Err(Reason::PathNotDeclared)),
            ("POST", "/index.html", Err(Reason::MethodNotAllowed)),
            ("GET", "/app.js?v=1", Err(Reason::ParamUnknown)),
            ("GET", "/app.js?", Ok(Route::StaticFile)),
        ];
        for (method, path, want) in cases {
            assert_eq!(run(&site, method, path), want, "{method} {path}");
        }
    }

    #[test]
    fn spa_table() {
        let site = profile(true, &["/assets/"], None);
        let cases = [
            ("GET", "/", Ok(Route::SpaRoute)),
            ("GET", "/users/42?tab=1", Ok(Route::SpaRoute)),
            ("GET", "/assets/app.js?v=3", Ok(Route::StaticFile)),
            ("GET", "/favicon.ico", Err(Reason::PathNotDeclared)),
            ("GET", "/assets/app.php", Err(Reason::PathNotDeclared)),
            ("DELETE", "/users/42", Err(Reason::MethodNotAllowed)),
        ];
        for (method, path, want) in cases {
            assert_eq!(run(&site, method, path), want, "{method} {path}");
        }
        let strict = profile(true, &["/"], Some(QueryPolicy::Reject));
        assert_eq!(run(&strict, "GET", "/x?y=1"), Err(Reason::ParamUnknown));
        assert_eq!(strict.describe().len(), 4);
    }
}
