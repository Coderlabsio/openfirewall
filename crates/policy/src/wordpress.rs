use std::net::IpAddr;
use std::time::Duration;

use http::{HeaderMap, Method};
use ipnet::IpNet;
use openfirewall_config::model::{CmsAdmin, CmsRestApi};
use openfirewall_core::Reason;
use openfirewall_http::{NormalizedPath, cookie_pairs, parse_query};

use crate::{RateLimiter, RequestHead};

/// Files WordPress ships that a visitor never needs (lowercase).
const DENIED_FILES: [&str; 7] = [
    "/xmlrpc.php",
    "/wp-config.php",
    "/wp-config-sample.php",
    "/wp-trackback.php",
    "/wp-links-opml.php",
    "/readme.html",
    "/license.txt",
];

/// Body fields refused in forms: WordPress reads `rest_route` from `$_POST` too, which
/// would route a form post to the REST API past the namespace check.
pub(crate) const FORBIDDEN_FIELDS: [&str; 1] = ["rest_route"];
/// The same, for a site whose presets also refuse `_method`.
pub(crate) const FORBIDDEN_FIELDS_WITH_OVERRIDE: [&str; 2] = ["rest_route", "_method"];

/// Admin endpoints the public site itself calls.
const PUBLIC_ADMIN: [&str; 2] = ["/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php"];

/// The one PHP file under wp-includes the editor loads directly.
const INCLUDES_PHP_ALLOWED: &str = "/wp-includes/js/tinymce/wp-tinymce.php";

/// Which part of WordPress a request reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmsArea {
    /// A page, post, asset or public endpoint.
    Page,
    /// `/wp-admin/` or `/wp-login.php`.
    Admin,
    /// The REST API. `users`: the user list, which always needs credentials.
    Rest {
        /// The route is under `wp/v2/users`.
        users: bool,
    },
}

impl CmsArea {
    /// A short name for logs.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Page => "page",
            Self::Admin => "admin",
            Self::Rest { .. } => "rest",
        }
    }
}

/// The `cms: wordpress` checks.
#[derive(Debug)]
pub(crate) struct WordpressProfile {
    admin_ips: Vec<IpNet>,
    admin_limiter: Option<RateLimiter>,
    namespaces: Vec<String>,
    anonymous: Vec<Method>,
}

impl WordpressProfile {
    pub(crate) fn new(admin: &CmsAdmin, rest: &CmsRestApi) -> Self {
        Self {
            admin_ips: admin.allow_ips.clone(),
            admin_limiter: admin.rate_limit.as_ref().map(RateLimiter::new),
            namespaces: rest.allowed_namespaces.clone(),
            anonymous: rest
                .anonymous_methods
                .iter()
                .filter_map(|m| Method::from_bytes(m.as_str().as_bytes()).ok())
                .collect(),
        }
    }

    /// Sorts a request into an area, or refuses what no visitor needs. Paths compare in
    /// lowercase: WordPress often runs where file names and REST routes ignore case.
    pub(crate) fn classify(&self, path: &NormalizedPath<'_>, query: Option<&str>) -> Result<CmsArea, Reason> {
        let lower = path.decoded().to_ascii_lowercase();
        // PATH_INFO permalinks: `/index.php/wp-json/…` is `/wp-json/…` to WordPress.
        let lower = match lower.strip_prefix("/index.php/") {
            Some(rest) => format!("/{rest}"),
            None => lower,
        };
        let pairs = match query {
            Some(query) => parse_query(query).map_err(|_| Reason::ParamUnknown)?,
            None => Vec::new(),
        };
        if pairs.iter().any(|pair| pair.key == "author") {
            return Err(Reason::ParamUnknown);
        }
        let rest_route = rest_route(&lower, &pairs)?;
        if let Some(route) = rest_route {
            return self.rest_area(&route);
        }
        if DENIED_FILES.contains(&lower.as_str()) || refused_file(&lower) {
            return Err(Reason::PathNotDeclared);
        }
        let admin = lower == "/wp-login.php" || lower == "/wp-admin" || lower.starts_with("/wp-admin/");
        if admin && !PUBLIC_ADMIN.contains(&lower.as_str()) {
            return Ok(CmsArea::Admin);
        }
        Ok(CmsArea::Page)
    }

    fn rest_area(&self, route: &str) -> Result<CmsArea, Reason> {
        let mut parts = route.trim_start_matches('/').split('/');
        let namespace = match (parts.next(), parts.next()) {
            (Some(vendor), Some(version)) if !vendor.is_empty() && !version.is_empty() => {
                format!("{vendor}/{version}")
            }
            // The index lists every route of every plugin.
            _ => return Err(Reason::PathNotDeclared),
        };
        if !self.namespaces.contains(&namespace) {
            return Err(Reason::PathNotDeclared);
        }
        Ok(CmsArea::Rest {
            users: namespace == "wp/v2" && parts.next() == Some("users"),
        })
    }

    /// The checks that need the client: admin address and rate limit, REST credentials.
    pub(crate) fn check(
        &self,
        area: CmsArea,
        head: &RequestHead<'_>,
        client: IpAddr,
    ) -> Result<(), (Reason, Option<Duration>)> {
        match area {
            CmsArea::Page => Ok(()),
            CmsArea::Admin => {
                if !self.admin_ips.is_empty() && !self.admin_ips.iter().any(|net| net.contains(&client)) {
                    return Err((Reason::IpDenied, None));
                }
                match &self.admin_limiter {
                    Some(limiter) => limiter
                        .check(client, head.headers, head.now)
                        .map_err(|wait| (Reason::RateLimited, Some(wait))),
                    None => Ok(()),
                }
            }
            CmsArea::Rest { users } => {
                let method = effective_method(head);
                let anonymous_ok = !users && method.as_ref().is_some_and(|m| self.anonymous.contains(m));
                if anonymous_ok || has_credentials(head.headers) {
                    Ok(())
                } else {
                    Err((Reason::SecurityMissing, None))
                }
            }
        }
    }

    pub(crate) fn describe(&self) -> Vec<String> {
        let admin = if self.admin_ips.is_empty() {
            "anyone".to_owned()
        } else {
            self.admin_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        };
        vec![
            "deny  *            /xmlrpc.php, wp-config, readme, PHP in uploads/wp-includes, ?author=  (cms wordpress)".to_owned(),
            format!("allow *            /wp-admin/**, /wp-login.php  from {admin}  (cms wordpress)"),
            format!("allow *            /wp-json/{{{}}}/**  (cms wordpress)", self.namespaces.join(",")),
            "allow *            everything else  (cms wordpress)".to_owned(),
        ]
    }
}

/// The REST route of a request: `/wp-json/<route>` or `?rest_route=<route>`, lowercase.
/// Both at once, or `rest_route` twice, is refused: which one WordPress reads depends on
/// the web server's rewrite rules.
fn rest_route(
    lower_path: &str,
    pairs: &[openfirewall_http::QueryPair<'_>],
) -> Result<Option<String>, Reason> {
    let mut from_query = pairs.iter().filter(|pair| pair.key == "rest_route");
    let query_route = from_query.next().map(|pair| pair.value.to_ascii_lowercase());
    if from_query.next().is_some() {
        return Err(Reason::ParamUnknown);
    }
    let path_route = if lower_path == "/wp-json" {
        Some(String::new())
    } else {
        lower_path.strip_prefix("/wp-json/").map(ToOwned::to_owned)
    };
    match (path_route, query_route) {
        (Some(_), Some(_)) => Err(Reason::ParamUnknown),
        (path, query) => Ok(path.or(query)),
    }
}

/// Dotfiles, and PHP files where WordPress never runs them directly.
fn refused_file(lower: &str) -> bool {
    let dotfile = lower
        .split('/')
        .any(|segment| segment.starts_with('.') && segment != ".well-known");
    let php = [".php", ".phtml", ".phar"].iter().any(|ext| lower.contains(ext));
    dotfile
        || (php && lower.starts_with("/wp-content/uploads/"))
        || (php && lower.starts_with("/wp-includes/") && lower != INCLUDES_PHP_ALLOWED)
}

/// The method WordPress will act on: `?_method=` or `X-HTTP-Method-Override` win.
fn effective_method(head: &RequestHead<'_>) -> Option<Method> {
    let from_query = head.uri.query().and_then(|query| {
        parse_query(query)
            .ok()?
            .into_iter()
            .find(|pair| pair.key == "_method")
            .map(|pair| pair.value)
    });
    let from_header = head
        .headers
        .get("x-http-method-override")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    match from_query.or(from_header) {
        Some(name) => Method::from_bytes(name.to_ascii_uppercase().as_bytes()).ok(),
        None => Some(head.method.clone()),
    }
}

/// An `Authorization` header (application passwords, JWT plugins) or a logged-in cookie.
fn has_credentials(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::AUTHORIZATION)
        || cookie_pairs(headers).is_some_and(|pairs| {
            pairs
                .iter()
                .any(|(name, _)| name.starts_with("wordpress_logged_in_"))
        })
}
