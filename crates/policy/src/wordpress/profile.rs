use std::net::IpAddr;
use std::time::Duration;

use http::{HeaderMap, Method};
use ipnet::IpNet;
use openfirewall_config::model::{CmsAdmin, CmsRestApi};
use openfirewall_core::Reason;
use openfirewall_http::{NormalizedPath, cookie_pairs, parse_query};

use super::query_vars::{Spelling, has_var, single_var};
use super::{CmsArea, author_refused, script_path, wordpress_path};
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

/// Admin endpoints the public site itself calls.
const PUBLIC_ADMIN: [&str; 2] = ["/wp-admin/admin-ajax.php", "/wp-admin/admin-post.php"];

/// The one PHP file under wp-includes the editor loads directly.
const INCLUDES_PHP_ALLOWED: &str = "/wp-includes/js/tinymce/wp-tinymce.php";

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
    /// lowercase, and by the PHP script they run (`/xmlrpc.php/x` is `/xmlrpc.php`);
    /// parameters by the name PHP registers (`rest.route` is `rest_route`).
    pub(crate) fn classify(&self, path: &NormalizedPath<'_>, query: Option<&str>) -> Result<CmsArea, Reason> {
        let lower = wordpress_path(path);
        if let Some(query) = query {
            parse_query(query).map_err(|_| Reason::ParamUnknown)?;
        }
        let area = self.area(&lower, query)?;
        if author_refused(area, script_path(&lower)) && has_var(query, "author") {
            return Err(Reason::ParamUnknown);
        }
        Ok(area)
    }

    fn area(&self, lower: &str, query: Option<&str>) -> Result<CmsArea, Reason> {
        if let Some(route) = rest_route(lower, query)? {
            return self.rest_area(&route);
        }
        let script = script_path(lower);
        if DENIED_FILES.contains(&script) || refused_file(lower) {
            return Err(Reason::PathNotDeclared);
        }
        let admin = script == "/wp-login.php" || lower == "/wp-admin" || lower.starts_with("/wp-admin/");
        if admin && !PUBLIC_ADMIN.contains(&script) {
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
                let method = effective_method(head).map_err(|reason| (reason, None))?;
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
            "deny  *            /xmlrpc.php, wp-config, readme, PHP in uploads/wp-includes, author= outside admin/REST/comments  (cms wordpress)".to_owned(),
            format!("allow *            /wp-admin/**, /wp-login.php  from {admin}  (cms wordpress)"),
            format!(
                "allow *            /wp-json/{{{}}}/**, writes with an Authorization header or a wordpress_logged_in_* cookie (presence only; WordPress verifies them)  (cms wordpress)",
                self.namespaces.join(",")
            ),
            "allow *            everything else  (cms wordpress)".to_owned(),
        ]
    }
}

/// The REST route of a request: `/wp-json/<route>` or `?rest_route=<route>`, lowercase.
/// Both at once, or `rest_route` twice, is refused: which one WordPress reads depends on
/// the web server's rewrite rules.
fn rest_route(lower_path: &str, query: Option<&str>) -> Result<Option<String>, Reason> {
    let query_route = match single_var(query, "rest_route", Spelling::Exact)? {
        Some(route) => Some(String::from_utf8(route).map_err(|_| Reason::ParamUnknown)?),
        None => None,
    };
    let path_route = if lower_path == "/wp-json" {
        Some(String::new())
    } else {
        lower_path.strip_prefix("/wp-json/").map(ToOwned::to_owned)
    };
    match (path_route, query_route) {
        (Some(_), Some(_)) => Err(Reason::ParamUnknown),
        (path, query) => Ok(path.or(query.map(|route| route.to_ascii_lowercase()))),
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

/// The method WordPress will act on: `?_method=` (as PHP registers it, so `.method` too),
/// then `X-HTTP-Method-Override`, then the request's own. `_method` twice or as an array
/// is refused (php-src keeps the last copy, other readers the first).
fn effective_method(head: &RequestHead<'_>) -> Result<Option<Method>, Reason> {
    let from_query = single_var(head.uri.query(), "_method", Spelling::Php)?;
    let from_header = head
        .headers
        .get("x-http-method-override")
        .map(|value| value.as_bytes().to_vec());
    Ok(match from_query.or(from_header) {
        Some(name) => Method::from_bytes(&name.to_ascii_uppercase()).ok(),
        None => Some(head.method.clone()),
    })
}

/// An `Authorization` header (application passwords, JWT plugins) or a logged-in cookie.
/// Only their presence is checked: WordPress itself verifies them, so a forged one gets
/// past the firewall but not past WordPress.
fn has_credentials(headers: &HeaderMap) -> bool {
    headers.contains_key(http::header::AUTHORIZATION)
        || cookie_pairs(headers).is_some_and(|pairs| {
            pairs
                .iter()
                .any(|(name, _)| name.starts_with("wordpress_logged_in_"))
        })
}
