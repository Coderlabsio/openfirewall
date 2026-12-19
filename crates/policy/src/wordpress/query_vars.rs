use openfirewall_core::Reason;
use openfirewall_http::php_query_vars;

/// How a query variable may be spelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Spelling {
    /// Any key PHP registers under the name (`.method` for `_method`).
    Php,
    /// Only the name itself: another key PHP registers under it (`rest.route`) is
    /// refused, as no client of WordPress sends one.
    Exact,
}

/// The value of a query variable WordPress reads once, as PHP registers it: `rest.route`
/// and `rest route` are `rest_route`. Sent twice, or as an array, it is refused: which
/// copy wins depends on PHP and the web server, and an array is not a route.
pub(crate) fn single_var(
    query: Option<&str>,
    name: &str,
    spelling: Spelling,
) -> Result<Option<Vec<u8>>, Reason> {
    let mut found = None;
    for (key, var, value) in php_query_vars(query.unwrap_or_default().as_bytes()) {
        if var.name != name.as_bytes() {
            continue;
        }
        let misspelled = spelling == Spelling::Exact && key != name.as_bytes();
        if misspelled || var.array || found.replace(value).is_some() {
            return Err(Reason::ParamUnknown);
        }
    }
    Ok(found)
}

/// Whether PHP registers `name` from the query, in any form (`author[]`, `+author`).
pub(crate) fn has_var(query: Option<&str>, name: &str) -> bool {
    php_query_vars(query.unwrap_or_default().as_bytes()).any(|(_, var, _)| var.name == name.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_vars_table() {
        let method = |query| single_var(Some(query), "_method", Spelling::Php);
        assert_eq!(method(".method=PUT"), Ok(Some(b"PUT".to_vec())));
        assert_eq!(method("%20_method=PUT&x=1"), Ok(Some(b"PUT".to_vec())));
        assert_eq!(method("x=1"), Ok(None));
        assert_eq!(method("_method=GET&_method=PUT"), Err(Reason::ParamUnknown));
        let route = |query| single_var(Some(query), "rest_route", Spelling::Exact);
        assert_eq!(route("rest_route=/a"), Ok(Some(b"/a".to_vec())));
        for bad in [
            "rest.route=/a",
            "rest_route[]=/a",
            "rest_route=/a&rest_route=/b",
            "rest_route%00x=/a",
        ] {
            assert_eq!(route(bad), Err(Reason::ParamUnknown), "{bad}");
        }
        assert!(has_var(Some("author[]=1"), "author"));
        assert!(has_var(Some("+author=1"), "author"));
        assert!(!has_var(Some("authors=1"), "author"));
    }
}
