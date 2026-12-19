/// Body fields WordPress reads from `$_POST` too: `rest_route` routes a form post to the
/// REST API past the namespace check, and `author` enumerates users.
const ROUTE: [&str; 1] = ["rest_route"];
const ROUTE_METHOD: [&str; 2] = ["rest_route", "_method"];
const ROUTE_AUTHOR: [&str; 2] = ["rest_route", "author"];
const ROUTE_METHOD_AUTHOR: [&str; 3] = ["rest_route", "_method", "author"];

/// The fields a WordPress site refuses in bodies: `_method` too when a preset refuses
/// method overrides, `author` where [`author_refused`](super::author_refused).
pub(crate) fn forbidden_fields(method_override: bool, author_refused: bool) -> &'static [&'static str] {
    match (method_override, author_refused) {
        (false, false) => &ROUTE,
        (true, false) => &ROUTE_METHOD,
        (false, true) => &ROUTE_AUTHOR,
        (true, true) => &ROUTE_METHOD_AUTHOR,
    }
}

#[cfg(test)]
mod tests {
    use openfirewall_http::PHP_NAME_CAP;

    use super::*;

    /// PHP never registers a name with ` `, `.` or `[`: such a forbidden name could never
    /// match, and one longer than the scanner keeps would pass as overlong.
    #[test]
    fn forbidden_names_are_php_names() {
        let lists = [&ROUTE[..], &ROUTE_METHOD, &ROUTE_AUTHOR, &ROUTE_METHOD_AUTHOR];
        let presets = crate::presets::METHOD_OVERRIDE_PARAMS;
        for name in lists.iter().flat_map(|list| list.iter()).chain(presets.iter()) {
            assert!(!name.contains([' ', '.', '[']), "{name}");
            assert!(!name.is_empty() && name.len() < PHP_NAME_CAP, "{name}");
        }
        assert_eq!(forbidden_fields(true, true), ROUTE_METHOD_AUTHOR);
    }
}
