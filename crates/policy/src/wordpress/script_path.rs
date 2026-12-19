use openfirewall_http::NormalizedPath;

/// The path as WordPress routes it, lowercase: it often runs where file names and REST
/// routes ignore case. `PATH_INFO` permalinks (`/index.php/wp-json/…`) are `/wp-json/…`.
pub(crate) fn wordpress_path(path: &NormalizedPath<'_>) -> String {
    let lower = path.decoded().to_ascii_lowercase();
    match lower.strip_prefix("/index.php/") {
        Some(rest) => format!("/{rest}"),
        None => lower,
    }
}

/// The PHP script a lowercase path runs: the path up to the end of its first segment
/// ending in `.php`. Apache and nginx's `fastcgi_split_path_info` hand the rest to the
/// script as `PATH_INFO`, so `/xmlrpc.php/x` runs `/xmlrpc.php`.
pub(crate) fn script_path(lower: &str) -> &str {
    let mut end = 0;
    for segment in lower.split('/') {
        end += segment.len();
        // The path is already lowercase.
        #[allow(clippy::case_sensitive_file_extension_comparisons)]
        if segment.ends_with(".php") {
            return &lower[..end];
        }
        end += 1;
    }
    lower
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_path_table() {
        for (path, script) in [
            ("/xmlrpc.php/x", "/xmlrpc.php"),
            ("/xmlrpc.php", "/xmlrpc.php"),
            ("/wp-admin/admin-ajax.php/a/b", "/wp-admin/admin-ajax.php"),
            ("/a.php.bak/x", "/a.php.bak/x"),
            ("/blog/post/", "/blog/post/"),
            ("/", "/"),
            ("", ""),
        ] {
            assert_eq!(script_path(path), script, "{path}");
        }
    }
}
