use super::CmsArea;

/// Public scripts whose forms send `author` (the comment form, admin-ajax and admin-post
/// handlers). Everywhere else on the public side `author` lists a user's posts by id,
/// the usual way to enumerate user names; wp-signup.php and wp-activate.php load the
/// front controller and are refused too.
const AUTHOR_SCRIPTS: [&str; 3] = [
    "/wp-comments-post.php",
    "/wp-admin/admin-ajax.php",
    "/wp-admin/admin-post.php",
];

/// Whether `author` is refused for a request to `script` (see
/// [`script_path`](super::script_path)) in `area`. The admin and the REST API need it
/// (`edit.php?author=1`, `/wp/v2/posts?author=1`).
pub(crate) fn author_refused(area: CmsArea, script: &str) -> bool {
    area == CmsArea::Page && !AUTHOR_SCRIPTS.contains(&script)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn author_table() {
        assert!(author_refused(CmsArea::Page, "/"));
        assert!(author_refused(CmsArea::Page, "/index.php"));
        assert!(author_refused(CmsArea::Page, "/wp-signup.php"));
        assert!(!author_refused(CmsArea::Page, "/wp-comments-post.php"));
        assert!(!author_refused(CmsArea::Admin, "/wp-admin/edit.php"));
        assert!(!author_refused(
            CmsArea::Rest { users: false },
            "/wp-json/wp/v2/posts"
        ));
    }
}
