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
