use std::fmt;
use std::sync::Arc;

/// Name of a configured site, cheap to clone.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SiteId(Arc<str>);

impl SiteId {
    /// Wraps a site name.
    #[must_use]
    pub fn new(name: &str) -> Self {
        Self(Arc::from(name))
    }

    /// The site name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SiteId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
