use std::collections::HashMap;
use std::collections::hash_map::Entry;

use openfirewall_config::values::{HostPattern, HostPatternKind};
use openfirewall_core::HostName;

use crate::PolicyError;

/// Maps a host to a site index. Exact hosts win over wildcards.
#[derive(Debug, Default)]
pub struct HostRouter {
    exact: HashMap<HostName, usize>,
    /// Keyed by the wildcard's parent (`*.example.com` → `example.com`).
    wildcard: HashMap<HostName, WildcardRoute>,
}

#[derive(Debug)]
struct WildcardRoute {
    site: usize,
    exclude: Vec<HostName>,
}

impl HostRouter {
    /// Adds every pattern of one site.
    ///
    /// # Errors
    /// Returns [`PolicyError::DuplicateHost`] if another site already claims a pattern.
    /// `site_names` gives names for the error message.
    pub fn add(
        &mut self,
        site: usize,
        patterns: &[HostPattern],
        site_names: &[&str],
    ) -> Result<(), PolicyError> {
        for pattern in patterns {
            let existing = match pattern.kind() {
                HostPatternKind::Exact(host) => match self.exact.entry(host.clone()) {
                    Entry::Occupied(entry) => Some(*entry.get()),
                    Entry::Vacant(entry) => {
                        entry.insert(site);
                        None
                    }
                },
                HostPatternKind::Wildcard(parent) => match self.wildcard.entry(parent.clone()) {
                    Entry::Occupied(entry) => Some(entry.get().site),
                    Entry::Vacant(entry) => {
                        entry.insert(WildcardRoute {
                            site,
                            exclude: pattern.exclude().to_vec(),
                        });
                        None
                    }
                },
            };
            if let Some(first) = existing {
                let name = |index: usize| site_names.get(index).copied().unwrap_or("?").to_owned();
                return Err(PolicyError::DuplicateHost {
                    host: pattern.to_string(),
                    first: name(first),
                    second: name(site),
                });
            }
        }
        Ok(())
    }

    /// The site serving `host`, if any.
    #[must_use]
    pub fn route(&self, host: &HostName) -> Option<usize> {
        if let Some(site) = self.exact.get(host) {
            return Some(*site);
        }
        let parent = HostName::parse(host.parent()?).ok()?;
        let route = self.wildcard.get(&parent)?;
        (!route.exclude.contains(host)).then_some(route.site)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pattern(text: &str, exclude: &[&str]) -> HostPattern {
        let exclude: Vec<String> = exclude.iter().map(|s| (*s).to_owned()).collect();
        HostPattern::parse(text, &exclude).unwrap()
    }

    fn router() -> HostRouter {
        let mut router = HostRouter::default();
        let names = ["api", "tenants", "apex"];
        router.add(0, &[pattern("api.example.com", &[])], &names).unwrap();
        router
            .add(1, &[pattern("*.example.com", &["www.example.com"])], &names)
            .unwrap();
        router.add(2, &[pattern("example.com", &[])], &names).unwrap();
        router
    }

    #[test]
    fn route_table() {
        let router = router();
        let cases = [
            ("api.example.com", Some(0)),
            ("API.example.com.", Some(0)),
            ("acme.example.com", Some(1)),
            ("www.example.com", None),
            ("example.com", Some(2)),
            ("a.b.example.com", None),
            ("example.org", None),
        ];
        for (host, want) in cases {
            assert_eq!(router.route(&HostName::parse(host).unwrap()), want, "{host}");
        }
    }

    #[test]
    fn duplicates_are_errors() {
        let mut router = router();
        let names = ["api", "tenants", "apex", "late"];
        let error = router
            .add(3, &[pattern("api.example.com", &[])], &names)
            .unwrap_err();
        assert_eq!(
            error,
            PolicyError::DuplicateHost {
                host: "api.example.com".into(),
                first: "api".into(),
                second: "late".into()
            }
        );
        assert!(router.add(3, &[pattern("*.example.com", &[])], &names).is_err());
    }
}
