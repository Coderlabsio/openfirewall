use http::HeaderMap;
use http::header::{HeaderName, HeaderValue};
use openfirewall_config::model::{ResponseHeaders, SiteResponseHeaders};

/// Headers removed from and set on a site's responses.
#[derive(Debug, Clone, Default)]
pub struct ResponseHeaderRules {
    strip: Vec<HeaderName>,
    add: Vec<(HeaderName, HeaderValue)>,
}

impl ResponseHeaderRules {
    /// The global lists, plus a site's additions (a site value wins over a global one).
    #[must_use]
    pub fn new(global: &ResponseHeaders, site: &SiteResponseHeaders) -> Self {
        let strip = global
            .strip
            .iter()
            .chain(&site.strip)
            .filter_map(|name| HeaderName::from_bytes(name.as_bytes()).ok())
            .collect();
        let mut add: Vec<(HeaderName, HeaderValue)> = Vec::new();
        for (name, value) in global.add.iter().chain(&site.add) {
            let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) else {
                continue;
            };
            add.retain(|(existing, _)| *existing != name);
            add.push((name, value));
        }
        Self { strip, add }
    }

    /// Removes the stripped headers and sets the added ones.
    pub fn apply(&self, headers: &mut HeaderMap) {
        for name in &self.strip {
            headers.remove(name);
        }
        for (name, value) in &self.add {
            headers.insert(name.clone(), value.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_then_add() {
        let global = ResponseHeaders {
            strip: vec!["Server".into()],
            add: [("X-Frame-Options".to_owned(), "DENY".to_owned())].into(),
        };
        let site = SiteResponseHeaders {
            strip: vec!["X-Debug".into()],
            add: [("x-frame-options".to_owned(), "SAMEORIGIN".to_owned())].into(),
        };
        let rules = ResponseHeaderRules::new(&global, &site);
        let mut headers = HeaderMap::new();
        headers.insert("server", "nginx/1.27".parse().unwrap());
        headers.insert("x-debug", "1".parse().unwrap());
        headers.insert("x-frame-options", "ALLOWALL".parse().unwrap());
        rules.apply(&mut headers);
        assert_eq!(headers.len(), 1);
        assert_eq!(headers["x-frame-options"], "SAMEORIGIN");
    }
}
