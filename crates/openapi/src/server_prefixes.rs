use std::path::Path;

use openfirewall_config::model::ServersMode;
use serde_norway::Value;

use crate::SpecError;

/// Path prefixes for the spec's paths (`""` = none), without a trailing `/`.
pub(crate) fn server_prefixes(
    root: &Value,
    mode: &ServersMode,
    file: &Path,
) -> Result<Vec<String>, SpecError> {
    match mode {
        ServersMode::Ignore => Ok(vec![String::new()]),
        ServersMode::Override(path) => Ok(vec![path.as_str().trim_end_matches('/').to_owned()]),
        ServersMode::Use => from_servers(root, file),
    }
}

/// OpenAPI 3.x §4.8.1: no `servers` means a single server at `/`.
fn from_servers(root: &Value, file: &Path) -> Result<Vec<String>, SpecError> {
    let Some(servers) = root.get("servers") else {
        return Ok(vec![String::new()]);
    };
    let Value::Sequence(servers) = servers else {
        return Err(SpecError::invalid(file, "/servers", "must be a list"));
    };
    let mut prefixes = Vec::new();
    for (index, server) in servers.iter().enumerate() {
        let location = format!("/servers/{index}");
        let url = server
            .get("url")
            .and_then(Value::as_str)
            .ok_or_else(|| SpecError::invalid(file, &location, "url must be a string"))?;
        let url = substitute(url, server.get("variables"))
            .ok_or_else(|| SpecError::invalid(file, &location, "url uses a variable without a default"))?;
        let prefix = url_path(&url).trim_end_matches('/').to_owned();
        if !prefix.is_empty() && !prefix.starts_with('/') {
            return Err(SpecError::invalid(
                file,
                &location,
                "relative server urls must start with `/`",
            ));
        }
        if !prefixes.contains(&prefix) {
            prefixes.push(prefix);
        }
    }
    if prefixes.is_empty() {
        prefixes.push(String::new());
    }
    Ok(prefixes)
}

/// Replaces `{name}` with the variable's `default`.
fn substitute(url: &str, variables: Option<&Value>) -> Option<String> {
    let mut out = String::with_capacity(url.len());
    let mut rest = url;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let (name, tail) = rest[start + 1..].split_once('}')?;
        let default = variables?.get(name)?.get("default")?.as_str()?;
        out.push_str(default);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// The path part of an absolute (`https://host/api`) or relative (`/api`) URL.
fn url_path(url: &str) -> &str {
    match url.split_once("://") {
        Some((_, after_scheme)) => after_scheme.find('/').map_or("", |slash| &after_scheme[slash..]),
        None => url,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openfirewall_config::values::UrlPath;

    fn prefixes(yaml: &str, mode: &ServersMode) -> Result<Vec<String>, SpecError> {
        let root: Value = serde_norway::from_str(yaml).unwrap();
        server_prefixes(&root, mode, Path::new("spec.yml"))
    }

    #[test]
    fn table() {
        let servers = r"
servers:
  - url: https://api.example.com/v1/
  - url: '{scheme}://example.com/{base}'
    variables: { scheme: { default: https }, base: { default: api/v1 } }
  - url: /internal
  - url: https://example.com
";
        assert_eq!(
            prefixes(servers, &ServersMode::Use).unwrap(),
            ["/v1", "/api/v1", "/internal", ""]
        );
        assert_eq!(prefixes(servers, &ServersMode::Ignore).unwrap(), [""]);
        let over = ServersMode::Override(UrlPath::parse("/api/").unwrap());
        assert_eq!(prefixes(servers, &over).unwrap(), ["/api"]);
        assert_eq!(prefixes("openapi: 3.1.0", &ServersMode::Use).unwrap(), [""]);
        assert!(prefixes("servers: [{ url: '/{x}' }]", &ServersMode::Use).is_err());
        assert!(prefixes("servers: [{ url: 'api' }]", &ServersMode::Use).is_err());
    }
}
