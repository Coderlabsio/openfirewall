use std::collections::HashMap;
use std::path::Path;

use serde_norway::Value;

use crate::SpecError;
use crate::json_pointer::key_text;

/// What proves a security scheme is present in a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// A header, by lower-case name (`apiKey` in header).
    Header(String),
    /// `Authorization: <scheme> <value>`, scheme lower-case (`http`, `oauth2`,
    /// `openIdConnect`).
    Authorization(String),
    /// A query key (`apiKey` in query).
    Query(String),
    /// A cookie (`apiKey` in cookie).
    Cookie(String),
    /// A scheme OpenFirewall cannot see (`mutualTLS`): counts as present.
    Unchecked,
}

/// An operation's security: any one alternative, all credentials of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Security {
    /// Alternatives (OR) of credentials (AND). Empty: nothing required.
    pub alternatives: Vec<Vec<Credential>>,
}

/// Reads `components.securitySchemes` of the root document.
pub(crate) fn security_schemes(root: &Value, file: &Path) -> Result<HashMap<String, Credential>, SpecError> {
    let Some(Value::Mapping(schemes)) = root.get("components").and_then(|c| c.get("securitySchemes")) else {
        return Ok(HashMap::new());
    };
    let mut out = HashMap::new();
    for (name, scheme) in schemes {
        let name = key_text(name).unwrap_or_default();
        let invalid =
            |problem: &str| SpecError::invalid(file, &format!("/components/securitySchemes/{name}"), problem);
        if scheme.get("$ref").is_some() {
            return Err(invalid("security schemes given by $ref are not supported"));
        }
        let text = |key: &str| scheme.get(key).and_then(Value::as_str);
        let credential = match text("type") {
            Some("apiKey") => {
                let key = text("name").ok_or_else(|| invalid("apiKey needs a `name`"))?;
                match text("in") {
                    Some("header") => Credential::Header(key.to_ascii_lowercase()),
                    Some("query") => Credential::Query(key.to_owned()),
                    Some("cookie") => Credential::Cookie(key.to_owned()),
                    _ => return Err(invalid("apiKey `in` must be header, query or cookie")),
                }
            }
            Some("http") => {
                let kind = text("scheme").ok_or_else(|| invalid("http needs a `scheme`"))?;
                Credential::Authorization(kind.to_ascii_lowercase())
            }
            Some("oauth2" | "openIdConnect") => Credential::Authorization("bearer".to_owned()),
            Some("mutualTLS") => Credential::Unchecked,
            _ => return Err(invalid("unknown security scheme type")),
        };
        out.insert(name, credential);
    }
    Ok(out)
}

/// Reads a `security` array (root or operation).
pub(crate) fn parse_security(
    value: &Value,
    schemes: &HashMap<String, Credential>,
    file: &Path,
    pointer: &str,
) -> Result<Security, SpecError> {
    let invalid = |problem: String| SpecError::invalid(file, pointer, problem);
    let Value::Sequence(requirements) = value else {
        return Err(invalid("security must be an array".to_owned()));
    };
    let mut alternatives = Vec::new();
    for requirement in requirements {
        let Value::Mapping(names) = requirement else {
            return Err(invalid("a security requirement must be a mapping".to_owned()));
        };
        let mut credentials = Vec::new();
        for (name, _) in names {
            let name = key_text(name).unwrap_or_default();
            let credential = schemes
                .get(&name)
                .ok_or_else(|| invalid(format!("unknown security scheme {name:?}")))?;
            credentials.push(credential.clone());
        }
        alternatives.push(credentials);
    }
    Ok(Security { alternatives })
}
