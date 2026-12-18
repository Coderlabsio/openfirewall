use ipnet::IpNet;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::{MethodName, UrlPath};

/// A gate, checked before anything else on the site, in every mode: a request it refuses
/// is denied (`gate_denied`) even in `monitor`.
///
/// Exactly one of: `action: deny` refuses the requests `match` selects; `require_header`
/// refuses those among them that lack the header value; `require_client_cert` refuses those
/// that came without a verified client certificate (listener `tls.client_auth`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PreRule {
    /// Unique name within the site, used in logs.
    pub name: String,
    /// Which requests the gate applies to. Empty: every request.
    #[serde(rename = "match", default)]
    pub matcher: GateMatch,
    /// `deny`: refuse what `match` selects.
    #[serde(default)]
    pub action: Option<GateAction>,
    /// Refuse what `match` selects unless this header carries this value.
    #[serde(default)]
    pub require_header: Option<HeaderGate>,
    /// Remove the `require_header` header before forwarding, so the secret never reaches
    /// the upstream.
    #[serde(default)]
    pub strip_after_check: bool,
    /// Refuse what `match` selects unless the connection presented a client certificate the
    /// listener's `client_auth.ca_file` verified.
    #[serde(default)]
    pub require_client_cert: bool,
}

/// Conditions of a gate; all given conditions must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GateMatch {
    /// The decoded request path, exactly.
    #[serde(default)]
    pub path: Option<UrlPath>,
    /// A prefix of the decoded request path.
    #[serde(default)]
    pub path_prefix: Option<UrlPath>,
    /// Methods. Empty means every method.
    #[serde(default)]
    pub methods: Vec<MethodName>,
    /// The client address is in one of these ranges.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub client_ip_in: Vec<IpNet>,
    /// The client address is in none of these ranges.
    #[serde(default)]
    #[schemars(with = "Vec<String>")]
    pub client_ip_not_in: Vec<IpNet>,
}

impl GateMatch {
    /// Whether the gate applies to every path and method.
    #[must_use]
    pub fn covers_every_path(&self) -> bool {
        self.path.is_none() && self.path_prefix.is_none() && self.methods.is_empty()
    }
}

/// What a gate does to the requests it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GateAction {
    /// Refuse them.
    Deny,
}

/// A header that must carry a value. Use `${FILE:path}` to keep the value out of YAML.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HeaderGate {
    /// Header name.
    pub name: String,
    /// The exact value, compared in constant time.
    pub equals: String,
}
