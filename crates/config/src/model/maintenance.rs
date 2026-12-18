use ipnet::IpNet;
use schemars::JsonSchema;
use serde::Deserialize;

use crate::values::HumanDuration;

/// Maintenance mode: every request gets the `maintenance` response (default `503`) except
/// from `allow_ips`. Toggle it with a reload.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct Maintenance {
    /// Whether the site is in maintenance.
    pub enabled: bool,
    /// Clients that still reach the site (the team checking the deploy).
    #[schemars(with = "Vec<String>")]
    pub allow_ips: Vec<IpNet>,
    /// Sent as `Retry-After` (with a `503`).
    pub retry_after: Option<HumanDuration>,
}
