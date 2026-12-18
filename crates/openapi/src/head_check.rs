use http::HeaderMap;
use http::header::AUTHORIZATION;
use openfirewall_config::model::{ApiValidation, SecurityCheck, UnknownQueryParams};
use openfirewall_core::Reason;
use openfirewall_http::{QueryPair, cookie_pairs, parse_query};
use serde_json::Value as Json;

use crate::param_decode::{decode_text, split_value};
use crate::query_params::query_value;
use crate::{Credential, Location, Operation, Parameter, Shape};

/// The parts of a request head an operation checks.
#[derive(Debug, Clone, Copy)]
pub struct HeadInput<'a> {
    /// Decoded path segments.
    pub segments: &'a [&'a str],
    /// The raw query string, if any.
    pub query: Option<&'a str>,
    /// Request headers.
    pub headers: &'a HeaderMap,
}

/// How strictly a site checks its operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct HeadOptions {
    /// Which parameters are validated against their schemas.
    pub validation: ApiValidation,
    /// What to do with undeclared query parameters.
    pub unknown_query: UnknownQueryParams,
    /// Whether declared security must be present.
    pub security: SecurityCheck,
}

impl Operation {
    /// Checks parameters (PLAN §9 step 8) and declared security (step 10).
    ///
    /// Returns the query string to forward instead of the original when undeclared
    /// parameters were stripped.
    ///
    /// # Errors
    /// Returns `param_invalid`, `param_unknown` or `security_missing`.
    pub fn check_head(&self, input: &HeadInput<'_>, options: &HeadOptions) -> Result<Option<String>, Reason> {
        let pairs = parse_query(input.query.unwrap_or_default()).map_err(|_| Reason::ParamInvalid)?;
        let mut claimed = vec![false; pairs.len()];
        let captures = self.path.captures(input.segments);
        let cookies = cookie_pairs(input.headers).ok_or(Reason::ParamInvalid)?;
        let validation = &options.validation;
        // Exploded form objects with additional properties take every key nobody else
        // took, so they read the query last.
        let greedy = |p: &&Parameter| {
            p.location == Location::Query
                && p.style == crate::Style::Form
                && p.explode
                && shape_of(p).is_object()
        };
        let params = &self.details.parameters;
        let ordered = params
            .iter()
            .filter(|p| !greedy(p))
            .chain(params.iter().filter(greedy));
        for parameter in ordered {
            let value = match parameter.location {
                Location::Path => {
                    let text = captures
                        .iter()
                        .find(|(name, _)| *name == parameter.name)
                        .map(|(_, v)| *v);
                    text.map(|text| decode(parameter, text)).transpose()?
                }
                Location::Query => query_value(parameter, &shape_of(parameter), &pairs, &mut claimed)?,
                Location::Header => header_value(parameter, input.headers)?,
                Location::Cookie => cookie_value(parameter, &cookies)?,
            };
            let enabled = match parameter.location {
                Location::Path => validation.path_params,
                Location::Query => validation.query_params,
                Location::Header => validation.headers,
                Location::Cookie => validation.cookies,
            };
            check_value(parameter, value.as_ref(), enabled)?;
        }
        if options.security == SecurityCheck::Presence {
            self.check_security(input.headers, &pairs, &cookies, &mut claimed)?;
        } else {
            claim_api_keys(self, &pairs, &mut claimed);
        }
        unknown_query(&pairs, &claimed, options.unknown_query)
    }

    fn check_security(
        &self,
        headers: &HeaderMap,
        pairs: &[QueryPair<'_>],
        cookies: &[(&str, &str)],
        claimed: &mut [bool],
    ) -> Result<(), Reason> {
        claim_api_keys(self, pairs, claimed);
        let alternatives = &self.details.security.alternatives;
        let present = |credential: &Credential| match credential {
            Credential::Header(name) => headers.get(name).is_some_and(|v| !v.is_empty()),
            Credential::Authorization(scheme) => headers.get_all(AUTHORIZATION).iter().any(|value| {
                let text = value.to_str().unwrap_or_default();
                text.split_once(' ').is_some_and(|(given, token)| {
                    given.eq_ignore_ascii_case(scheme) && !token.trim().is_empty()
                })
            }),
            Credential::Query(name) => pairs.iter().any(|p| p.key == *name && !p.value.is_empty()),
            Credential::Cookie(name) => cookies.iter().any(|(n, v)| n == name && !v.is_empty()),
            Credential::Unchecked => true,
        };
        if alternatives.is_empty() || alternatives.iter().any(|all| all.iter().all(present)) {
            Ok(())
        } else {
            Err(Reason::SecurityMissing)
        }
    }
}

/// API keys sent in the query are declared parameters too.
fn claim_api_keys(operation: &Operation, pairs: &[QueryPair<'_>], claimed: &mut [bool]) {
    for credential in operation.details.security.alternatives.iter().flatten() {
        if let Credential::Query(name) = credential {
            for (pair, claim) in pairs.iter().zip(claimed.iter_mut()) {
                *claim |= pair.key == *name;
            }
        }
    }
}

fn shape_of(parameter: &Parameter) -> Shape {
    parameter
        .schema
        .as_ref()
        .map_or_else(Shape::default, |s| s.shape().clone())
}

fn decode(parameter: &Parameter, text: &str) -> Result<Json, Reason> {
    decode_text(parameter, &shape_of(parameter), text).ok_or(Reason::ParamInvalid)
}

fn check_value(parameter: &Parameter, value: Option<&Json>, validate: bool) -> Result<(), Reason> {
    let Some(value) = value else {
        return if parameter.required {
            Err(Reason::ParamInvalid)
        } else {
            Ok(())
        };
    };
    match &parameter.schema {
        Some(schema) if validate && !schema.is_valid(value) => Err(Reason::ParamInvalid),
        _ => Ok(()),
    }
}

/// A header parameter; repeated lines are one comma-separated list (RFC 9110 §5.3).
fn header_value(parameter: &Parameter, headers: &HeaderMap) -> Result<Option<Json>, Reason> {
    let mut lines = Vec::new();
    for value in headers.get_all(parameter.name.as_str()) {
        lines.push(value.to_str().map_err(|_| Reason::ParamInvalid)?);
    }
    if lines.is_empty() {
        return Ok(None);
    }
    if lines.len() > 1 && !shape_of(parameter).is_array() {
        return Err(Reason::ParamInvalid);
    }
    decode(parameter, &lines.join(",")).map(Some)
}

/// A cookie parameter. A cookie sent twice is refused (cookie tossing).
fn cookie_value(parameter: &Parameter, cookies: &[(&str, &str)]) -> Result<Option<Json>, Reason> {
    let mut found = cookies.iter().filter(|(name, _)| *name == parameter.name);
    let Some((_, text)) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(Reason::ParamInvalid);
    }
    if parameter.json {
        return serde_json::from_str(text)
            .map(Some)
            .map_err(|_| Reason::ParamInvalid);
    }
    Ok(Some(split_value(&shape_of(parameter), text, ',', false)))
}

fn unknown_query(
    pairs: &[QueryPair<'_>],
    claimed: &[bool],
    policy: UnknownQueryParams,
) -> Result<Option<String>, Reason> {
    if claimed.iter().all(|c| *c) {
        return Ok(None);
    }
    match policy {
        UnknownQueryParams::Allow => Ok(None),
        UnknownQueryParams::Reject => Err(Reason::ParamUnknown),
        UnknownQueryParams::Strip => {
            let kept: Vec<&str> = pairs
                .iter()
                .zip(claimed)
                .filter(|(_, claim)| **claim)
                .map(|(pair, _)| pair.raw)
                .collect();
            Ok(Some(kept.join("&")))
        }
    }
}
