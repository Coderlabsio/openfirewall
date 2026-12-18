use openfirewall_core::Reason;
use openfirewall_http::QueryPair;
use serde_json::{Map, Value as Json};

use crate::param_decode::split_value;
use crate::{Parameter, Shape, Style};

/// Reads a query parameter from the pairs, marking the pairs it takes.
///
/// # Errors
/// `param_invalid` when a parameter that is not an array is sent twice, or a JSON value
/// does not parse.
pub(crate) fn query_value(
    parameter: &Parameter,
    shape: &Shape,
    pairs: &[QueryPair<'_>],
    claimed: &mut [bool],
) -> Result<Option<Json>, Reason> {
    if parameter.style == Style::DeepObject {
        return Ok(deep_object(parameter, shape, pairs, claimed));
    }
    if parameter.style == Style::Form && parameter.explode && shape.is_object() && !parameter.json {
        return Ok(exploded_object(shape, pairs, claimed));
    }
    let mut values = Vec::new();
    for (pair, claim) in pairs.iter().zip(claimed.iter_mut()) {
        if pair.key == parameter.name {
            *claim = true;
            values.push(pair.value.as_str());
        }
    }
    let Some(first) = values.first() else {
        return Ok(None);
    };
    if parameter.json {
        if values.len() > 1 {
            return Err(Reason::ParamInvalid);
        }
        return serde_json::from_str(first)
            .map(Some)
            .map_err(|_| Reason::ParamInvalid);
    }
    if parameter.style == Style::Form && parameter.explode && shape.is_array() {
        return Ok(Some(Json::Array(
            values.iter().map(|v| shape.item().coerce(v)).collect(),
        )));
    }
    // RFC 3986 says nothing about repeated keys and frameworks disagree on which one
    // wins (parameter pollution), so a non-array parameter may appear once.
    if values.len() > 1 {
        return Err(Reason::ParamInvalid);
    }
    let separator = match parameter.style {
        Style::SpaceDelimited => ' ',
        Style::PipeDelimited => '|',
        _ => ',',
    };
    Ok(Some(split_value(shape, first, separator, false)))
}

/// `name[key]=value` pairs.
fn deep_object(
    parameter: &Parameter,
    shape: &Shape,
    pairs: &[QueryPair<'_>],
    claimed: &mut [bool],
) -> Option<Json> {
    let mut object = Map::new();
    for (pair, claim) in pairs.iter().zip(claimed.iter_mut()) {
        let key = pair
            .key
            .strip_prefix(parameter.name.as_str())
            .and_then(|rest| rest.strip_prefix('['))
            .and_then(|rest| rest.strip_suffix(']'));
        if let Some(key) = key.filter(|key| !key.contains(['[', ']'])) {
            *claim = true;
            object.insert(key.to_owned(), shape.property(key).coerce(&pair.value));
        }
    }
    (!object.is_empty()).then_some(Json::Object(object))
}

/// Each property is its own key (`?name=a&age=3`); with additional properties allowed, the
/// object takes every key nothing else took.
fn exploded_object(shape: &Shape, pairs: &[QueryPair<'_>], claimed: &mut [bool]) -> Option<Json> {
    let mut object = Map::new();
    for (pair, claim) in pairs.iter().zip(claimed.iter_mut()) {
        let declared = shape.properties.contains_key(&pair.key);
        if declared || (shape.additional && !*claim) {
            *claim = true;
            object.insert(pair.key.clone(), shape.property(&pair.key).coerce(&pair.value));
        }
    }
    (!object.is_empty()).then_some(Json::Object(object))
}
