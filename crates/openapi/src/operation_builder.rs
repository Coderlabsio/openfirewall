use std::collections::HashMap;
use std::sync::Arc;

use http::Method;
use openfirewall_config::model::{Buffer, OperationExtension};
use serde_norway::Value;

use crate::documents::{Documents, Located};
use crate::schema_bundle::Dialect;
use crate::security::parse_security;
use crate::{Credential, OperationDetails, Parameter, RequestBody, Security, SpecError};

/// Path item fields that are operations, in OpenAPI 3.0/3.1.
const METHODS: [(&str, Method); 8] = [
    ("get", Method::GET),
    ("put", Method::PUT),
    ("post", Method::POST),
    ("delete", Method::DELETE),
    ("options", Method::OPTIONS),
    ("head", Method::HEAD),
    ("patch", Method::PATCH),
    ("trace", Method::TRACE),
];

/// Document-wide settings operations inherit.
pub(crate) struct SpecContext {
    pub(crate) dialect: Dialect,
    pub(crate) schemes: HashMap<String, Credential>,
    pub(crate) security: Security,
}

/// A method of a path item with its `operationId` and details.
pub(crate) type BuiltOperation = (Method, Option<String>, Arc<OperationDetails>);

/// The operations of a resolved path item.
pub(crate) fn operations_of(
    documents: &mut Documents<'_>,
    item: &Located,
    ctx: &SpecContext,
) -> Result<Vec<BuiltOperation>, SpecError> {
    let invalid = |problem: &str| SpecError::invalid(&item.file, &item.pointer, problem);
    let Some(Value::Mapping(fields)) = item.value().cloned() else {
        return Err(invalid("path item must be a mapping"));
    };
    let shared = parameters(documents, &child(item, "parameters"), ctx.dialect)?;
    let path_extension = extension(&child(item, "x-openfirewall"))?;
    let mut operations = Vec::new();
    for (name, method) in METHODS {
        let Some(operation) = fields.get(name) else {
            continue;
        };
        if !operation.is_mapping() {
            return Err(invalid("operation must be a mapping"));
        }
        let operation_id = match operation.get("operationId") {
            None => None,
            Some(Value::String(id)) => Some(id.clone()),
            Some(_) => return Err(invalid("operationId must be a string")),
        };
        let at = child(item, name);
        let details = details(documents, &at, &shared, &path_extension, ctx)?;
        operations.push((method, operation_id, Arc::new(details)));
    }
    Ok(operations)
}

fn details(
    documents: &mut Documents<'_>,
    at: &Located,
    shared: &[Parameter],
    path_extension: &OperationExtension,
    ctx: &SpecContext,
) -> Result<OperationDetails, SpecError> {
    let own = parameters(documents, &child(at, "parameters"), ctx.dialect)?;
    let mut merged: Vec<Parameter> = shared
        .iter()
        .filter(|p| !own.iter().any(|o| o.name == p.name && o.location == p.location))
        .cloned()
        .collect();
    merged.extend(own);
    let body_at = child(at, "requestBody");
    let body = match body_at.value() {
        Some(_) => {
            let resolved = documents.follow(body_at)?;
            Some(RequestBody::parse(documents, &resolved, ctx.dialect)?)
        }
        None => None,
    };
    let security_at = child(at, "security");
    let security = match security_at.value() {
        Some(value) => parse_security(value, &ctx.schemes, &at.file, &security_at.pointer)?,
        None => ctx.security.clone(),
    };
    let own_extension = extension(&child(at, "x-openfirewall"))?;
    Ok(OperationDetails {
        parameters: merged,
        body,
        security,
        extension: merge_extensions(own_extension, path_extension),
    })
}

fn parameters(
    documents: &mut Documents<'_>,
    at: &Located,
    dialect: Dialect,
) -> Result<Vec<Parameter>, SpecError> {
    let count = match at.value() {
        None => return Ok(Vec::new()),
        Some(Value::Sequence(items)) => items.len(),
        Some(_) => {
            return Err(SpecError::invalid(
                &at.file,
                &at.pointer,
                "parameters must be an array",
            ));
        }
    };
    let mut out = Vec::with_capacity(count);
    for index in 0..count {
        let resolved = documents.follow(child(at, &index.to_string()))?;
        if let Some(parameter) = Parameter::parse(documents, &resolved, dialect)? {
            out.push(parameter);
        }
    }
    Ok(out)
}

fn extension(at: &Located) -> Result<OperationExtension, SpecError> {
    match at.value() {
        None => Ok(OperationExtension::default()),
        Some(value) => serde_norway::from_value(value.clone())
            .map_err(|error| SpecError::invalid(&at.file, &at.pointer, format!("x-openfirewall: {error}"))),
    }
}

/// The operation's settings, falling back to the path item's.
fn merge_extensions(own: OperationExtension, path: &OperationExtension) -> OperationExtension {
    OperationExtension {
        limits: own.limits.or(path.limits),
        rate_limit: own.rate_limit.or_else(|| path.rate_limit.clone()),
        mode: own.mode.or(path.mode),
        buffer: if own.buffer == Buffer::Full {
            Buffer::Full
        } else {
            path.buffer
        },
    }
}

fn child(at: &Located, token: &str) -> Located {
    Located {
        file: at.file.clone(),
        root: at.root.clone(),
        pointer: format!("{}/{}", at.pointer, crate::json_pointer::escape_token(token)),
    }
}
