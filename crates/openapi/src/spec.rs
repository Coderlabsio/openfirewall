use std::path::{Path, PathBuf};

use std::sync::Arc;

use http::Method;
use openfirewall_config::model::ServersMode;
use serde_norway::Value;

use crate::documents::{Documents, Located};
use crate::json_pointer::{escape_token, key_text};
use crate::operation_builder::{SpecContext, operations_of};
use crate::route_tree::InsertError;
use crate::schema_bundle::Dialect;
use crate::security::{parse_security, security_schemes};
use crate::server_prefixes::server_prefixes;
use crate::{Operation, OperationDetails, PathTemplate, RouteMatch, RouteTree, Security, SpecError};

/// Most operations one spec may declare, after server prefixes and implicit `HEAD`s.
const MAX_OPERATIONS: usize = 10_000;

/// A compiled OpenAPI document: its operations and the tree that finds them.
#[derive(Debug)]
pub struct Spec {
    operations: Vec<Operation>,
    tree: RouteTree,
    files: Vec<PathBuf>,
}

impl Spec {
    pub(crate) fn build(
        path: &Path,
        servers: &ServersMode,
        implicit_head: bool,
        documents: &mut Documents<'_>,
    ) -> Result<Self, SpecError> {
        let root = documents.load(path)?;
        let dialect = check_version(&root, path)?;
        let schemes = security_schemes(&root, path)?;
        let security = match root.get("security") {
            Some(value) => parse_security(value, &schemes, path, "/security")?,
            None => Security::default(),
        };
        let ctx = SpecContext {
            dialect,
            schemes,
            security,
        };
        let prefixes = server_prefixes(&root, servers, path)?;
        let mut spec = Self {
            operations: Vec::new(),
            tree: RouteTree::default(),
            files: Vec::new(),
        };
        let paths = match root.get("paths") {
            None => return Ok(spec.finish(documents)),
            Some(Value::Mapping(paths)) => paths,
            Some(_) => return Err(SpecError::invalid(path, "/paths", "must be a mapping")),
        };
        for (key, _) in paths {
            let key = key_text(key).ok_or_else(|| SpecError::invalid(path, "/paths", "keys must be text"))?;
            if key.starts_with("x-") {
                continue;
            }
            let start = Located {
                file: path.to_owned(),
                root: root.clone(),
                pointer: format!("/paths/{}", escape_token(&key)),
            };
            let item = documents.follow(start)?;
            for (method, operation_id, details) in operations_of(documents, &item, &ctx)? {
                for prefix in &prefixes {
                    let template = PathTemplate::parse(&format!("{prefix}{key}"))
                        .map_err(|problem| SpecError::invalid(path, &format!("/paths/{key}"), problem))?;
                    let operation = Operation {
                        method: method.clone(),
                        path: template,
                        operation_id: operation_id.clone(),
                        implicit: false,
                        details: details.clone(),
                    };
                    spec.add(path, operation)?;
                }
            }
        }
        if implicit_head {
            spec.add_implicit_heads(path)?;
        }
        Ok(spec.finish(documents))
    }

    /// Every operation, in document order, implicit `HEAD`s last.
    #[must_use]
    pub fn operations(&self) -> &[Operation] {
        &self.operations
    }

    /// The spec file and every file its `$ref`s reached.
    #[must_use]
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }

    /// Finds the operation for decoded request segments and a method.
    ///
    /// # Errors
    /// Returns [`RouteMatch::MethodNotAllowed`] or [`RouteMatch::NotFound`].
    pub fn find(&self, segments: &[&str], method: &Method) -> Result<&Operation, RouteMatch> {
        match self.tree.find(segments, method) {
            RouteMatch::Found(index) => self.operations.get(index).ok_or(RouteMatch::NotFound),
            other => Err(other),
        }
    }

    fn finish(mut self, documents: &Documents<'_>) -> Self {
        self.files = documents.files().to_vec();
        self
    }

    fn add(&mut self, file: &Path, operation: Operation) -> Result<(), SpecError> {
        let (path, method, implicit) = (&operation.path, operation.method.clone(), operation.implicit);
        if self.operations.len() >= MAX_OPERATIONS {
            return Err(SpecError::Limit {
                path: file.to_owned(),
                what: "number of operations",
                limit: MAX_OPERATIONS,
            });
        }
        let index = self.operations.len();
        match self.tree.insert(path, method.clone(), index) {
            Ok(()) => {}
            Err(InsertError::Duplicate(_)) if implicit => return Ok(()),
            Err(InsertError::Duplicate(other)) => {
                let other = self.operations.get(other).map_or("?", |op| op.path.as_str());
                let problem = format!("{method} is declared again (as {other})");
                return Err(SpecError::invalid(file, path.as_str(), problem));
            }
            Err(InsertError::Ambiguous) => {
                let problem = "another path differs only in parameter names";
                return Err(SpecError::invalid(file, path.as_str(), problem));
            }
        }
        self.operations.push(operation);
        Ok(())
    }

    fn add_implicit_heads(&mut self, file: &Path) -> Result<(), SpecError> {
        let gets: Vec<Operation> = self
            .operations
            .iter()
            .filter(|op| op.method == Method::GET)
            .cloned()
            .collect();
        for get in gets {
            // A HEAD has no body: only the parameters and security carry over.
            let details = OperationDetails {
                body: None,
                ..(*get.details).clone()
            };
            let head = Operation {
                method: Method::HEAD,
                implicit: true,
                details: Arc::new(details),
                ..get
            };
            self.add(file, head)?;
        }
        Ok(())
    }
}

fn check_version(root: &Value, path: &Path) -> Result<Dialect, SpecError> {
    let found = root.get("openapi").and_then(Value::as_str);
    match found {
        Some(version) if version.starts_with("3.0.") => Ok(Dialect::Oas30),
        Some(version) if version.starts_with("3.1.") => Ok(Dialect::Oas31),
        _ => Err(SpecError::Version {
            path: path.to_owned(),
            found: found.map(str::to_owned),
        }),
    }
}
