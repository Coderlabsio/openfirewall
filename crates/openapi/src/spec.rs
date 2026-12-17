use std::path::{Path, PathBuf};

use http::Method;
use openfirewall_config::model::ServersMode;
use serde_norway::Value;

use crate::documents::{Documents, Located};
use crate::json_pointer::{escape_token, key_text};
use crate::route_tree::InsertError;
use crate::server_prefixes::server_prefixes;
use crate::{Operation, PathTemplate, RouteMatch, RouteTree, SpecError};

/// Most operations one spec may declare, after server prefixes and implicit `HEAD`s.
const MAX_OPERATIONS: usize = 10_000;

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
        check_version(&root, path)?;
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
            for (method, operation_id) in operations_of(&item)? {
                for prefix in &prefixes {
                    let template = PathTemplate::parse(&format!("{prefix}{key}"))
                        .map_err(|problem| SpecError::invalid(path, &format!("/paths/{key}"), problem))?;
                    spec.add(path, template, method.clone(), operation_id.clone(), false)?;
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

    fn add(
        &mut self,
        file: &Path,
        path: PathTemplate,
        method: Method,
        operation_id: Option<String>,
        implicit: bool,
    ) -> Result<(), SpecError> {
        if self.operations.len() >= MAX_OPERATIONS {
            return Err(SpecError::Limit {
                path: file.to_owned(),
                what: "number of operations",
                limit: MAX_OPERATIONS,
            });
        }
        let index = self.operations.len();
        match self.tree.insert(&path, method.clone(), index) {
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
        self.operations.push(Operation {
            method,
            path,
            operation_id,
            implicit,
        });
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
            self.add(file, get.path, Method::HEAD, get.operation_id, true)?;
        }
        Ok(())
    }
}

fn check_version(root: &Value, path: &Path) -> Result<(), SpecError> {
    let found = root.get("openapi").and_then(Value::as_str);
    match found {
        Some(version) if version.starts_with("3.0.") || version.starts_with("3.1.") => Ok(()),
        _ => Err(SpecError::Version {
            path: path.to_owned(),
            found: found.map(str::to_owned),
        }),
    }
}

/// The operations of a resolved path item, with their `operationId`s.
fn operations_of(item: &Located) -> Result<Vec<(Method, Option<String>)>, SpecError> {
    let invalid = |problem: &str| SpecError::invalid(&item.file, &item.pointer, problem);
    let Some(Value::Mapping(fields)) = item.value() else {
        return Err(invalid("path item must be a mapping"));
    };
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
        operations.push((method, operation_id));
    }
    Ok(operations)
}
