use std::sync::Arc;

use http::Method;
use openfirewall_config::model::OperationExtension;

use crate::{Parameter, PathTemplate, RequestBody, Security};

/// One declared operation: a method on a path template.
#[derive(Debug, Clone)]
pub struct Operation {
    /// The method.
    pub method: Method,
    /// The path, with any server prefix.
    pub path: PathTemplate,
    /// `operationId`, if the spec gives one.
    pub operation_id: Option<String>,
    /// Whether the operation is a `HEAD` added for a `GET` (`implicit_head`).
    pub implicit: bool,
    /// Parameters, body, security and `x-openfirewall`.
    pub details: Arc<OperationDetails>,
}

impl PartialEq for Operation {
    fn eq(&self, other: &Self) -> bool {
        self.method == other.method
            && self.path == other.path
            && self.operation_id == other.operation_id
            && self.implicit == other.implicit
    }
}

impl Eq for Operation {}

/// What an operation declares besides its method and path.
#[derive(Debug, Clone, Default)]
pub struct OperationDetails {
    /// Path-level and operation-level parameters, the operation's winning on a clash.
    pub parameters: Vec<Parameter>,
    /// The request body, if one is declared.
    pub body: Option<RequestBody>,
    /// Required credentials.
    pub security: Security,
    /// `x-openfirewall` of the operation over that of its path item.
    pub extension: OperationExtension,
}
