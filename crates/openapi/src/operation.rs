use http::Method;

use crate::PathTemplate;

/// One declared operation: a method on a path template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operation {
    /// The method.
    pub method: Method,
    /// The path, with any server prefix.
    pub path: PathTemplate,
    /// `operationId`, if the spec gives one.
    pub operation_id: Option<String>,
    /// Whether the operation is a `HEAD` added for a `GET` (`implicit_head`).
    pub implicit: bool,
}
