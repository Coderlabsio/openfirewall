use openfirewall_openapi::Operation;

/// What declared a request that was let through (or the rule that denied it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route<'s> {
    /// An OpenAPI operation.
    Operation(&'s Operation),
    /// A site rule, by name.
    Rule(&'s str),
    /// A file of a `static`/`spa` site.
    StaticFile,
    /// A directory index of a `static`/`spa` site.
    DirectoryIndex,
    /// An extensionless path of a `spa` site.
    SpaRoute,
    /// A framework preset that refused the request, by name.
    Preset(&'static str),
}

impl Route<'_> {
    /// The `operationId`, for an operation that has one.
    #[must_use]
    pub fn operation_id(&self) -> Option<&str> {
        match self {
            Self::Operation(operation) => operation.operation_id.as_deref(),
            _ => None,
        }
    }

    /// The path template, for an operation.
    #[must_use]
    pub fn path_template(&self) -> Option<&str> {
        match self {
            Self::Operation(operation) => Some(operation.path.as_str()),
            _ => None,
        }
    }

    /// The rule name, for a rule.
    #[must_use]
    pub fn rule(&self) -> Option<&str> {
        match self {
            Self::Rule(name) => Some(name),
            _ => None,
        }
    }

    /// A short description for people (`openfirewall test`).
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Operation(op) => {
                let id = op.operation_id.as_deref().map_or_default(|id| format!(" ({id})"));
                format!("operation {} {}{id}", op.method, op.path)
            }
            Self::Rule(name) => format!("rule {name}"),
            Self::StaticFile => "static file".to_owned(),
            Self::DirectoryIndex => "directory index".to_owned(),
            Self::SpaRoute => "SPA route".to_owned(),
            Self::Preset(name) => format!("preset {name}"),
        }
    }
}
