use std::path::PathBuf;

/// Why an OpenAPI document could not be loaded or compiled.
#[derive(Debug, thiserror::Error)]
pub enum SpecError {
    /// A file could not be read.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A file is larger than allowed.
    #[error("{}: file is larger than {limit} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
        /// The limit in bytes.
        limit: u64,
    },
    /// A file is not valid YAML or JSON.
    #[error("{}: {source}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The parse error, with line and column.
        source: serde_norway::Error,
    },
    /// The `openapi` field is missing or not 3.0.x / 3.1.x.
    #[error("{}: unsupported OpenAPI version {found:?} (3.0.x and 3.1.x are supported)", path.display())]
    Version {
        /// The root file.
        path: PathBuf,
        /// The value found, if any.
        found: Option<String>,
    },
    /// The document breaks a rule at a location.
    #[error("{}: at `{location}`: {problem}", path.display())]
    Invalid {
        /// The file.
        path: PathBuf,
        /// JSON pointer or path template where the problem is.
        location: String,
        /// What is wrong.
        problem: String,
    },
    /// A limit on the spec's size was exceeded.
    #[error("{}: {what} exceeds the limit of {limit}", path.display())]
    Limit {
        /// The root file.
        path: PathBuf,
        /// What was counted.
        what: &'static str,
        /// The limit.
        limit: usize,
    },
}

impl SpecError {
    pub(crate) fn invalid(path: &std::path::Path, location: &str, problem: impl Into<String>) -> Self {
        Self::Invalid {
            path: path.to_owned(),
            location: location.to_owned(),
            problem: problem.into(),
        }
    }
}
