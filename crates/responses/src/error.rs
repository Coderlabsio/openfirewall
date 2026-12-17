use std::path::PathBuf;

/// Why templates or deny responses could not be compiled.
#[derive(Debug, thiserror::Error)]
pub enum ResponsesError {
    /// A template file could not be read.
    #[error("template {name:?}: {}: {source}", path.display())]
    Io {
        /// Template name.
        name: String,
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// A template file is larger than allowed or not UTF-8.
    #[error("template {name:?}: {}: {problem}", path.display())]
    File {
        /// Template name.
        name: String,
        /// The file.
        path: PathBuf,
        /// What is wrong.
        problem: String,
    },
    /// A template's text or content type is invalid.
    #[error("template {name:?}: {problem}")]
    Template {
        /// Template name.
        name: String,
        /// What is wrong.
        problem: String,
    },
    /// A deny response refers to something invalid (normally caught by validation).
    #[error("{scope}: {problem}")]
    Response {
        /// Where the response is declared.
        scope: String,
        /// What is wrong.
        problem: String,
    },
}
