use std::fmt;
use std::path::PathBuf;

use crate::Violation;

/// Why the configuration could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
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
    /// A file is not valid YAML.
    #[error("{}: {source}", path.display())]
    Yaml {
        /// The file.
        path: PathBuf,
        /// The parse error, with line and column.
        source: serde_norway::Error,
    },
    /// A field has the wrong type or value, or is unknown.
    #[error("{}: at `{field}`: {source}", path.display())]
    Field {
        /// The file.
        path: PathBuf,
        /// Dotted path of the field (`sites[0].hosts[1]`).
        field: String,
        /// What is wrong.
        source: serde_norway::Error,
    },
    /// A `${ENV:…}` or `${FILE:…}` reference could not be expanded.
    #[error("{}: {source}", path.display())]
    Expand {
        /// The file containing the reference.
        path: PathBuf,
        /// What went wrong.
        source: crate::ExpandError,
    },
    /// The file declares a `version` other than 1.
    #[error("{}: unsupported version {found}, expected 1", path.display())]
    UnsupportedVersion {
        /// The file.
        path: PathBuf,
        /// The version found.
        found: u32,
    },
    /// An `include` pattern is not a valid glob, or matches too many files.
    #[error("include {pattern:?}: {problem}")]
    Include {
        /// The pattern.
        pattern: String,
        /// What is wrong.
        problem: IncludeProblem,
    },
    /// The configuration parsed but breaks one or more rules.
    #[error("{}", ViolationList(violations))]
    Invalid {
        /// Every broken rule.
        violations: Vec<Violation>,
    },
}

/// Why an `include` pattern failed.
#[derive(Debug, thiserror::Error)]
pub enum IncludeProblem {
    /// Not a valid glob.
    #[error("invalid pattern: {0}")]
    Pattern(#[from] glob::PatternError),
    /// A matched path could not be read.
    #[error("{0}")]
    Glob(#[from] glob::GlobError),
    /// More files than allowed.
    #[error("matches more than {0} files")]
    TooMany(usize),
}

struct ViolationList<'a>(&'a [Violation]);

impl fmt::Display for ViolationList<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} configuration error(s):", self.0.len())?;
        for violation in self.0 {
            write!(f, "\n  - {violation}")?;
        }
        Ok(())
    }
}
