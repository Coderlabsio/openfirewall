use std::path::{Path, PathBuf};

use crate::{ConfigError, IncludeProblem};

/// Most files one `include` pattern may match.
const MAX_INCLUDED_FILES: usize = 512;

/// Expands `include` globs relative to `base_dir` into a sorted, de-duplicated file list.
pub(crate) fn resolve_includes(base_dir: &Path, patterns: &[String]) -> Result<Vec<PathBuf>, ConfigError> {
    let mut files = Vec::new();
    for pattern in patterns {
        let include_error = |problem| ConfigError::Include {
            pattern: pattern.clone(),
            problem,
        };
        // Escape the base so a `[` in the config directory name is not read as a glob.
        let full = if Path::new(pattern).is_absolute() {
            pattern.clone()
        } else {
            format!("{}/{pattern}", glob::Pattern::escape(&base_dir.to_string_lossy()))
        };
        let matches = glob::glob(&full).map_err(|e| include_error(e.into()))?;
        let mut count = 0;
        for entry in matches {
            let path = entry.map_err(|e| include_error(e.into()))?;
            count += 1;
            if count > MAX_INCLUDED_FILES {
                return Err(include_error(IncludeProblem::TooMany(MAX_INCLUDED_FILES)));
            }
            if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}
