use std::fs::File;
use std::io::Read;
use std::path::Path;

use crate::ConfigError;

/// Reads a whole file as UTF-8, refusing anything larger than `limit` bytes.
pub(crate) fn read_limited(path: &Path, limit: u64) -> Result<String, ConfigError> {
    let io_error = |source| ConfigError::Io {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(io_error)?;
    let mut text = String::new();
    // Read one byte past the limit to tell "exactly at the limit" from "over it".
    file.take(limit.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(io_error)?;
    if text.len() as u64 > limit {
        return Err(ConfigError::TooLarge {
            path: path.to_owned(),
            limit,
        });
    }
    Ok(text)
}
