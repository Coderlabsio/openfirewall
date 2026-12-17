use std::fs::File;
use std::io::Read;
use std::path::Path;

use openfirewall_config::model::ServersMode;

use crate::documents::Documents;
use crate::{Spec, SpecError};

/// Largest spec file accepted.
pub(crate) const MAX_SPEC_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Reads a file whole. Injected so tests can load specs from memory.
pub type ReadFile = dyn Fn(&Path) -> Result<String, SpecError>;

/// Loads an OpenAPI document and every file its `$ref`s reach, from disk.
///
/// # Errors
/// Returns [`SpecError`] if a file cannot be read or parsed, or the document is not a
/// supported OpenAPI version with valid paths.
pub fn load_spec(path: &Path, servers: &ServersMode, implicit_head: bool) -> Result<Spec, SpecError> {
    load_spec_with(path, servers, implicit_head, &read_limited)
}

/// Like [`load_spec`], with an injected file reader.
///
/// # Errors
/// As [`load_spec`].
pub fn load_spec_with(
    path: &Path,
    servers: &ServersMode,
    implicit_head: bool,
    read: &ReadFile,
) -> Result<Spec, SpecError> {
    let mut documents = Documents::new(read);
    Spec::build(path, servers, implicit_head, &mut documents)
}

fn read_limited(path: &Path) -> Result<String, SpecError> {
    let io_error = |source| SpecError::Io {
        path: path.to_owned(),
        source,
    };
    let file = File::open(path).map_err(io_error)?;
    let mut text = String::new();
    file.take(MAX_SPEC_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(io_error)?;
    if text.len() as u64 > MAX_SPEC_FILE_BYTES {
        return Err(SpecError::TooLarge {
            path: path.to_owned(),
            limit: MAX_SPEC_FILE_BYTES,
        });
    }
    Ok(text)
}
