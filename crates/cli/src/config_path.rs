use std::path::{Path, PathBuf};

/// File name looked up when `--config` names a directory.
const MAIN_FILE: &str = "openfirewall.yml";

/// Accepts a file or a directory holding `openfirewall.yml`.
pub(crate) fn resolve(path: &Path) -> PathBuf {
    if path.is_dir() {
        path.join(MAIN_FILE)
    } else {
        path.to_owned()
    }
}
