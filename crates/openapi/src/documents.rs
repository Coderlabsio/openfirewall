use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use serde_norway::Value;

use crate::json_pointer::{lookup, parse_fragment};
use crate::{ReadFile, SpecError};

/// Most files one spec may pull in through `$ref`.
const MAX_FILES: usize = 64;
/// Longest chain of `$ref`s followed to reach one object.
const MAX_REF_DEPTH: usize = 32;

/// The parsed files of one spec, loaded on first reference.
pub(crate) struct Documents<'r> {
    read: &'r ReadFile,
    parsed: HashMap<PathBuf, Rc<Value>>,
    order: Vec<PathBuf>,
}

/// An object reached in some file, after following `$ref`s.
pub(crate) struct Located {
    /// The file holding the object, against which its own `$ref`s resolve.
    pub(crate) file: PathBuf,
    /// The file's parsed root.
    pub(crate) root: Rc<Value>,
    /// JSON pointer of the object within the file.
    pub(crate) pointer: String,
}

impl Located {
    pub(crate) fn value(&self) -> Option<&Value> {
        lookup(&self.root, &self.pointer)
    }
}

impl<'r> Documents<'r> {
    pub(crate) fn new(read: &'r ReadFile) -> Self {
        Self {
            read,
            parsed: HashMap::new(),
            order: Vec::new(),
        }
    }

    /// Every file loaded so far, root first.
    pub(crate) fn files(&self) -> &[PathBuf] {
        &self.order
    }

    /// Parses `path` (once) and returns its root.
    pub(crate) fn load(&mut self, path: &Path) -> Result<Rc<Value>, SpecError> {
        if let Some(root) = self.parsed.get(path) {
            return Ok(root.clone());
        }
        if self.order.len() >= MAX_FILES {
            return Err(SpecError::Limit {
                path: path.to_owned(),
                what: "number of referenced files",
                limit: MAX_FILES,
            });
        }
        let text = (self.read)(path)?;
        let root: Value = serde_norway::from_str(&text).map_err(|source| SpecError::Parse {
            path: path.to_owned(),
            source,
        })?;
        let root = Rc::new(root);
        self.parsed.insert(path.to_owned(), root.clone());
        self.order.push(path.to_owned());
        Ok(root)
    }

    /// Follows `$ref` from `start` until an object without one is reached.
    pub(crate) fn follow(&mut self, start: Located) -> Result<Located, SpecError> {
        let mut current = start;
        for _ in 0..MAX_REF_DEPTH {
            let reference = match current.value().and_then(|value| value.get("$ref")) {
                None => return Ok(current),
                Some(Value::String(reference)) => reference.clone(),
                Some(_) => {
                    return Err(SpecError::invalid(
                        &current.file,
                        &current.pointer,
                        "$ref must be a string",
                    ));
                }
            };
            current = self.resolve(&current, &reference)?;
        }
        Err(SpecError::invalid(
            &current.file,
            &current.pointer,
            format!("more than {MAX_REF_DEPTH} chained $refs (or a cycle)"),
        ))
    }

    /// Resolves one `$ref` written in `from`'s file.
    pub(crate) fn resolve(&mut self, from: &Located, reference: &str) -> Result<Located, SpecError> {
        let invalid = |problem: String| SpecError::invalid(&from.file, &from.pointer, problem);
        let (file_part, fragment) = reference.split_once('#').unwrap_or((reference, ""));
        if file_part.contains("://") || file_part.starts_with("//") || file_part.starts_with('/') {
            return Err(invalid(format!(
                "$ref {reference:?}: only local and relative references are allowed"
            )));
        }
        let pointer = parse_fragment(fragment)
            .ok_or_else(|| invalid(format!("$ref {reference:?}: bad JSON pointer")))?;
        let file = if file_part.is_empty() {
            from.file.clone()
        } else {
            normalize(&from.file.parent().unwrap_or(Path::new("/")).join(file_part))
        };
        let root = self.load(&file)?;
        let located = Located { file, root, pointer };
        if located.value().is_none() {
            return Err(invalid(format!("$ref {reference:?} points to nothing")));
        }
        Ok(located)
    }
}

/// Removes `.` and resolves `..` lexically, so one file always has one key.
fn normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes() {
        assert_eq!(
            normalize(Path::new("/a/specs/../common/./x.yml")),
            Path::new("/a/common/x.yml")
        );
    }
}
