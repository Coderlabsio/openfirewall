use std::path::{Path, PathBuf};

use serde_norway::Value;

use super::reader::read_limited;
use crate::ConfigError;

/// Largest file accepted by `${FILE:…}`.
const MAX_FILE_VALUE_BYTES: u64 = 64 * 1024;

/// Why a `${…}` reference could not be expanded.
#[derive(Debug, thiserror::Error)]
pub enum ExpandError {
    /// `${` without a closing `}`.
    #[error("unterminated `${{` in {0:?}")]
    Unterminated(String),
    /// Not `${ENV:NAME}` or `${FILE:path}`.
    #[error("unknown reference `${{{0}}}`; use ${{ENV:NAME}} or ${{FILE:path}}")]
    UnknownKind(String),
    /// The environment variable is not set.
    #[error("environment variable {0:?} is not set")]
    MissingEnv(String),
    /// The referenced file could not be read.
    #[error("${{FILE:{}}}: {source}", path.display())]
    File {
        /// The referenced file.
        path: PathBuf,
        /// Why it could not be read.
        source: Box<ConfigError>,
    },
}

/// Replaces `${ENV:NAME}` and `${FILE:path}` inside YAML string scalars.
///
/// Expansion happens after YAML parsing, so a value can never change the document's
/// structure, whatever it contains.
pub(crate) struct Expander<'a> {
    /// Directory relative `${FILE:…}` paths start from.
    pub base_dir: &'a Path,
    /// Environment lookup, injected so tests do not touch the process environment.
    pub env: &'a dyn Fn(&str) -> Option<String>,
    /// Files read through `${FILE:…}`, collected for change watching.
    pub files_read: Vec<PathBuf>,
}

impl Expander<'_> {
    pub(crate) fn expand_value(&mut self, value: &mut Value) -> Result<(), ExpandError> {
        match value {
            Value::String(text) if text.contains("${") => *text = self.expand_str(text)?,
            Value::Sequence(items) => items.iter_mut().try_for_each(|item| self.expand_value(item))?,
            Value::Mapping(map) => map.values_mut().try_for_each(|item| self.expand_value(item))?,
            Value::Tagged(tagged) => self.expand_value(&mut tagged.value)?,
            _ => {}
        }
        Ok(())
    }

    fn expand_str(&mut self, text: &str) -> Result<String, ExpandError> {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after
                .find('}')
                .ok_or_else(|| ExpandError::Unterminated(text.to_owned()))?;
            out.push_str(&self.resolve(&after[..end])?);
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        Ok(out)
    }

    fn resolve(&mut self, reference: &str) -> Result<String, ExpandError> {
        if let Some(name) = reference.strip_prefix("ENV:") {
            return (self.env)(name).ok_or_else(|| ExpandError::MissingEnv(name.to_owned()));
        }
        if let Some(path) = reference.strip_prefix("FILE:") {
            return self.read_file(Path::new(path));
        }
        Err(ExpandError::UnknownKind(reference.to_owned()))
    }

    fn read_file(&mut self, path: &Path) -> Result<String, ExpandError> {
        let path = self.base_dir.join(path);
        let text = read_limited(&path, MAX_FILE_VALUE_BYTES).map_err(|source| ExpandError::File {
            path: path.clone(),
            source: Box::new(source),
        })?;
        self.files_read.push(path);
        // Secret files usually end with a newline the value must not contain.
        Ok(text.trim_end_matches(['\n', '\r']).to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(name: &str) -> Option<String> {
        (name == "TOKEN").then(|| "s3cr3t: {not yaml}".to_owned())
    }

    fn expand(dir: &Path, yaml: &str) -> Result<Value, ExpandError> {
        let mut value: Value = serde_norway::from_str(yaml).unwrap();
        let mut expander = Expander {
            base_dir: dir,
            env: &env,
            files_read: Vec::new(),
        };
        expander.expand_value(&mut value).map(|()| value)
    }

    #[test]
    fn expands_env_and_file_without_changing_structure() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("secret"), "from-file\n").unwrap();
        let value = expand(
            dir.path(),
            "a: ['x-${ENV:TOKEN}-y']\nb: { c: '${FILE:secret}' }\nn: 3",
        )
        .unwrap();
        assert_eq!(value["a"][0], Value::String("x-s3cr3t: {not yaml}-y".into()));
        assert_eq!(value["b"]["c"], Value::String("from-file".into()));
        assert_eq!(value["n"], Value::Number(3.into()));
    }

    #[test]
    fn errors() {
        let dir = tempfile::tempdir().unwrap();
        let cases = [
            ("a: ${ENV:NOPE}", "not set"),
            ("a: ${ENV:TOKEN", "unterminated"),
            ("a: ${SHELL:ls}", "unknown reference"),
            ("a: ${FILE:missing}", "missing"),
        ];
        for (yaml, want) in cases {
            let error = expand(dir.path(), yaml).unwrap_err().to_string();
            assert!(error.contains(want), "{yaml}: {error}");
        }
    }
}
