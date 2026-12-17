use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::Arc;

use openfirewall_config::model::TemplateFile;

use crate::template::MAX_TEMPLATE_BYTES;
use crate::{ResponsesError, Template};

/// Compiled templates by name, and the files they came from.
#[derive(Debug, Default)]
pub struct Templates {
    by_name: HashMap<String, Arc<Template>>,
    files: Vec<PathBuf>,
}

impl Templates {
    /// The template with this name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&Arc<Template>> {
        self.by_name.get(name)
    }

    /// Every template file read.
    #[must_use]
    pub fn files(&self) -> &[PathBuf] {
        &self.files
    }
}

/// Reads and compiles every template in `responses.templates`.
///
/// # Errors
/// Returns [`ResponsesError`] if a file cannot be read or a template is invalid.
pub fn load_templates(declared: &BTreeMap<String, TemplateFile>) -> Result<Templates, ResponsesError> {
    let mut templates = Templates::default();
    for (name, declaration) in declared {
        let text = read(name, declaration)?;
        let template = Template::parse(&text, &declaration.content_type).map_err(|problem| {
            ResponsesError::Template {
                name: name.clone(),
                problem,
            }
        })?;
        templates.by_name.insert(name.clone(), Arc::new(template));
        templates.files.push(declaration.file.clone());
    }
    Ok(templates)
}

fn read(name: &str, declaration: &TemplateFile) -> Result<String, ResponsesError> {
    let path = &declaration.file;
    let io_error = |source| ResponsesError::Io {
        name: name.to_owned(),
        path: path.clone(),
        source,
    };
    let file_error = |problem: &str| ResponsesError::File {
        name: name.to_owned(),
        path: path.clone(),
        problem: problem.to_owned(),
    };
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(io_error)?
        .take(MAX_TEMPLATE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() > MAX_TEMPLATE_BYTES {
        return Err(file_error("file is larger than 256 KiB"));
    }
    String::from_utf8(bytes).map_err(|_| file_error("file is not UTF-8"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_and_reports_errors() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("ok.html"), "<p>{{status}}</p>").unwrap();
        std::fs::write(dir.path().join("bad.html"), "{{nope}}").unwrap();
        let declare = |file: &str| TemplateFile {
            file: dir.path().join(file),
            content_type: "text/html".into(),
        };
        let ok = BTreeMap::from([("ok".to_owned(), declare("ok.html"))]);
        let templates = load_templates(&ok).unwrap();
        assert!(templates.get("ok").is_some());
        assert_eq!(templates.files(), [dir.path().join("ok.html")]);
        let bad = BTreeMap::from([("bad".to_owned(), declare("bad.html"))]);
        assert!(matches!(
            load_templates(&bad),
            Err(ResponsesError::Template { .. })
        ));
        let missing = BTreeMap::from([("gone".to_owned(), declare("gone.html"))]);
        assert!(matches!(load_templates(&missing), Err(ResponsesError::Io { .. })));
    }
}
