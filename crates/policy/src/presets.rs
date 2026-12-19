use http::HeaderMap;
use openfirewall_config::model::Preset;
use openfirewall_core::Reason;
use openfirewall_http::php_var_name;

/// Headers that let a client change the method a framework sees.
const METHOD_OVERRIDE_HEADERS: [&str; 3] = ["x-http-method-override", "x-http-method", "x-method-override"];
/// The form/query field that does the same.
pub(crate) const METHOD_OVERRIDE_PARAMS: [&str; 1] = ["_method"];
/// Backup and editor files a PHP site should never serve.
const BACKUP_SUFFIXES: [&str; 7] = [".bak", ".old", ".orig", ".save", ".swp", ".tmp", "~"];

/// Debug and admin paths each framework exposes, denied unless declared exactly.
fn debug_paths(preset: Preset) -> &'static [&'static str] {
    match preset {
        Preset::Laravel => &["/telescope", "/horizon", "/_ignition", "/_debugbar"],
        Preset::Rails => &["/rails/info", "/rails/mailers"],
        Preset::Symfony => &["/_profiler", "/_wdt", "/_error"],
        Preset::Django => &["/__debug__", "/__reload__"],
        Preset::Express => &[],
        Preset::Spring => &["/actuator", "/jolokia", "/h2-console", "/heapdump", "/env"],
        Preset::Aspnet => &["/elmah.axd", "/trace.axd", "/_framework/debug"],
        Preset::Fastapi => &["/docs", "/redoc", "/openapi.json"],
        Preset::Php => &["/vendor", "/composer.json", "/composer.lock", "/phpinfo.php"],
    }
}

fn overrides_method(preset: Preset) -> bool {
    matches!(
        preset,
        Preset::Laravel | Preset::Rails | Preset::Symfony | Preset::Express
    )
}

/// A site's framework presets, compiled.
#[derive(Debug, Default)]
pub(crate) struct Presets {
    presets: Vec<Preset>,
}

/// What the request declared explicitly, which presets leave alone.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Declared<'a> {
    /// The path was declared exactly (an OpenAPI operation or a rule with `path`).
    pub(crate) path: bool,
    /// Header names the operation declares.
    pub(crate) headers: &'a [&'a str],
    /// Query names the operation declares.
    pub(crate) query: &'a [&'a str],
}

impl Presets {
    pub(crate) fn new(presets: &[Preset]) -> Self {
        let mut presets = presets.to_vec();
        presets.sort_unstable();
        presets.dedup();
        Self { presets }
    }

    /// Whether any preset refuses `_method` in forms.
    pub(crate) fn forbidden_fields(&self) -> &'static [&'static str] {
        if self.presets.iter().any(|p| overrides_method(*p)) {
            &METHOD_OVERRIDE_PARAMS
        } else {
            &[]
        }
    }

    /// The first preset that refuses method overrides, if any.
    pub(crate) fn method_override_preset(&self) -> Option<Preset> {
        self.presets.iter().copied().find(|p| overrides_method(*p))
    }

    /// The first preset that refuses the request, with the reason.
    pub(crate) fn check(
        &self,
        decoded_path: &str,
        headers: &HeaderMap,
        query_keys: &[String],
        declared: &Declared<'_>,
    ) -> Result<(), (Reason, Preset)> {
        for &preset in &self.presets {
            if !declared.path && path_refused(preset, decoded_path) {
                return Err((Reason::PathNotDeclared, preset));
            }
            if overrides_method(preset) {
                let header = METHOD_OVERRIDE_HEADERS
                    .iter()
                    .any(|name| headers.contains_key(*name) && !declared.headers.contains(name));
                // As PHP registers the key: `.method` and `_method[]` are `_method`. A key
                // declared exactly as sent stays allowed.
                let param = query_keys.iter().any(|key| {
                    php_var_name(key.as_bytes()).is_some_and(|var| var.is_one_of(&METHOD_OVERRIDE_PARAMS))
                        && !declared.query.contains(&key.as_str())
                });
                if header || param {
                    return Err((Reason::ParamUnknown, preset));
                }
            }
        }
        Ok(())
    }

    /// One line per preset, for `openfirewall routes`.
    pub(crate) fn describe(&self) -> Vec<String> {
        self.presets
            .iter()
            .map(|&preset| {
                let mut what: Vec<String> = debug_paths(preset).iter().map(|p| format!("{p}/**")).collect();
                if preset == Preset::Php {
                    what.push("undeclared *.php, phpinfo, backup files".to_owned());
                }
                if overrides_method(preset) {
                    what.push("method override (_method, X-HTTP-Method-Override)".to_owned());
                }
                format!(
                    "deny  *            {}  (preset {})",
                    what.join(", "),
                    preset.as_str()
                )
            })
            .collect()
    }
}

fn path_refused(preset: Preset, path: &str) -> bool {
    // `;params` are dropped by Tomcat, Jetty and others before routing: `/actuator;x/env`
    // reaches /actuator/env and `/index.php;x` runs index.php.
    let lower = path
        .split('/')
        .map(|segment| segment.split(';').next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("/")
        .to_ascii_lowercase();
    let under = |prefix: &str| {
        lower == prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    if debug_paths(preset).iter().any(|prefix| under(prefix)) {
        return true;
    }
    if preset == Preset::Php {
        let last = lower.rsplit('/').next().unwrap_or_default();
        // `lower` is already lowercase.
        return std::path::Path::new(last)
            .extension()
            .is_some_and(|ext| ext == "php")
            || lower.contains("phpinfo")
            || BACKUP_SUFFIXES.iter().any(|suffix| last.ends_with(suffix));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_table() {
        let presets = Presets::new(&[Preset::Spring, Preset::Laravel, Preset::Php]);
        let none = Declared::default();
        let headers = HeaderMap::new();
        let check = |path: &str, declared: &Declared<'_>| {
            presets.check(path, &headers, &[], declared).map_err(|e| e.0)
        };
        assert_eq!(check("/actuator/env", &none), Err(Reason::PathNotDeclared));
        assert_eq!(check("/Actuator", &none), Err(Reason::PathNotDeclared));
        assert_eq!(check("/actuators", &none), Ok(()));
        assert_eq!(check("/index.php", &none), Err(Reason::PathNotDeclared));
        assert_eq!(check("/config.yml.bak", &none), Err(Reason::PathNotDeclared));
        assert_eq!(check("/telescope/requests", &none), Err(Reason::PathNotDeclared));
        let exact = Declared {
            path: true,
            ..Declared::default()
        };
        assert_eq!(check("/index.php", &exact), Ok(()));
        let mut headers = HeaderMap::new();
        headers.insert("x-http-method-override", "DELETE".parse().unwrap());
        assert_eq!(
            presets.check("/a", &headers, &[], &none).map_err(|e| e.0),
            Err(Reason::ParamUnknown)
        );
        for key in ["_method", ".method", "_method[]", " _method"] {
            let keys = vec![key.to_owned()];
            assert_eq!(
                presets
                    .check("/a", &HeaderMap::new(), &keys, &none)
                    .map_err(|e| e.0),
                Err(Reason::ParamUnknown),
                "{key}"
            );
        }
        let keys = vec!["_method".to_owned()];
        let declared = Declared {
            query: &["_method"],
            ..Declared::default()
        };
        assert_eq!(presets.check("/a", &HeaderMap::new(), &keys, &declared), Ok(()));
        assert_eq!(presets.forbidden_fields(), &["_method"]);
        assert_eq!(presets.describe().len(), 3);
    }
}
