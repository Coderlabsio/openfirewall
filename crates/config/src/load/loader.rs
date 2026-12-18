use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde_norway::Value;

use super::expand::Expander;
use super::include::resolve_includes;
use super::reader::read_limited;
use crate::model::{GlobalFile, ListenerTls, Policy, Site, SitesFile};
use crate::{Config, ConfigError, validate};

/// Largest config file accepted.
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;
const SUPPORTED_VERSION: u32 = 1;

/// Loads and validates the configuration, reading `${ENV:…}` from the process environment.
///
/// # Errors
/// Returns [`ConfigError`] if a file cannot be read or parsed, or the result breaks a rule.
pub fn load(path: &Path) -> Result<Config, ConfigError> {
    load_with_env(path, &|name| std::env::var(name).ok())
}

/// Like [`load`], with an injected environment lookup.
///
/// # Errors
/// Returns [`ConfigError`] if a file cannot be read or parsed, or the result breaks a rule.
pub fn load_with_env(path: &Path, env: &dyn Fn(&str) -> Option<String>) -> Result<Config, ConfigError> {
    let path = std::path::absolute(path).map_err(|source| ConfigError::Io {
        path: path.to_owned(),
        source,
    })?;
    let mut files = vec![path.clone()];
    let global: GlobalFile = read_file(&path, env, &mut files)?;
    check_version(&path, global.version)?;

    let mut sites = global.sites;
    resolve_site_paths(&mut sites, parent(&path));
    for include in resolve_includes(parent(&path), &global.include)? {
        if include == path {
            continue;
        }
        files.push(include.clone());
        let file: SitesFile = read_file(&include, env, &mut files)?;
        check_version(&include, file.version)?;
        let mut included = file.sites;
        resolve_site_paths(&mut included, parent(&include));
        sites.extend(included);
    }

    let mut responses = global.responses;
    for template in responses.templates.values_mut() {
        template.file = parent(&path).join(&template.file);
    }
    let mut listeners = global.listeners;
    for listener in &mut listeners {
        if let ListenerTls::On(settings) = &mut listener.tls
            && let Some(ca_file) = settings.client_auth.ca_file.as_mut()
        {
            *ca_file = parent(&path).join(&*ca_file);
        }
    }
    let mut upstreams = global.upstreams;
    for upstream in upstreams.values_mut() {
        if let Some(ca_file) = upstream.tls.ca_file.as_mut() {
            *ca_file = parent(&path).join(&*ca_file);
        }
    }
    let config = Config {
        listeners,
        client_ip: global.client_ip,
        upstreams,
        defaults: global.defaults,
        responses,
        logging: global.logging,
        certificates: global.certificates,
        admin: global.admin,
        sites,
        files,
    };
    let violations = validate(&config);
    if violations.is_empty() {
        Ok(config)
    } else {
        Err(ConfigError::Invalid { violations })
    }
}

fn read_file<T: DeserializeOwned>(
    path: &Path,
    env: &dyn Fn(&str) -> Option<String>,
    files: &mut Vec<PathBuf>,
) -> Result<T, ConfigError> {
    let text = read_limited(path, MAX_CONFIG_FILE_BYTES)?;
    let mut value: Value = serde_norway::from_str(&text).map_err(|source| ConfigError::Yaml {
        path: path.to_owned(),
        source,
    })?;
    let mut expander = Expander {
        base_dir: parent(path),
        env,
        files_read: Vec::new(),
    };
    expander
        .expand_value(&mut value)
        .map_err(|source| ConfigError::Expand {
            path: path.to_owned(),
            source,
        })?;
    files.append(&mut expander.files_read);
    serde_path_to_error::deserialize(value).map_err(|error| ConfigError::Field {
        path: path.to_owned(),
        field: error.path().to_string(),
        source: error.into_inner(),
    })
}

fn check_version(path: &Path, found: u32) -> Result<(), ConfigError> {
    if found == SUPPORTED_VERSION {
        Ok(())
    } else {
        Err(ConfigError::UnsupportedVersion {
            path: path.to_owned(),
            found,
        })
    }
}

/// Makes certificate and spec paths absolute, relative to the file that declares the site.
fn resolve_site_paths(sites: &mut [Site], base_dir: &Path) {
    for site in sites {
        if let Some(tls) = site.tls.as_mut() {
            tls.cert_file = base_dir.join(&tls.cert_file);
            tls.key_file = base_dir.join(&tls.key_file);
        }
        let openapi = match &mut site.policy {
            Policy::Api { openapi, .. }
            | Policy::Web {
                openapi: Some(openapi),
                ..
            } => Some(openapi),
            _ => None,
        };
        if let Some(openapi) = openapi {
            openapi.spec = base_dir.join(&openapi.spec);
        }
    }
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(Path::new("/"))
}
