//! The `cms: wordpress` profile: which area a request reaches, and how PHP and WordPress
//! read its path and parameters.

mod author;
mod cms_area;
mod forbidden_fields;
mod profile;
mod query_vars;
mod script_path;

pub(crate) use author::author_refused;
pub use cms_area::CmsArea;
pub(crate) use forbidden_fields::forbidden_fields;
pub(crate) use profile::WordpressProfile;
pub(crate) use script_path::{script_path, wordpress_path};
