//! OpenAPI 3.0/3.1 support: loading a spec with its local and relative `$ref`s, and
//! compiling its paths and methods into a [`RouteTree`].
//!
//! The only filesystem access is in [`load_spec`].
#![warn(missing_docs)]

mod documents;
mod error;
mod json_pointer;
mod operation;
mod path_template;
mod route_tree;
mod segment_pattern;
mod server_prefixes;
mod spec;
mod spec_reader;

pub use error::SpecError;
pub use operation::Operation;
pub use path_template::PathTemplate;
pub use route_tree::{RouteMatch, RouteTree};
pub use spec::Spec;
pub use spec_reader::{ReadFile, load_spec, load_spec_with};
