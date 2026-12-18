//! OpenAPI 3.0/3.1 support: loading a spec with its local and relative `$ref`s, and
//! compiling its paths and methods into a [`RouteTree`].
//!
//! The only filesystem access is in [`load_spec`].
#![warn(missing_docs)]

mod body_check;
mod compiled_schema;
mod documents;
mod error;
mod head_check;
mod json_pointer;
mod operation;
mod operation_builder;
mod param_decode;
mod parameter;
mod path_template;
mod query_params;
mod request_body;
mod route_tree;
mod schema_bundle;
mod security;
mod segment_pattern;
mod server_prefixes;
mod spec;
mod spec_reader;
mod strict_json;

pub use body_check::{BodyKind, BodyPlan, MultipartCheck, multipart_reason};
pub use compiled_schema::{CompiledSchema, Shape};
pub use error::SpecError;
pub use head_check::{HeadInput, HeadOptions};
pub use operation::{Operation, OperationDetails};
pub use parameter::{Location, Parameter, Style};
pub use path_template::PathTemplate;
pub use request_body::{MediaEntry, RequestBody};
pub use route_tree::{RouteMatch, RouteTree};
pub use security::{Credential, Security};
pub use spec::Spec;
pub use spec_reader::{ReadFile, load_spec, load_spec_with};
