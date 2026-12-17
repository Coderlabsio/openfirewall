//! Deny responses: the status, headers and body OpenFirewall answers a denied request with,
//! chosen per site and reason class, with bodies rendered from logic-free templates.
//!
//! The only filesystem access is in [`load_templates`].
#![warn(missing_docs)]

mod deny_policy;
mod error;
mod escape;
mod render_context;
mod rendered_response;
mod template;
mod template_loader;
mod variable;

pub use deny_policy::DenyPolicy;
pub use error::ResponsesError;
pub use render_context::RenderContext;
pub use rendered_response::RenderedResponse;
pub use template::Template;
pub use template_loader::{Templates, load_templates};
