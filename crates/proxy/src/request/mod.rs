//! Per-request handling: admission, forwarding, deny responses and the access log.

mod body;
mod body_flow;
mod conn_info;
mod deny;
mod forward;
mod handler;
mod outcome;
mod request_id;
mod summary;

pub(crate) use body::{UpstreamBody, upstream_full as upstream_full_body};
pub(crate) use conn_info::ConnInfo;
pub(crate) use handler::handle;
