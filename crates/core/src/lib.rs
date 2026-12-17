//! Shared domain types for OpenFirewall: decisions, reasons, modes and host names.
#![warn(missing_docs)]

mod decision;
mod host_name;
mod mode;
mod reason;
mod reason_class;
mod site_id;

pub use decision::Decision;
pub use host_name::{HostName, HostNameError};
pub use mode::Mode;
pub use reason::Reason;
pub use reason_class::ReasonClass;
pub use site_id::SiteId;
