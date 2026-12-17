//! Scalar config values parsed into types that cannot hold invalid states.

mod byte_size;
mod host_pattern;
mod human_duration;
mod target_url;
mod upstream_ref;

pub use byte_size::{ByteSize, ByteSizeError};
pub use host_pattern::{HostPattern, HostPatternError, HostPatternKind};
pub use human_duration::{HumanDuration, HumanDurationError};
pub use target_url::{TargetUrl, TargetUrlError};
pub use upstream_ref::UpstreamRef;
