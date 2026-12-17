//! Pure HTTP request handling: path normalization, framing and authority checks, reading
//! client addresses from forwarding headers, removing hop-by-hop headers and regenerating
//! `X-Forwarded-*`/`Forwarded` for the upstream.
#![warn(missing_docs)]

mod forwarded;
mod forwarding_headers;
mod framing;
mod hop_by_hop;
mod hop_list;
mod normalized_path;
mod proto;
mod request_authority;
mod single_ip;
mod upgrade;
mod x_forwarded_for;

pub use forwarded::forwarded_for_hops;
pub use forwarding_headers::ForwardingHeaders;
pub use framing::{FramingError, check_framing, closes_connection};
pub use hop_by_hop::remove_hop_by_hop;
pub use hop_list::MAX_HOPS;
pub use normalized_path::{NormalizedPath, NotCanonical};
pub use proto::Proto;
pub use request_authority::{AuthorityError, request_authority};
pub use single_ip::single_ip_header;
pub use upgrade::is_upgrade_request;
pub use x_forwarded_for::x_forwarded_for_hops;
