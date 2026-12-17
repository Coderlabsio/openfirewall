//! Pure HTTP header handling: reading client addresses from forwarding headers, removing
//! hop-by-hop headers and regenerating `X-Forwarded-*`/`Forwarded` for the upstream.
#![warn(missing_docs)]

mod forwarded;
mod forwarding_headers;
mod hop_by_hop;
mod hop_list;
mod proto;
mod single_ip;
mod upgrade;
mod x_forwarded_for;

pub use forwarded::forwarded_for_hops;
pub use forwarding_headers::ForwardingHeaders;
pub use hop_by_hop::remove_hop_by_hop;
pub use hop_list::MAX_HOPS;
pub use proto::Proto;
pub use single_ip::single_ip_header;
pub use upgrade::is_upgrade_request;
pub use x_forwarded_for::x_forwarded_for_hops;
