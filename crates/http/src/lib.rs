//! Pure HTTP request handling: path normalization, framing and authority checks, query,
//! cookie and media type parsing, how PHP reads variable names and bodies, reading
//! client addresses from forwarding headers, removing hop-by-hop headers and regenerating
//! `X-Forwarded-*`/`Forwarded` for the upstream.
#![warn(missing_docs)]

mod cookie;
mod forwarded;
mod forwarding_headers;
mod framing;
mod hop_by_hop;
mod hop_list;
mod media_type;
mod multipart;
mod multipart_headers;
mod normalized_path;
mod php_content_type;
mod php_disposition;
mod php_name_scanner;
mod php_var_name;
mod proto;
mod proxy_header;
mod query;
mod request_authority;
mod single_ip;
mod upgrade;
mod x_forwarded_for;

pub use cookie::cookie_pairs;
pub use forwarded::forwarded_for_hops;
pub use forwarding_headers::ForwardingHeaders;
pub use framing::{FramingError, check_framing, closes_connection};
pub use hop_by_hop::remove_hop_by_hop;
pub use hop_list::MAX_HOPS;
pub use media_type::MediaType;
pub use multipart::{MultipartError, MultipartEvent, MultipartScanner};
pub use multipart_headers::PartHeaders;
pub use normalized_path::{NormalizedPath, NotCanonical};
pub use php_content_type::{php_boundary, php_essence};
pub use php_disposition::php_disposition_name;
pub use php_name_scanner::{Overlong, PHP_NAME_CAP, PhpNameScanner};
pub use php_var_name::{PhpVar, lenient_decode, php_query_vars, php_var_name};
pub use proto::Proto;
pub use proxy_header::{
    PROXY_V1_MAX, PROXY_V2_MAX_BODY, PROXY_V2_SIGNATURE, ProxyAddress, ProxyHeaderError, parse_proxy_v1,
    parse_proxy_v2, proxy_v2_body_len,
};
pub use query::{MAX_QUERY_PAIRS, QueryError, QueryPair, form_decode, parse_query};
pub use request_authority::{AuthorityError, request_authority};
pub use single_ip::single_ip_header;
pub use upgrade::is_upgrade_request;
pub use x_forwarded_for::x_forwarded_for_hops;
