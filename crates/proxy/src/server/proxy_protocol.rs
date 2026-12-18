use std::io;
use std::net::SocketAddr;

use openfirewall_http::{
    PROXY_V1_MAX, PROXY_V2_SIGNATURE, ProxyHeaderError, parse_proxy_v1, parse_proxy_v2, proxy_v2_body_len,
};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

/// Reads a PROXY protocol header, and nothing past it: the rest of the stream is the
/// client's (TLS or HTTP). `Ok(None)` when the header carries no address (`UNKNOWN`,
/// `LOCAL`); the caller bounds the time spent.
pub(crate) async fn read_proxy_header(stream: &mut TcpStream) -> io::Result<Option<SocketAddr>> {
    let mut start = [0u8; 5];
    stream.read_exact(&mut start).await?;
    let parsed = if &start == b"PROXY" {
        let mut line = start.to_vec();
        // One byte at a time, so nothing after the CRLF is consumed.
        while !line.ends_with(b"\n") && line.len() < PROXY_V1_MAX {
            line.push(stream.read_u8().await?);
        }
        parse_proxy_v1(&line)
    } else if start == PROXY_V2_SIGNATURE[..5] {
        let mut prefix = [0u8; 16];
        prefix[..5].copy_from_slice(&start);
        stream.read_exact(&mut prefix[5..]).await?;
        let mut body = vec![0u8; proxy_v2_body_len(&prefix).map_err(invalid)?];
        stream.read_exact(&mut body).await?;
        parse_proxy_v2(&prefix, &body)
    } else {
        Err(ProxyHeaderError::Malformed)
    };
    parsed.map_err(invalid)
}

fn invalid(error: ProxyHeaderError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}
