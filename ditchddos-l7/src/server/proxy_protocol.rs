use crate::config::ProxyProtocolMode;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::Instant;

const V1_PREFIX: &[u8] = b"PROXY ";
/// The longest valid v1 line, CRLF included.
const V1_MAX: usize = 107;
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const V2_FIXED: usize = 16;
/// Room for the TLVs load balancers add, well below the 64 KiB the format allows.
const V2_MAX_PAYLOAD: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub(crate) enum ProxyHeaderError {
    #[error("the connection did not start with a PROXY protocol header")]
    Missing,
    #[error("malformed PROXY protocol header")]
    Malformed,
    #[error("the PROXY protocol header did not arrive in time")]
    Timeout,
    #[error("the connection closed before the PROXY protocol header ended")]
    Closed,
    #[error("reading the PROXY protocol header failed: {0}")]
    Io(String),
}

/// `Some` once the header is complete: the client it names, if any, and its length.
pub(crate) type Parsed = Option<(Option<SocketAddr>, usize)>;

pub(crate) fn parse(buf: &[u8], mode: ProxyProtocolMode) -> Result<Parsed, ProxyHeaderError> {
    let v1 = matches!(mode, ProxyProtocolMode::V1 | ProxyProtocolMode::Any);
    let v2 = matches!(mode, ProxyProtocolMode::V2 | ProxyProtocolMode::Any);
    let prefix_of = |signature: &[u8]| {
        let shared = buf.len().min(signature.len());
        buf[..shared] == signature[..shared]
    };

    if v2 && prefix_of(V2_SIGNATURE) {
        return parse_v2(buf);
    }
    if v1 && prefix_of(V1_PREFIX) {
        return parse_v1(buf);
    }
    Err(ProxyHeaderError::Missing)
}

fn parse_v1(buf: &[u8]) -> Result<Parsed, ProxyHeaderError> {
    let Some(end) = buf
        .windows(2)
        .take(V1_MAX - 1)
        .position(|pair| pair == b"\r\n")
    else {
        return if buf.len() >= V1_MAX {
            Err(ProxyHeaderError::Malformed)
        } else {
            Ok(None)
        };
    };
    let line =
        std::str::from_utf8(&buf[V1_PREFIX.len()..end]).map_err(|_| ProxyHeaderError::Malformed)?;
    let fields: Vec<&str> = line.split(' ').collect();
    let client = match fields.as_slice() {
        ["UNKNOWN", ..] => None,
        [
            family @ ("TCP4" | "TCP6"),
            source,
            _destination,
            source_port,
            _destination_port,
        ] => {
            let ip: IpAddr = source.parse().map_err(|_| ProxyHeaderError::Malformed)?;
            if ip.is_ipv4() != (*family == "TCP4") {
                return Err(ProxyHeaderError::Malformed);
            }
            let port = source_port
                .parse()
                .map_err(|_| ProxyHeaderError::Malformed)?;
            Some(SocketAddr::new(ip, port))
        }
        _ => return Err(ProxyHeaderError::Malformed),
    };
    Ok(Some((client, end + 2)))
}

fn parse_v2(buf: &[u8]) -> Result<Parsed, ProxyHeaderError> {
    if buf.len() < V2_FIXED {
        return Ok(None);
    }
    let (version, command) = (buf[12] >> 4, buf[12] & 0x0f);
    let length = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if version != 2 || command > 1 || length > V2_MAX_PAYLOAD {
        return Err(ProxyHeaderError::Malformed);
    }
    let total = V2_FIXED + length;
    if buf.len() < total {
        return Ok(None);
    }

    let payload = &buf[V2_FIXED..total];
    let port = |at: usize| u16::from_be_bytes([payload[at], payload[at + 1]]);
    // LOCAL is the proxy's own health check, and other families carry no client address.
    let client = match (command, buf[13]) {
        (1, 0x11) if length >= 12 => {
            let ip = Ipv4Addr::new(payload[0], payload[1], payload[2], payload[3]);
            Some(SocketAddr::new(ip.into(), port(8)))
        }
        (1, 0x21) if length >= 36 => {
            let octets: [u8; 16] = payload[..16]
                .try_into()
                .map_err(|_| ProxyHeaderError::Malformed)?;
            Some(SocketAddr::new(Ipv6Addr::from(octets).into(), port(32)))
        }
        (1, 0x11 | 0x21) => return Err(ProxyHeaderError::Malformed),
        _ => None,
    };
    Ok(Some((client, total)))
}

/// Reads the header and returns the client it names with whatever followed it in the same reads.
pub(crate) async fn read_header<IO: AsyncRead + Unpin>(
    io: &mut IO,
    mode: ProxyProtocolMode,
    deadline: Instant,
) -> Result<(Option<SocketAddr>, Vec<u8>), ProxyHeaderError> {
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0; 512];
    loop {
        if let Some((client, consumed)) = parse(&buf, mode)? {
            buf.drain(..consumed);
            return Ok((client, buf));
        }
        let read = tokio::time::timeout_at(deadline, io.read(&mut chunk))
            .await
            .map_err(|_| ProxyHeaderError::Timeout)?
            .map_err(|err| ProxyHeaderError::Io(err.to_string()))?;
        if read == 0 {
            return Err(ProxyHeaderError::Closed);
        }
        buf.extend_from_slice(&chunk[..read]);
    }
}

/// Replays bytes read past the PROXY header before reading on.
pub(crate) struct Rewind<IO> {
    prefix: Vec<u8>,
    offset: usize,
    inner: IO,
}

impl<IO> Rewind<IO> {
    pub(crate) const fn new(inner: IO, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            offset: 0,
            inner,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Rewind<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.offset < self.prefix.len() {
            let take = (self.prefix.len() - self.offset).min(buf.remaining());
            let start = self.offset;
            buf.put_slice(&self.prefix[start..start + take]);
            self.offset += take;
            if self.offset == self.prefix.len() {
                self.prefix = Vec::new();
                self.offset = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Rewind<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;

    fn addr(raw: &str) -> SocketAddr {
        raw.parse().expect("addr")
    }

    fn v2(command: u8, family: u8, payload: &[u8]) -> Vec<u8> {
        let mut header = V2_SIGNATURE.to_vec();
        header.push(0x20 | command);
        header.push(family);
        header.extend_from_slice(&u16::try_from(payload.len()).expect("len").to_be_bytes());
        header.extend_from_slice(payload);
        header
    }

    fn v2_tcp4() -> Vec<u8> {
        let mut payload = vec![203, 0, 113, 9, 192, 0, 2, 1];
        payload.extend_from_slice(&5000u16.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());
        payload.extend_from_slice(&[0x03, 0x00, 0x04, 1, 2, 3, 4]);
        v2(1, 0x11, &payload)
    }

    async fn read(
        input: Vec<u8>,
        chunk: usize,
        mode: ProxyProtocolMode,
    ) -> Result<(Option<SocketAddr>, Vec<u8>), ProxyHeaderError> {
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            for piece in input.chunks(chunk) {
                client.write_all(piece).await.expect("write");
                tokio::task::yield_now().await;
            }
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        read_header(&mut server, mode, deadline).await
    }

    #[tokio::test]
    async fn v1_names_the_client_and_keeps_what_follows() {
        let input = b"PROXY TCP4 203.0.113.9 192.0.2.1 5000 443\r\nGET / HTTP/1.1\r\n".to_vec();

        for chunk in [1, 7, 512] {
            let (client, rest) = read(input.clone(), chunk, ProxyProtocolMode::V1)
                .await
                .expect("header");
            assert_eq!(client, Some(addr("203.0.113.9:5000")));
            assert!(b"GET / HTTP/1.1\r\n".starts_with(&rest), "{chunk}");
        }
    }

    #[tokio::test]
    async fn v1_reads_ipv6_and_unknown() {
        let ipv6 = b"PROXY TCP6 2001:db8::9 2001:db8::1 5000 443\r\n".to_vec();
        let unknown = b"PROXY UNKNOWN\r\n".to_vec();

        assert_eq!(
            read(ipv6, 512, ProxyProtocolMode::Any).await.expect("v6").0,
            Some(addr("[2001:db8::9]:5000"))
        );
        assert_eq!(
            read(unknown, 512, ProxyProtocolMode::V1)
                .await
                .expect("unknown")
                .0,
            None
        );
    }

    #[tokio::test]
    async fn v2_names_the_client_skips_tlvs_and_accepts_local() {
        let mut input = v2_tcp4();
        input.extend_from_slice(b"\x16\x03\x01");

        let (client, rest) = read(input, 5, ProxyProtocolMode::V2).await.expect("header");
        assert_eq!(client, Some(addr("203.0.113.9:5000")));
        assert!(b"\x16\x03\x01".starts_with(&rest));

        let local = read(v2(0, 0x00, &[]), 512, ProxyProtocolMode::Any)
            .await
            .expect("local");
        assert_eq!(local.0, None);
    }

    #[tokio::test]
    async fn v2_reads_ipv6() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&"2001:db8::9".parse::<Ipv6Addr>().expect("ip").octets());
        payload.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().expect("ip").octets());
        payload.extend_from_slice(&5000u16.to_be_bytes());
        payload.extend_from_slice(&443u16.to_be_bytes());

        let (client, _) = read(v2(1, 0x21, &payload), 512, ProxyProtocolMode::V2)
            .await
            .expect("header");

        assert_eq!(client, Some(addr("[2001:db8::9]:5000")));
    }

    #[tokio::test]
    async fn the_wrong_version_or_no_header_is_refused() {
        assert_eq!(
            read(v2_tcp4(), 512, ProxyProtocolMode::V1).await.err(),
            Some(ProxyHeaderError::Missing)
        );
        assert_eq!(
            read(
                b"PROXY TCP4 1.1.1.1 1.1.1.1 1 1\r\n".to_vec(),
                512,
                ProxyProtocolMode::V2
            )
            .await
            .err(),
            Some(ProxyHeaderError::Missing)
        );
        assert_eq!(
            read(b"GET / HTTP/1.1\r\n".to_vec(), 512, ProxyProtocolMode::Any)
                .await
                .err(),
            Some(ProxyHeaderError::Missing)
        );
    }

    #[tokio::test]
    async fn malformed_and_oversized_headers_are_refused() {
        for input in [
            b"PROXY TCP4 2001:db8::9 192.0.2.1 5000 443\r\n".to_vec(),
            b"PROXY TCP4 203.0.113.9 192.0.2.1 99999 443\r\n".to_vec(),
            b"PROXY TCP4 203.0.113.9\r\n".to_vec(),
            [b"PROXY TCP4 ".as_slice(), &[b'1'; 200]].concat(),
            v2(1, 0x11, &[0; 4]),
            v2(1, 0x11, &vec![0; V2_MAX_PAYLOAD + 1]),
        ] {
            assert_eq!(
                read(input.clone(), 512, ProxyProtocolMode::Any).await.err(),
                Some(ProxyHeaderError::Malformed),
                "{:?}",
                String::from_utf8_lossy(&input)
            );
        }
    }

    #[tokio::test]
    async fn a_stalled_or_closed_header_is_refused() {
        let (_client, mut server) = tokio::io::duplex(64);
        let deadline = Instant::now() + Duration::from_millis(50);
        assert_eq!(
            read_header(&mut server, ProxyProtocolMode::Any, deadline)
                .await
                .err(),
            Some(ProxyHeaderError::Timeout)
        );

        assert_eq!(
            read(b"PROXY TCP4".to_vec(), 512, ProxyProtocolMode::Any)
                .await
                .err(),
            Some(ProxyHeaderError::Closed)
        );
    }

    #[tokio::test]
    async fn rewind_replays_the_prefix_then_reads_on() {
        let (mut client, server) = tokio::io::duplex(64);
        client.write_all(b" world").await.expect("write");
        drop(client);
        let mut rewound = Rewind::new(server, b"hello".to_vec());

        let mut out = String::new();
        rewound.read_to_string(&mut out).await.expect("read");

        assert_eq!(out, "hello world");
    }
}
