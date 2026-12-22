use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, ETAG, HOST,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED, LOCATION, USER_AGENT,
};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const TOTAL_TIMEOUT: Duration = Duration::from_secs(300);
pub const MAX_REDIRECTS: usize = 3;
pub const MAX_LINE_BYTES: usize = 4096;
const CLIENT_NAME: &str = concat!("ditchddos/", env!("CARGO_PKG_VERSION"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

impl FeedUrl {
    pub fn parse(url: &str) -> Result<Self, String> {
        let (https, rest) = if let Some(rest) = url.strip_prefix("https://") {
            (true, rest)
        } else if let Some(rest) = url.strip_prefix("http://") {
            (false, rest)
        } else {
            return Err(format!("`{url}` is not an http:// or https:// URL"));
        };
        let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
        let (authority, path) = match rest.find(['/', '?']) {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        if authority.contains('@') {
            return Err("credentials in the URL are not supported".to_string());
        }
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
            let (host, after) = bracketed
                .split_once(']')
                .ok_or_else(|| format!("`{url}` has an unclosed IPv6 address"))?;
            host.parse::<std::net::Ipv6Addr>()
                .map_err(|_| format!("`{host}` is not an IPv6 address"))?;
            let port = match after.strip_prefix(':') {
                Some(port) => parse_port(port)?,
                None if after.is_empty() => default_port,
                None => return Err(format!("`{url}` has text after the address")),
            };
            (host.to_string(), port)
        } else {
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) => (host, parse_port(port)?),
                None => (authority, default_port),
            };
            let valid = !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
            if !valid {
                return Err(format!("`{url}` has no usable host"));
            }
            (host.to_string(), port)
        };
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_string()
        };
        if path.bytes().any(|b| b.is_ascii_control() || b == b' ') {
            return Err(format!(
                "`{url}` has spaces or control characters in its path"
            ));
        }
        Ok(Self {
            https,
            host: host.to_ascii_lowercase(),
            port,
            path,
        })
    }

    fn join(&self, location: &str) -> Result<Self, String> {
        let location = location.trim();
        if location.starts_with("http://") || location.starts_with("https://") {
            return Self::parse(location);
        }
        let scheme = if self.https { "https" } else { "http" };
        if let Some(rest) = location.strip_prefix("//") {
            return Self::parse(&format!("{scheme}://{rest}"));
        }
        let path = if location.starts_with('/') {
            location.to_string()
        } else {
            let base = self.path.split('?').next().unwrap_or("/");
            let directory = &base[..=base.rfind('/').unwrap_or(0)];
            format!("{directory}{location}")
        };
        Self::parse(&format!("{scheme}://{}{path}", self.authority()))
    }

    fn authority(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let default_port = if self.https { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn parse_port(raw: &str) -> Result<u16, String> {
    raw.parse::<u16>()
        .ok()
        .filter(|port| *port > 0 && raw.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| format!("`{raw}` is not a port"))
}

/// From the last download, so that an unchanged list costs a `304`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Validators {
    pub etag: Option<String>,
    pub last_modified: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fetched {
    NotModified,
    Body {
        validators: Validators,
        /// What the body decoded to.
        bytes: u64,
    },
}

#[derive(Clone)]
pub struct Fetcher {
    tls: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for Fetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fetcher").finish_non_exhaustive()
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

impl Fetcher {
    pub fn new() -> Result<Self, String> {
        let config = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|err| err.to_string())?
            .with_root_certificates(crate::tls::system_root_store())
            .with_no_client_auth();
        Ok(Self::with_tls_config(Arc::new(config)))
    }

    /// Tests trust their own certificate authority through this.
    #[must_use]
    pub fn with_tls_config(mut config: Arc<rustls::ClientConfig>) -> Self {
        Arc::make_mut(&mut config).alpn_protocols = vec![b"http/1.1".to_vec()];
        Self { tls: config }
    }

    /// Streams the decoded body into `sink`, never holding it whole.
    pub async fn fetch(
        &self,
        url: &FeedUrl,
        allow_insecure: bool,
        validators: &Validators,
        max_bytes: u64,
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<Fetched, String> {
        self.fetch_accepting(
            "text/plain, */*",
            url,
            allow_insecure,
            validators,
            max_bytes,
            sink,
        )
        .await
    }

    pub async fn fetch_accepting(
        &self,
        accept: &'static str,
        url: &FeedUrl,
        allow_insecure: bool,
        validators: &Validators,
        max_bytes: u64,
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<Fetched, String> {
        tokio::time::timeout(
            TOTAL_TIMEOUT,
            self.follow(accept, url, allow_insecure, validators, max_bytes, sink),
        )
        .await
        .map_err(|_| format!("no complete answer within {} s", TOTAL_TIMEOUT.as_secs()))?
    }

    async fn follow(
        &self,
        accept: &'static str,
        url: &FeedUrl,
        allow_insecure: bool,
        validators: &Validators,
        max_bytes: u64,
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<Fetched, String> {
        let mut url = url.clone();
        if !url.https && !allow_insecure {
            return Err("only HTTPS is fetched unless `allow_insecure` is true".to_string());
        }
        for redirects in 0..=MAX_REDIRECTS {
            let response = self.request(&url, validators, accept).await?;
            let status = response.status();
            if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
                let location = response
                    .headers()
                    .get(LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .ok_or_else(|| format!("{status} without a Location"))?;
                let next = url.join(location)?;
                if url.https && !next.https {
                    return Err(format!("refused a redirect from HTTPS to `{location}`"));
                }
                if redirects == MAX_REDIRECTS {
                    return Err(format!("more than {MAX_REDIRECTS} redirects"));
                }
                url = next;
                continue;
            }
            return match status {
                StatusCode::NOT_MODIFIED => Ok(Fetched::NotModified),
                StatusCode::OK => stream_body(response, max_bytes, sink).await,
                other => Err(format!("the server answered {other}")),
            };
        }
        unreachable!("the loop returns on its last turn")
    }

    async fn request(
        &self,
        url: &FeedUrl,
        validators: &Validators,
        accept: &'static str,
    ) -> Result<http::Response<Incoming>, String> {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(&url.path)
            .header(HOST, url.authority())
            .header(USER_AGENT, CLIENT_NAME)
            .header(ACCEPT, accept)
            .header(ACCEPT_ENCODING, "gzip")
            .header(CONNECTION, "close");
        if let Some(etag) = &validators.etag {
            request = request.header(IF_NONE_MATCH, etag);
        }
        if let Some(last_modified) = &validators.last_modified {
            request = request.header(IF_MODIFIED_SINCE, last_modified);
        }
        let request = request
            .body(Full::new(Bytes::new()))
            .map_err(|err| err.to_string())?;
        self.send(url, request).await
    }

    /// One request to an API, without redirects. The caller sets the time limit.
    pub(crate) async fn call(
        &self,
        method: Method,
        url: &FeedUrl,
        headers: &[(http::HeaderName, String)],
        body: Bytes,
        max_bytes: usize,
    ) -> Result<(StatusCode, Vec<u8>), String> {
        let mut request = Request::builder()
            .method(method)
            .uri(&url.path)
            .header(HOST, url.authority())
            .header(USER_AGENT, CLIENT_NAME)
            .header(ACCEPT, "application/json")
            .header(CONNECTION, "close");
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let request = request
            .body(Full::new(body))
            .map_err(|err| err.to_string())?;
        let response = self.send(url, request).await?;
        let status = response.status();
        let body = Limited::new(response.into_body(), max_bytes)
            .collect()
            .await
            .map_err(|err| format!("{}: {err}", url.authority()))?;
        Ok((status, body.to_bytes().to_vec()))
    }

    async fn send(
        &self,
        url: &FeedUrl,
        request: Request<Full<Bytes>>,
    ) -> Result<http::Response<Incoming>, String> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, self.connect(url))
            .await
            .map_err(|_| {
                format!(
                    "no connection to {} within {} s",
                    url.authority(),
                    CONNECT_TIMEOUT.as_secs()
                )
            })??;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|err| err.to_string())?;
        tokio::spawn(async move {
            let _ = connection.await;
        });

        sender
            .send_request(request)
            .await
            .map_err(|err| format!("{}: {err}", url.authority()))
    }

    async fn connect(&self, url: &FeedUrl) -> Result<Box<dyn Stream>, String> {
        let tcp = crate::net::connect_tcp_outbound(&url.host, url.port)
            .await
            .map_err(|err| format!("cannot connect to {}: {err}", url.authority()))?;
        let _ = tcp.set_nodelay(true);
        if !url.https {
            return Ok(Box::new(tcp));
        }
        let name = match url.host.parse::<IpAddr>() {
            Ok(ip) => ServerName::IpAddress(ip.into()),
            Err(_) => ServerName::try_from(url.host.clone())
                .map_err(|_| format!("`{}` is not a TLS server name", url.host))?,
        };
        let tls = TlsConnector::from(Arc::clone(&self.tls))
            .connect(name, tcp)
            .await
            .map_err(|err| format!("TLS with {} failed: {err}", url.authority()))?;
        Ok(Box::new(tls))
    }
}

fn header_text(headers: &HeaderMap, name: http::HeaderName) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .map(str::to_owned)
}

async fn stream_body(
    response: http::Response<Incoming>,
    max_bytes: u64,
    sink: &mut (dyn FnMut(&[u8]) + Send),
) -> Result<Fetched, String> {
    let headers = response.headers();
    let validators = Validators {
        etag: header_text(headers, ETAG),
        last_modified: header_text(headers, LAST_MODIFIED),
    };
    let gzip = match header_text(headers, CONTENT_ENCODING).as_deref() {
        None | Some("identity") => false,
        Some(encoding) if encoding.eq_ignore_ascii_case("gzip") => true,
        Some(other) => return Err(format!("unsupported Content-Encoding `{other}`")),
    };
    let too_large = || format!("the list is larger than `max_bytes` ({max_bytes})");
    let declared =
        header_text(headers, CONTENT_LENGTH).and_then(|length| length.parse::<u64>().ok());
    if declared.is_some_and(|length| length > max_bytes) {
        return Err(too_large());
    }

    let mut body = response.into_body();
    let mut wire = 0u64;
    let out = Bounded {
        decoded: 0,
        max_bytes,
        sink,
    };
    // Writes its output in slices of its own buffer, so a small frame that expands a thousand
    // times is stopped at `max_bytes` instead of being decoded whole first.
    let mut writer: Box<dyn DecodedWriter + '_> = if gzip {
        Box::new(flate2::write::GzDecoder::new(out))
    } else {
        Box::new(out)
    };
    let damaged = |err: std::io::Error| {
        if err.kind() == std::io::ErrorKind::FileTooLarge {
            too_large()
        } else {
            format!("the gzip body is damaged: {err}")
        }
    };
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|err| format!("the download broke off: {err}"))?;
        let Ok(chunk) = frame.into_data() else {
            continue;
        };
        wire += chunk.len() as u64;
        if wire > max_bytes {
            return Err(too_large());
        }
        writer.write_all(&chunk).map_err(damaged)?;
    }
    let decoded = writer.finish().map_err(damaged)?;
    Ok(Fetched::Body {
        validators,
        bytes: decoded,
    })
}

struct Bounded<'a> {
    decoded: u64,
    max_bytes: u64,
    sink: &'a mut (dyn FnMut(&[u8]) + Send),
}

trait DecodedWriter: std::io::Write + Send {
    /// Ends the stream and returns how many decoded bytes were delivered.
    fn finish(self: Box<Self>) -> std::io::Result<u64>;
}

impl DecodedWriter for Bounded<'_> {
    fn finish(self: Box<Self>) -> std::io::Result<u64> {
        Ok(self.decoded)
    }
}

impl DecodedWriter for flate2::write::GzDecoder<Bounded<'_>> {
    fn finish(self: Box<Self>) -> std::io::Result<u64> {
        Ok((*self).finish()?.decoded)
    }
}

impl std::io::Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.decoded += buf.len() as u64;
        if self.decoded > self.max_bytes {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        (self.sink)(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Splits a stream into lines without holding more than one, and counts lines over the limit,
/// which are skipped.
#[derive(Debug, Default)]
pub struct Lines {
    pending: Vec<u8>,
    skipping: bool,
    pub too_long: usize,
}

impl Lines {
    pub fn push(&mut self, mut chunk: &[u8], each: &mut impl FnMut(&[u8])) {
        while !chunk.is_empty() {
            match chunk.iter().position(|&b| b == b'\n') {
                Some(end) => {
                    self.take(&chunk[..end], each, true);
                    chunk = &chunk[end + 1..];
                }
                None => {
                    self.take(chunk, each, false);
                    return;
                }
            }
        }
    }

    fn take(&mut self, part: &[u8], each: &mut impl FnMut(&[u8]), ends: bool) {
        if !self.skipping {
            if self.pending.len() + part.len() > MAX_LINE_BYTES {
                self.skipping = true;
                self.too_long += 1;
                self.pending.clear();
            } else if ends && self.pending.is_empty() {
                each(part);
            } else {
                self.pending.extend_from_slice(part);
                if ends {
                    each(&self.pending);
                    self.pending.clear();
                }
            }
        }
        if ends {
            self.skipping = false;
        }
    }

    pub fn finish(&mut self, each: &mut impl FnMut(&[u8])) {
        if !self.skipping && !self.pending.is_empty() {
            each(&self.pending);
        }
        self.pending.clear();
        self.skipping = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_parse_into_host_port_and_path() {
        let url = FeedUrl::parse("https://Lists.Example:8443/a/b.txt?x=1#frag").expect("url");
        assert_eq!(
            url,
            FeedUrl {
                https: true,
                host: "lists.example".into(),
                port: 8443,
                path: "/a/b.txt?x=1".into(),
            }
        );
        assert_eq!(url.authority(), "lists.example:8443");
        let v6 = FeedUrl::parse("http://[::1]:8080").expect("v6");
        assert_eq!(
            (v6.host.as_str(), v6.port, v6.path.as_str()),
            ("::1", 8080, "/")
        );
        assert_eq!(v6.authority(), "[::1]:8080");
        assert_eq!(
            FeedUrl::parse("https://h.example?q").expect("query").path,
            "/?q"
        );
        for bad in [
            "ftp://h/x",
            "https://",
            "https://user:pw@h/x",
            "https://h:0/x",
            "https://h:99999/x",
            "https://[::1/x",
            "https://h/a b",
            "https://h_x/",
            "http://::1/x",
        ] {
            assert!(FeedUrl::parse(bad).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn redirect_locations_resolve_against_the_current_url() {
        let base = FeedUrl::parse("https://h.example/lists/a.txt?v=1").expect("base");
        assert_eq!(base.join("b.txt").expect("relative").path, "/lists/b.txt");
        assert_eq!(base.join("/x").expect("absolute path").path, "/x");
        assert_eq!(
            base.join("//o.example/y").expect("network path").host,
            "o.example"
        );
        let other = base.join("http://o.example/z").expect("absolute");
        assert!(!other.https);
    }

    fn split(chunks: &[&[u8]]) -> (Vec<String>, usize) {
        let mut lines = Lines::default();
        let mut out = Vec::new();
        let mut each = |line: &[u8]| out.push(String::from_utf8_lossy(line).into_owned());
        for chunk in chunks {
            lines.push(chunk, &mut each);
        }
        lines.finish(&mut each);
        (out, lines.too_long)
    }

    #[test]
    fn lines_survive_any_chunking() {
        let text = b"1.2.3.4\n5.6.7.8\r\n\n9.9.9.9";
        let whole = split(&[text]);
        assert_eq!(whole.0, ["1.2.3.4", "5.6.7.8\r", "", "9.9.9.9"]);
        let bytes: Vec<&[u8]> = text.chunks(1).collect();
        assert_eq!(split(&bytes), whole);
        let (left, right) = text.split_at(9);
        assert_eq!(split(&[left, right]), whole);
    }

    #[test]
    fn an_overlong_line_is_skipped_and_counted() {
        let long = vec![b'x'; MAX_LINE_BYTES + 1];
        let mut input = b"1.1.1.1\n".to_vec();
        input.extend_from_slice(&long);
        input.extend_from_slice(b"\n2.2.2.2\n");
        let (out, too_long) = split(&input.chunks(1000).collect::<Vec<_>>());
        assert_eq!(out, ["1.1.1.1", "2.2.2.2"]);
        assert_eq!(too_long, 1);
        let exact = vec![b'y'; MAX_LINE_BYTES];
        let (out, too_long) = split(&[&exact]);
        assert_eq!((out.len(), too_long), (1, 0));
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    fn gzip(raw: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(raw).expect("write");
        encoder.finish().expect("finish")
    }

    fn decode(packed: &[u8], max_bytes: u64) -> (std::io::Result<u64>, usize) {
        let mut seen = 0usize;
        let mut sink = |chunk: &[u8]| seen += chunk.len();
        let out = Bounded {
            decoded: 0,
            max_bytes,
            sink: &mut sink,
        };
        let mut writer: Box<dyn DecodedWriter + '_> = Box::new(flate2::write::GzDecoder::new(out));
        let result = writer.write_all(packed).and_then(|()| writer.finish());
        (result, seen)
    }

    #[test]
    fn decoding_stops_at_the_limit_and_a_cut_stream_is_an_error() {
        let bomb = gzip(&vec![0u8; 64 * 1024 * 1024]);
        let (result, seen) = decode(&bomb, 1024 * 1024);
        assert_eq!(
            result.expect_err("over the limit").kind(),
            std::io::ErrorKind::FileTooLarge
        );
        assert!(seen <= 1024 * 1024);

        let whole = gzip(b"192.0.2.0/24\n");
        assert_eq!(decode(&whole, 1024).0.expect("whole"), 13);
        assert!(decode(&whole[..whole.len() - 4], 1024).0.is_err());
    }
}
