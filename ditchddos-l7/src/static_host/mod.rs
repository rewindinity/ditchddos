pub mod mime;

use crate::config::DomainConfig;
use crate::optimization::path_matches_extensions;
use crate::server::handler::{
    BodyError, ReqBody, RespBody, empty_response_body, plain_status_response,
};
use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, HeaderValue};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use thiserror::Error;
use tokio::fs::{self, File};
use tokio::io::{AsyncRead, ReadBuf};

pub use mime::{detect_mime_str, detect_mime_type};

const STATIC_READ_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum StaticHostError {
    #[error("malformed request URI path or percent-encoding")]
    MalformedPath,

    #[error("directory traversal or root escape attempt blocked")]
    TraversalAttempt,

    #[error("HTTP method not allowed for static hosting")]
    MethodNotAllowed,

    #[error("static resource not found")]
    NotFound,

    #[error("access to non-regular file or restricted resource denied")]
    Forbidden,

    #[error("filesystem error serving static file: {0}")]
    Io(#[source] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedPath {
    pub rel_path: PathBuf,
    pub trailing_slash: bool,
}

/// Decodes percent-escapes once and rejects NUL/control bytes, backslashes, and `..` segments
/// before touching the filesystem.
pub fn sanitize_static_path(raw_path: &str) -> Result<SanitizedPath, StaticHostError> {
    if !raw_path.starts_with('/') {
        return Err(StaticHostError::MalformedPath);
    }

    let decoded = percent_decode_utf8(raw_path)?;
    if decoded.bytes().any(|b| b == 0) || decoded.contains('\\') {
        return Err(StaticHostError::TraversalAttempt);
    }
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(StaticHostError::MalformedPath);
    }

    let trailing_slash = decoded.ends_with('/');
    let mut rel_path = PathBuf::new();

    for segment in decoded.split('/') {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(StaticHostError::TraversalAttempt);
        }

        let mut comps = Path::new(segment).components();
        match (comps.next(), comps.next()) {
            (Some(Component::Normal(part)), None) => rel_path.push(part),
            _ => return Err(StaticHostError::TraversalAttempt),
        }
    }

    Ok(SanitizedPath {
        rel_path,
        trailing_slash,
    })
}

fn percent_decode_utf8(raw: &str) -> Result<String, StaticHostError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;

    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            if idx + 2 >= bytes.len() {
                return Err(StaticHostError::MalformedPath);
            }
            let hi = decode_hex(bytes[idx + 1]).ok_or(StaticHostError::MalformedPath)?;
            let lo = decode_hex(bytes[idx + 2]).ok_or(StaticHostError::MalformedPath)?;
            out.push((hi << 4) | lo);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }

    String::from_utf8(out).map_err(|_| StaticHostError::MalformedPath)
}

const fn decode_hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct StaticFileServer;

impl StaticFileServer {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    pub async fn serve(
        &self,
        req: &Request<ReqBody>,
        domain_cfg: &DomainConfig,
        root_dir: &Path,
    ) -> Response<RespBody> {
        let is_head = match *req.method() {
            Method::GET => false,
            Method::HEAD => true,
            _ => return method_not_allowed_response(),
        };

        let sanitized = match sanitize_static_path(req.uri().path()) {
            Ok(path) => path,
            Err(err) => return map_static_error(&err),
        };

        let resolved_file = match resolve_canonical_file(root_dir, &sanitized).await {
            Ok(path) => path,
            Err(err) => return map_static_error(&err),
        };

        let file = match File::open(&resolved_file).await {
            Ok(f) => f,
            Err(err) => return map_static_error(&map_io_error(err)),
        };

        let meta = match file.metadata().await {
            Ok(m) => m,
            Err(err) => return map_static_error(&map_io_error(err)),
        };
        if !meta.is_file() {
            return map_static_error(&StaticHostError::Forbidden);
        }

        let file_len = meta.len();
        let content_type = detect_mime_type(&resolved_file);

        let body = if is_head || file_len == 0 {
            empty_response_body()
        } else {
            StaticFileBody::new(file, file_len).boxed()
        };

        let mut resp = Response::new(body);
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut().insert(CONTENT_TYPE, content_type);
        resp.headers_mut()
            .insert(CONTENT_LENGTH, HeaderValue::from(file_len));

        let opt = &domain_cfg.optimization;
        if opt.cache_enabled
            && opt.cache_ttl_secs > 0
            && let Some(file_name) = resolved_file.file_name().and_then(|n| n.to_str())
            && path_matches_extensions(file_name, &opt.cached_extensions)
            && let Ok(cc) =
                HeaderValue::from_str(&format!("public, max-age={}", opt.cache_ttl_secs))
        {
            resp.headers_mut().insert(CACHE_CONTROL, cc);
        }

        resp
    }
}

/// Enforces OS-level `canonicalize` prefix containment against `root_dir` so symlinks inside the
/// document root cannot escape to arbitrary host files.
async fn resolve_canonical_file(
    root_dir: &Path,
    sanitized: &SanitizedPath,
) -> Result<PathBuf, StaticHostError> {
    let canonical_root = fs::canonicalize(root_dir).await.map_err(map_io_error)?;
    let root_meta = fs::metadata(&canonical_root).await.map_err(map_io_error)?;
    if !root_meta.is_dir() {
        return Err(StaticHostError::NotFound);
    }

    let candidate = if sanitized.rel_path.as_os_str().is_empty() {
        canonical_root.clone()
    } else {
        canonical_root.join(&sanitized.rel_path)
    };

    let canonical_target = fs::canonicalize(&candidate).await.map_err(map_io_error)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(StaticHostError::TraversalAttempt);
    }

    let target_meta = fs::metadata(&canonical_target)
        .await
        .map_err(map_io_error)?;

    if target_meta.is_dir() {
        let index_candidate = canonical_target.join("index.html");
        let canonical_index = fs::canonicalize(&index_candidate)
            .await
            .map_err(map_io_error)?;
        if !canonical_index.starts_with(&canonical_root) {
            return Err(StaticHostError::TraversalAttempt);
        }
        let index_meta = fs::metadata(&canonical_index).await.map_err(map_io_error)?;
        if !index_meta.is_file() {
            return Err(StaticHostError::NotFound);
        }
        return Ok(canonical_index);
    }

    if target_meta.is_file() {
        if sanitized.trailing_slash && !sanitized.rel_path.as_os_str().is_empty() {
            return Err(StaticHostError::NotFound);
        }
        return Ok(canonical_target);
    }

    Err(StaticHostError::Forbidden)
}

fn map_io_error(err: io::Error) -> StaticHostError {
    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => StaticHostError::NotFound,
        io::ErrorKind::PermissionDenied => StaticHostError::Forbidden,
        _ => StaticHostError::Io(err),
    }
}

fn map_static_error(err: &StaticHostError) -> Response<RespBody> {
    match err {
        StaticHostError::MalformedPath => {
            plain_status_response(StatusCode::BAD_REQUEST, "Bad Request\n")
        }
        StaticHostError::TraversalAttempt | StaticHostError::Forbidden => {
            plain_status_response(StatusCode::FORBIDDEN, "Forbidden\n")
        }
        StaticHostError::MethodNotAllowed => method_not_allowed_response(),
        StaticHostError::NotFound => plain_status_response(StatusCode::NOT_FOUND, "Not Found\n"),
        StaticHostError::Io(_) => {
            plain_status_response(StatusCode::INTERNAL_SERVER_ERROR, "Internal Server Error\n")
        }
    }
}

fn method_not_allowed_response() -> Response<RespBody> {
    let mut resp = plain_status_response(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed\n");
    resp.headers_mut()
        .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
    resp
}

struct StaticFileBody {
    file: File,
    scratch: Vec<u8>,
    remaining: u64,
}

impl StaticFileBody {
    fn new(file: File, file_len: u64) -> Self {
        let cap = file_len.min(STATIC_READ_CHUNK_BYTES as u64) as usize;
        Self {
            file,
            scratch: vec![0u8; cap],
            remaining: file_len,
        }
    }
}

impl Body for StaticFileBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }

        let max_to_read = (this.remaining.min(this.scratch.len() as u64)) as usize;
        let mut read_buf = ReadBuf::new(&mut this.scratch[..max_to_read]);

        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    return Poll::Ready(Some(Err(BodyError::StaticFileIo(io::Error::from(
                        io::ErrorKind::UnexpectedEof,
                    )))));
                }
                this.remaining = this.remaining.saturating_sub(n as u64);
                let chunk = Bytes::copy_from_slice(read_buf.filled());
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Poll::Ready(Err(err)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(BodyError::StaticFileIo(err))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        hint.set_exact(self.remaining);
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizer_blocks_raw_and_encoded_traversal_vectors() {
        assert!(matches!(
            sanitize_static_path("/../etc/passwd"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/assets/../../secret.key"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/%2e%2e/%2e%2e/etc/passwd"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/..%2fconfig.json"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/assets/%2e%2e%5csecret"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/index.html%00.png"),
            Err(StaticHostError::TraversalAttempt)
        ));
        assert!(matches!(
            sanitize_static_path("/bad%ZZescape"),
            Err(StaticHostError::MalformedPath)
        ));

        let root = sanitize_static_path("/").expect("root valid");
        assert!(root.rel_path.as_os_str().is_empty());
        assert!(root.trailing_slash);

        let nested = sanitize_static_path("/assets/css/main.css").expect("nested valid");
        assert_eq!(nested.rel_path, PathBuf::from("assets/css/main.css"));
        assert!(!nested.trailing_slash);
    }
}
