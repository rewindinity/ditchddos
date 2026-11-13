pub mod mime;

use crate::config::DomainConfig;
use crate::optimization::cache::client_conditional_matches;
use crate::optimization::path_matches_extensions;
use crate::server::handler::{
    BodyError, ReqBody, RespBody, empty_response_body, full_response_body, plain_status_response,
};
use bytes::Bytes;
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderMap, HeaderValue,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, LAST_MODIFIED,
};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::ffi::OsString;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::UNIX_EPOCH;
use thiserror::Error;
use tokio::fs::File;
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

/// Decodes percent-escapes once and rejects NUL/control bytes, backslashes, `..` segments and
/// dot-files other than `/.well-known` before touching the filesystem.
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

    for (index, segment) in decoded.split('/').skip(1).enumerate() {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return Err(StaticHostError::TraversalAttempt);
        }
        // Dot-files are what a deploy leaves behind (`.env`, `.git`, `.htpasswd`), never content.
        if segment.starts_with('.') && !(index == 0 && segment == ".well-known") {
            return Err(StaticHostError::NotFound);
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

        let mut conditions = HeaderMap::new();
        for name in [IF_NONE_MATCH, IF_MODIFIED_SINCE] {
            for value in req.headers().get_all(&name) {
                conditions.append(&name, value.clone());
            }
        }

        // Every filesystem call of a request shares one trip to the blocking pool.
        let root = root_dir.to_path_buf();
        let lookup =
            tokio::task::spawn_blocking(move || lookup(&root, &sanitized, &conditions, is_head))
                .await;
        let found = match lookup {
            Ok(Ok(found)) => found,
            Ok(Err(err)) => return map_static_error(&err),
            Err(_) => {
                return map_static_error(&StaticHostError::Io(io::Error::other(
                    "static file lookup was cancelled",
                )));
            }
        };

        let mut resp = Response::new(match found.content {
            Content::None => empty_response_body(),
            Content::Whole(bytes) => full_response_body(bytes),
            Content::Stream(file) => StaticFileBody::new(File::from_std(file), found.len).boxed(),
        });
        let headers = resp.headers_mut();
        if let Some(etag) = found.etag {
            headers.insert(ETAG, etag);
        }
        if let Some(modified) = found.last_modified {
            headers.insert(LAST_MODIFIED, modified);
        }

        let opt = &domain_cfg.optimization;
        if opt.cache_enabled
            && opt.cache_ttl_secs > 0
            && let Some(file_name) = found.name.to_str()
            && path_matches_extensions(file_name, &opt.cached_extensions)
            && let Ok(cc) =
                HeaderValue::from_str(&format!("public, max-age={}", opt.cache_ttl_secs))
        {
            headers.insert(CACHE_CONTROL, cc);
        }

        if found.not_modified {
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            return resp;
        }
        headers.insert(CONTENT_TYPE, detect_mime_type(Path::new(&found.name)));
        headers.insert(CONTENT_LENGTH, HeaderValue::from(found.len));
        resp
    }
}

enum Content {
    None,
    Whole(Vec<u8>),
    Stream(std::fs::File),
}

struct Found {
    /// The requested name, or `index.html` for a directory. A symlink is typed by its own name.
    name: OsString,
    len: u64,
    etag: Option<HeaderValue>,
    last_modified: Option<HeaderValue>,
    not_modified: bool,
    content: Content,
}

fn lookup(
    root: &Path,
    sanitized: &SanitizedPath,
    conditions: &HeaderMap,
    is_head: bool,
) -> Result<Found, StaticHostError> {
    let (mut file, meta, is_index) = match open_beneath(root, sanitized)? {
        Some(opened) => opened,
        None => open_canonical(root, sanitized)?,
    };
    let name = if is_index {
        OsString::from("index.html")
    } else {
        sanitized
            .rel_path
            .file_name()
            .map(OsString::from)
            .unwrap_or_default()
    };

    let len = meta.len();
    let modified = meta
        .modified()
        .ok()
        .and_then(|at| at.duration_since(UNIX_EPOCH).ok());
    let etag = modified.and_then(|at| {
        HeaderValue::from_str(&format!(
            "\"{:x}.{:x}-{len:x}\"",
            at.as_secs(),
            at.subsec_nanos()
        ))
        .ok()
    });
    let last_modified = modified
        .and_then(|at| http_date(at.as_secs()))
        .and_then(|date| HeaderValue::from_str(&date).ok());

    let mut validators = HeaderMap::new();
    if let Some(etag) = &etag {
        validators.insert(ETAG, etag.clone());
    }
    if let Some(last_modified) = &last_modified {
        validators.insert(LAST_MODIFIED, last_modified.clone());
    }
    let not_modified = client_conditional_matches(conditions, &validators);

    let content = if is_head || not_modified || len == 0 {
        Content::None
    } else if len <= STATIC_READ_CHUNK_BYTES as u64 {
        let mut bytes = vec![0u8; len as usize];
        file.read_exact(&mut bytes).map_err(map_io_error)?;
        Content::Whole(bytes)
    } else {
        Content::Stream(file)
    };

    Ok(Found {
        name,
        len,
        etag,
        last_modified,
        not_modified,
        content,
    })
}

fn http_date(unix_secs: u64) -> Option<String> {
    let at = time::OffsetDateTime::from_unix_timestamp(i64::try_from(unix_secs).ok()?).ok()?;
    let weekday = &at.weekday().to_string()[..3];
    let month = &at.month().to_string()[..3];
    Some(format!(
        "{weekday}, {:02} {month} {:04} {:02}:{:02}:{:02} GMT",
        at.day(),
        at.year(),
        at.hour(),
        at.minute(),
        at.second()
    ))
}

type Opened = (std::fs::File, std::fs::Metadata, bool);

fn regular_file(
    file: std::fs::File,
    meta: std::fs::Metadata,
    sanitized: &SanitizedPath,
) -> Result<Opened, StaticHostError> {
    if !meta.is_file() {
        return Err(StaticHostError::Forbidden);
    }
    if sanitized.trailing_slash && !sanitized.rel_path.as_os_str().is_empty() {
        return Err(StaticHostError::NotFound);
    }
    Ok((file, meta, false))
}

/// Lets the kernel keep the lookup inside the document root (`openat2` with `RESOLVE_BENEATH`),
/// which takes one call where canonicalizing takes several. `None` sends the request down
/// [`open_canonical`]: on kernels without `openat2`, and for links the kernel refuses outright,
/// such as an absolute symlink that still points inside the root.
#[cfg(target_os = "linux")]
fn open_beneath(root: &Path, sanitized: &SanitizedPath) -> Result<Option<Opened>, StaticHostError> {
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};

    static UNSUPPORTED: AtomicBool = AtomicBool::new(false);
    if UNSUPPORTED.load(Ordering::Relaxed) {
        return Ok(None);
    }

    // `O_NONBLOCK` keeps a FIFO in the tree from parking the thread before it is refused.
    let open = |dir: RawFd, path: &std::ffi::CStr| -> io::Result<std::fs::File> {
        // SAFETY: `open_how` is plain integers, for which all zeroes is a valid value.
        let mut how: libc::open_how = unsafe { std::mem::zeroed() };
        how.flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK) as u64;
        how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_MAGICLINKS;
        // SAFETY: `path` is NUL-terminated and `how` outlives the call, whose size it states.
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir,
                path.as_ptr(),
                &raw const how,
                std::mem::size_of::<libc::open_how>(),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just returned this descriptor and nothing else owns it.
        Ok(unsafe { std::fs::File::from_raw_fd(fd as RawFd) })
    };
    let outside_fast_path = |err: &io::Error| match err.raw_os_error() {
        Some(libc::ENOSYS) => {
            UNSUPPORTED.store(true, Ordering::Relaxed);
            true
        }
        Some(libc::EXDEV | libc::EAGAIN) => true,
        _ => false,
    };

    let root_dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(root)
        .map_err(map_io_error)?;

    let index = c"index.html";
    let rel = sanitized.rel_path.as_os_str();
    let path = if rel.is_empty() {
        std::borrow::Cow::Borrowed(index)
    } else {
        let path =
            std::ffi::CString::new(rel.as_bytes()).map_err(|_| StaticHostError::MalformedPath)?;
        std::borrow::Cow::Owned(path)
    };

    let file = match open(root_dir.as_raw_fd(), &path) {
        Ok(file) => file,
        Err(err) if outside_fast_path(&err) => return Ok(None),
        Err(err) => return Err(map_io_error(err)),
    };
    let meta = file.metadata().map_err(map_io_error)?;
    if rel.is_empty() {
        return if meta.is_file() {
            Ok(Some((file, meta, true)))
        } else {
            Err(StaticHostError::NotFound)
        };
    }
    if !meta.is_dir() {
        return regular_file(file, meta, sanitized).map(Some);
    }

    let file = match open(file.as_raw_fd(), index) {
        Ok(file) => file,
        Err(err) if outside_fast_path(&err) => return Ok(None),
        Err(err) => return Err(map_io_error(err)),
    };
    let meta = file.metadata().map_err(map_io_error)?;
    if !meta.is_file() {
        return Err(StaticHostError::NotFound);
    }
    Ok(Some((file, meta, true)))
}

#[cfg(not(target_os = "linux"))]
fn open_beneath(_: &Path, _: &SanitizedPath) -> Result<Option<Opened>, StaticHostError> {
    Ok(None)
}

/// Enforces OS-level `canonicalize` prefix containment against `root_dir` so symlinks inside the
/// document root cannot escape to arbitrary host files.
fn open_canonical(root_dir: &Path, sanitized: &SanitizedPath) -> Result<Opened, StaticHostError> {
    use std::fs;

    let canonical_root = fs::canonicalize(root_dir).map_err(map_io_error)?;
    if !fs::metadata(&canonical_root)
        .map_err(map_io_error)?
        .is_dir()
    {
        return Err(StaticHostError::NotFound);
    }

    let canonical_target =
        fs::canonicalize(canonical_root.join(&sanitized.rel_path)).map_err(map_io_error)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(StaticHostError::TraversalAttempt);
    }

    let target_meta = fs::metadata(&canonical_target).map_err(map_io_error)?;
    if target_meta.is_dir() {
        let canonical_index =
            fs::canonicalize(canonical_target.join("index.html")).map_err(map_io_error)?;
        if !canonical_index.starts_with(&canonical_root) {
            return Err(StaticHostError::TraversalAttempt);
        }
        let index_meta = fs::metadata(&canonical_index).map_err(map_io_error)?;
        if !index_meta.is_file() {
            return Err(StaticHostError::NotFound);
        }
        let file = fs::File::open(&canonical_index).map_err(map_io_error)?;
        return Ok((file, index_meta, true));
    }
    if !target_meta.is_file() {
        return Err(StaticHostError::Forbidden);
    }
    let file = fs::File::open(&canonical_target).map_err(map_io_error)?;
    regular_file(file, target_meta, sanitized)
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

    #[test]
    fn dot_files_are_never_served_but_well_known_is() {
        for hidden in [
            "/.env",
            "/.git/config",
            "/%2egit/HEAD",
            "/assets/.htpasswd",
            "/.well-known/.secret",
            "/app/.well-known/x",
        ] {
            assert!(
                matches!(sanitize_static_path(hidden), Err(StaticHostError::NotFound)),
                "{hidden}"
            );
        }

        let well_known = sanitize_static_path("/.well-known/security.txt").expect("well-known");
        assert_eq!(
            well_known.rel_path,
            PathBuf::from(".well-known/security.txt")
        );
        let dotted = sanitize_static_path("/assets/app.min.js").expect("dot inside a name");
        assert_eq!(dotted.rel_path, PathBuf::from("assets/app.min.js"));
    }

    fn find(
        root: &Path,
        path: &str,
        conditions: &[(http::HeaderName, &str)],
    ) -> Result<Found, StaticHostError> {
        let mut headers = HeaderMap::new();
        for (name, value) in conditions {
            headers.insert(name, HeaderValue::from_str(value).expect("value"));
        }
        lookup(
            root,
            &sanitize_static_path(path).expect("path"),
            &headers,
            false,
        )
    }

    #[test]
    fn validators_answer_conditional_requests_without_reading_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("page.html"), b"<p>hello</p>").expect("write");

        let fresh = find(dir.path(), "/page.html", &[]).expect("found");
        assert!(matches!(&fresh.content, Content::Whole(bytes) if bytes == b"<p>hello</p>"));
        let etag = fresh.etag.expect("etag");
        let etag = etag.to_str().expect("etag text");
        assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
        let modified = fresh.last_modified.expect("last-modified");
        let modified = modified.to_str().expect("date");
        assert!(
            crate::optimization::cache::parse_http_date(modified).is_some(),
            "{modified}"
        );

        for conditions in [
            vec![(IF_NONE_MATCH, etag)],
            vec![(IF_MODIFIED_SINCE, modified)],
        ] {
            let again = find(dir.path(), "/page.html", &conditions).expect("found");
            assert!(again.not_modified);
            assert!(matches!(again.content, Content::None));
        }
        let other = find(dir.path(), "/page.html", &[(IF_NONE_MATCH, "\"other\"")]).expect("found");
        assert!(!other.not_modified);

        std::fs::write(dir.path().join("page.html"), b"<p>changed, and longer</p>").expect("write");
        let changed = find(dir.path(), "/page.html", &[(IF_NONE_MATCH, etag)]).expect("found");
        assert!(!changed.not_modified, "a new size is a new validator");
    }

    #[test]
    fn http_dates_use_the_fixed_format() {
        assert_eq!(
            http_date(784_111_777).as_deref(),
            Some("Sun, 06 Nov 1994 08:49:37 GMT")
        );
    }

    #[test]
    fn large_files_stream_and_directories_serve_their_index() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(dir.path().join("docs")).expect("mkdir");
        std::fs::write(dir.path().join("docs/index.html"), b"index").expect("write");
        std::fs::write(
            dir.path().join("big.bin"),
            vec![7u8; STATIC_READ_CHUNK_BYTES + 1],
        )
        .expect("write");

        let big = find(dir.path(), "/big.bin", &[]).expect("found");
        assert!(matches!(big.content, Content::Stream(_)));
        assert_eq!(big.len, STATIC_READ_CHUNK_BYTES as u64 + 1);

        for path in ["/docs", "/docs/"] {
            let index = find(dir.path(), path, &[]).expect("found");
            assert_eq!(index.name, "index.html");
            assert!(matches!(&index.content, Content::Whole(bytes) if bytes == b"index"));
        }
        assert!(matches!(
            find(dir.path(), "/docs/index.html/", &[]),
            Err(StaticHostError::NotFound)
        ));
        assert!(matches!(
            find(dir.path(), "/", &[]),
            Err(StaticHostError::NotFound)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn links_are_followed_only_inside_the_root_and_special_files_are_refused() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        std::fs::create_dir(&root).expect("mkdir");
        std::fs::write(root.join("real.txt"), b"inside").expect("write");
        std::fs::write(dir.path().join("secret.txt"), b"outside").expect("write");
        symlink("real.txt", root.join("relative.txt")).expect("link");
        symlink(root.join("real.txt"), root.join("absolute.txt")).expect("link");
        symlink(dir.path().join("secret.txt"), root.join("escape.txt")).expect("link");
        symlink("../secret.txt", root.join("climb.txt")).expect("link");
        symlink(dir.path(), root.join("up")).expect("link");
        let fifo =
            std::ffi::CString::new(root.join("pipe").as_os_str().as_encoded_bytes()).expect("path");
        // SAFETY: `fifo` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);

        for path in ["/real.txt", "/relative.txt", "/absolute.txt"] {
            let found = find(&root, path, &[]).expect(path);
            assert!(
                matches!(&found.content, Content::Whole(bytes) if bytes == b"inside"),
                "{path}"
            );
        }
        for path in ["/escape.txt", "/climb.txt", "/up/secret.txt"] {
            assert!(
                matches!(
                    find(&root, path, &[]),
                    Err(StaticHostError::TraversalAttempt)
                ),
                "{path}"
            );
        }
        assert!(matches!(
            find(&root, "/pipe", &[]),
            Err(StaticHostError::Forbidden)
        ));

        let swapped = dir.path().join("current");
        symlink(&root, &swapped).expect("link");
        let through_link = find(&swapped, "/real.txt", &[]).expect("root behind a symlink");
        assert!(matches!(&through_link.content, Content::Whole(bytes) if bytes == b"inside"));
    }
}
