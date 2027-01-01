pub(crate) mod guard;
pub mod mime;

use crate::config::DomainConfig;
use crate::optimization::cache::client_conditional_matches;
use crate::optimization::path_matches_extensions;
use crate::server::handler::{
    BodyError, ReqBody, RespBody, empty_response_body, full_response_body, plain_status_response,
};
use bytes::{Bytes, BytesMut};
use http::header::{
    ALLOW, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, ETAG, HeaderMap, HeaderValue, LAST_MODIFIED,
};
use http::{Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::collections::HashMap;
use std::ffi::OsString;
use std::future::Future;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, UNIX_EPOCH};
use thiserror::Error;
use tokio::task::JoinHandle;

pub use mime::{detect_mime_str, detect_mime_type};

const STATIC_READ_CHUNK_BYTES: usize = 64 * 1024;
/// How stale a cached small file, a missing path or the document root's descriptor may get, so
/// that a deploy shows within this long.
const RECHECK_EVERY: Duration = Duration::from_secs(1);
const SMALL_FILE_CACHE_BYTES: u64 = 32 * 1024 * 1024;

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

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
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

fn percent_decode_utf8(raw: &str) -> Result<std::borrow::Cow<'_, str>, StaticHostError> {
    if !raw.contains('%') {
        return Ok(std::borrow::Cow::Borrowed(raw));
    }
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

    String::from_utf8(out)
        .map(std::borrow::Cow::Owned)
        .map_err(|_| StaticHostError::MalformedPath)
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
        client: std::net::IpAddr,
    ) -> Response<RespBody> {
        self.serve_encoded(req, domain_cfg, root_dir, client, false)
            .await
    }

    /// With `gzip`, a small file goes out gzip-encoded when it qualifies for compression, from a
    /// copy compressed once per cached file instead of once per response.
    pub(crate) async fn serve_encoded(
        &self,
        req: &Request<ReqBody>,
        domain_cfg: &DomainConfig,
        root_dir: &Path,
        client: std::net::IpAddr,
        gzip: bool,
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

        let key = (root_dir.to_path_buf(), sanitized);
        let found = match small_files().get(&key) {
            Some(Some((meta, file))) => Found {
                meta,
                content: Content::Whole(file),
            },
            Some(None) => return map_static_error(&StaticHostError::NotFound),
            None => {
                // Every filesystem call of a request shares one trip to the blocking pool.
                let (root, sanitized) = key.clone();
                match tokio::task::spawn_blocking(move || lookup(&root, &sanitized)).await {
                    Ok(Ok(found)) => {
                        if let Content::Whole(file) = &found.content {
                            small_files()
                                .insert(key, Some((Arc::clone(&found.meta), Arc::clone(file))));
                        }
                        found
                    }
                    Ok(Err(err)) => {
                        if matches!(err, StaticHostError::NotFound) {
                            small_files().insert(key, None);
                        }
                        return map_static_error(&err);
                    }
                    Err(_) => {
                        return map_static_error(&StaticHostError::Io(io::Error::other(
                            "static file lookup was cancelled",
                        )));
                    }
                }
            }
        };
        let meta = &found.meta;

        let mut validators = HeaderMap::new();
        if let Some(etag) = &meta.etag {
            validators.insert(ETAG, etag.clone());
        }
        if let Some(last_modified) = &meta.last_modified {
            validators.insert(LAST_MODIFIED, last_modified.clone());
        }
        let not_modified = client_conditional_matches(req.headers(), &validators);

        let opt = &domain_cfg.optimization;
        let compress = match &found.content {
            Content::Whole(file)
                if gzip && !is_head && !not_modified && meta.len > opt.gzip_min_bytes as u64 =>
            {
                Some(Arc::clone(file))
            }
            _ => None,
        };
        let mut resp = Response::new(match found.content {
            _ if is_head || not_modified || meta.len == 0 => empty_response_body(),
            Content::Whole(file) => full_response_body(file.bytes.clone()),
            Content::Stream(file) => {
                let Some(descriptor) = crate::server::client_descriptor(client) else {
                    return plain_status_response(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Service Unavailable\n",
                    );
                };
                StaticFileBody::new(file, meta.len, descriptor).boxed()
            }
        });
        let headers = resp.headers_mut();
        *headers = validators;

        if opt.cache_enabled
            && opt.cache_ttl_secs > 0
            && let Some(file_name) = meta.name.to_str()
            && path_matches_extensions(file_name, &opt.cached_extensions)
            && let Ok(cc) = HeaderValue::from_maybe_shared(Bytes::from(format!(
                "public, max-age={}",
                opt.cache_ttl_secs
            )))
        {
            headers.insert(CACHE_CONTROL, cc);
        }

        if not_modified {
            *resp.status_mut() = StatusCode::NOT_MODIFIED;
            return resp;
        }
        headers.insert(CONTENT_TYPE, meta.content_type.clone());
        headers.insert(CONTENT_LENGTH, meta.content_length.clone());
        if let Some(file) = compress
            && crate::optimization::is_compressible_content_type(resp.headers())
            && let Some(gzipped) = file.gzipped().await
        {
            crate::optimization::gzip::apply_gzip_response_headers(
                resp.headers_mut(),
                Some(gzipped.len()),
            );
            *resp.body_mut() = full_response_body(gzipped);
        }
        resp
    }
}

type SmallFileKey = (PathBuf, SanitizedPath);
type SmallFile = Option<(Arc<FileMeta>, Arc<WholeFile>)>;

struct WholeFile {
    bytes: Bytes,
    gzip: OnceLock<Bytes>,
}

impl WholeFile {
    fn new(bytes: Bytes) -> Arc<Self> {
        Arc::new(Self {
            bytes,
            gzip: OnceLock::new(),
        })
    }

    /// `None` while the node already compresses all it allows; the response then takes the
    /// ordinary per-response path.
    async fn gzipped(&self) -> Option<Bytes> {
        if let Some(done) = self.gzip.get() {
            return Some(done.clone());
        }
        let compressed = crate::optimization::gzip::compress_bytes(
            crate::optimization::CacheVariant::Gzip,
            self.bytes.clone(),
        )
        .await
        .ok()?;
        Some(self.gzip.get_or_init(|| compressed).clone())
    }
}

/// Files of up to one read chunk, and paths that were not found, for [`RECHECK_EVERY`], so a
/// flood on one page or one missing path costs no trip to the blocking pool.
fn small_files() -> &'static moka::sync::Cache<SmallFileKey, SmallFile> {
    static CACHE: OnceLock<moka::sync::Cache<SmallFileKey, SmallFile>> = OnceLock::new();
    CACHE.get_or_init(|| {
        moka::sync::Cache::builder()
            .max_capacity(SMALL_FILE_CACHE_BYTES)
            // Twice the file, to leave room for its compressed copy.
            .weigher(|(root, path): &SmallFileKey, value: &SmallFile| {
                let bytes = root.as_os_str().len()
                    + path.rel_path.as_os_str().len()
                    + value.as_ref().map_or(0, |(_, file)| file.bytes.len() * 2)
                    + 128;
                u32::try_from(bytes).unwrap_or(u32::MAX)
            })
            .time_to_live(RECHECK_EVERY)
            .build()
    })
}

enum Content {
    Whole(Arc<WholeFile>),
    Stream(std::fs::File),
}

struct FileMeta {
    /// The requested name, or `index.html` for a directory. A symlink is typed by its own name.
    name: OsString,
    len: u64,
    etag: Option<HeaderValue>,
    last_modified: Option<HeaderValue>,
    content_type: HeaderValue,
    content_length: HeaderValue,
}

struct Found {
    meta: Arc<FileMeta>,
    content: Content,
}

fn lookup(root: &Path, sanitized: &SanitizedPath) -> Result<Found, StaticHostError> {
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

    let content = if len <= STATIC_READ_CHUNK_BYTES as u64 {
        let mut bytes = BytesMut::zeroed(len as usize);
        file.read_exact(&mut bytes).map_err(map_io_error)?;
        Content::Whole(WholeFile::new(bytes.freeze()))
    } else {
        Content::Stream(file)
    };

    Ok(Found {
        meta: Arc::new(FileMeta {
            content_type: detect_mime_type(Path::new(&name)),
            content_length: HeaderValue::from(len),
            name,
            len,
            etag,
            last_modified,
        }),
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

    let root = root_descriptor(root).map_err(map_io_error)?;
    let open = |dir: RawFd, path: &std::ffi::CStr| {
        let file = open(dir, path)?;
        if root.guarded && guard::is_protected(&guard::path_of(&file)?) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    };

    let index = c"index.html";
    let rel = sanitized.rel_path.as_os_str();
    let path = if rel.is_empty() {
        std::borrow::Cow::Borrowed(index)
    } else {
        let path =
            std::ffi::CString::new(rel.as_bytes()).map_err(|_| StaticHostError::MalformedPath)?;
        std::borrow::Cow::Owned(path)
    };

    let file = match open(root.dir.as_raw_fd(), &path) {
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

#[cfg(target_os = "linux")]
struct OpenRoot {
    dir: std::fs::File,
    /// Every file opened beneath it is checked with [`guard`].
    guarded: bool,
}

/// One `O_PATH` descriptor per document root, reopened after [`RECHECK_EVERY`] so that a root
/// behind a swapped symlink follows the swap.
#[cfg(target_os = "linux")]
fn root_descriptor(root: &Path) -> io::Result<Arc<OpenRoot>> {
    use std::os::unix::fs::OpenOptionsExt;

    static ROOTS: RootCache<OpenRoot> = RootCache::new();
    ROOTS.get_or_load(root, || {
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
            .open(root)?;
        // Without `/proc` nothing can be told about the files either, so none is served fast.
        let guarded = guard::path_of(&dir).map_or(true, |path| guard::reaches_protected(&path));
        Ok(Arc::new(OpenRoot { dir, guarded }))
    })
}

#[cfg(not(target_os = "linux"))]
fn open_beneath(_: &Path, _: &SanitizedPath) -> Result<Option<Opened>, StaticHostError> {
    Ok(None)
}

/// Enforces OS-level `canonicalize` prefix containment against `root_dir` so symlinks inside the
/// document root cannot escape to arbitrary host files. The canonical path is reopened one
/// component at a time without following links, so a component swapped for a link after the check
/// fails instead of leaving the root.
fn open_canonical(root_dir: &Path, sanitized: &SanitizedPath) -> Result<Opened, StaticHostError> {
    use std::fs;

    let canonical_root = canonical_root(root_dir)?;
    let canonical_target =
        fs::canonicalize(canonical_root.join(&sanitized.rel_path)).map_err(map_io_error)?;
    let (file, meta) = open_without_links(&canonical_root, &canonical_target)?;
    if meta.is_dir() {
        let canonical_index =
            fs::canonicalize(canonical_target.join("index.html")).map_err(map_io_error)?;
        let (file, meta) = open_without_links(&canonical_root, &canonical_index)?;
        if !meta.is_file() {
            return Err(StaticHostError::NotFound);
        }
        return Ok((file, meta, true));
    }
    regular_file(file, meta, sanitized)
}

fn open_without_links(
    canonical_root: &Path,
    canonical: &Path,
) -> Result<(std::fs::File, std::fs::Metadata), StaticHostError> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    let rel = canonical
        .strip_prefix(canonical_root)
        .map_err(|_| StaticHostError::TraversalAttempt)?;
    if guard::is_protected(canonical) {
        return Err(StaticHostError::Forbidden);
    }
    let names = rel
        .components()
        .map(|part| match part {
            Component::Normal(name) => Ok(name),
            _ => Err(StaticHostError::TraversalAttempt),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut current = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(canonical_root)
        .map_err(map_io_error)?;
    for (index, name) in names.iter().enumerate() {
        let name =
            std::ffi::CString::new(name.as_bytes()).map_err(|_| StaticHostError::MalformedPath)?;
        // `O_NONBLOCK` keeps a FIFO swapped in for the leaf from parking the thread.
        let flags = if index + 1 == names.len() {
            libc::O_RDONLY | libc::O_NONBLOCK
        } else {
            libc::O_PATH | libc::O_DIRECTORY
        } | libc::O_NOFOLLOW
            | libc::O_CLOEXEC;
        // SAFETY: `name` is NUL-terminated and `current` is an open descriptor.
        let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            return Err(match err.raw_os_error() {
                Some(libc::ELOOP | libc::ENOTDIR) => StaticHostError::TraversalAttempt,
                _ => map_io_error(err),
            });
        }
        // SAFETY: the kernel just returned this descriptor and nothing else owns it.
        current = unsafe { std::fs::File::from_raw_fd(fd) };
    }
    let meta = current.metadata().map_err(map_io_error)?;
    Ok((current, meta))
}

/// Resolved once per [`RECHECK_EVERY`], so that a root behind a swapped symlink follows the swap.
fn canonical_root(root: &Path) -> Result<Arc<Path>, StaticHostError> {
    static ROOTS: RootCache<Path> = RootCache::new();
    ROOTS.get_or_load(root, || {
        let canonical = std::fs::canonicalize(root).map_err(map_io_error)?;
        if !std::fs::metadata(&canonical)
            .map_err(map_io_error)?
            .is_dir()
        {
            return Err(StaticHostError::NotFound);
        }
        Ok(canonical.into())
    })
}

/// One value per document root, loaded again after [`RECHECK_EVERY`].
struct RootCache<T: ?Sized>(OnceLock<RwLock<Roots<T>>>);

type Roots<T> = HashMap<PathBuf, (Arc<T>, Instant)>;

impl<T: ?Sized> RootCache<T> {
    const fn new() -> Self {
        Self(OnceLock::new())
    }

    fn get_or_load<E>(
        &self,
        root: &Path,
        load: impl FnOnce() -> Result<Arc<T>, E>,
    ) -> Result<Arc<T>, E> {
        let roots = self.0.get_or_init(RwLock::default);
        if let Some((value, loaded)) = roots
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(root)
            && loaded.elapsed() < RECHECK_EVERY
        {
            return Ok(Arc::clone(value));
        }
        let value = load()?;
        roots
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(root.to_path_buf(), (Arc::clone(&value), Instant::now()));
        Ok(value)
    }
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

/// Reads each chunk with one positional read straight into the buffer it is sent in. A chunk
/// is one trip to the blocking pool, so a slow reader holds no blocking thread between them.
struct StaticFileBody {
    file: Arc<std::fs::File>,
    _descriptor: crate::server::ClientDescriptor,
    offset: u64,
    remaining: u64,
    reading: Option<JoinHandle<io::Result<Bytes>>>,
}

impl StaticFileBody {
    fn new(
        file: std::fs::File,
        file_len: u64,
        descriptor: crate::server::ClientDescriptor,
    ) -> Self {
        Self {
            file: Arc::new(file),
            _descriptor: descriptor,
            offset: 0,
            remaining: file_len,
            reading: None,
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
        let reading = this.reading.get_or_insert_with(|| {
            let (file, offset) = (Arc::clone(&this.file), this.offset);
            let len = this.remaining.min(STATIC_READ_CHUNK_BYTES as u64) as usize;
            tokio::task::spawn_blocking(move || {
                let mut chunk = BytesMut::zeroed(len);
                file.read_exact_at(&mut chunk, offset)?;
                Ok(chunk.freeze())
            })
        });
        let read = match Pin::new(reading).poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(joined) => joined.unwrap_or_else(|err| Err(io::Error::other(err))),
        };
        this.reading = None;
        match read {
            Ok(chunk) => {
                this.offset += chunk.len() as u64;
                this.remaining = this.remaining.saturating_sub(chunk.len() as u64);
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            }
            Err(err) => {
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
    use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};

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
        _: &[(http::HeaderName, &str)],
    ) -> Result<Found, StaticHostError> {
        lookup(root, &sanitize_static_path(path).expect("path"))
    }

    fn not_modified(found: &Found, conditions: &[(http::HeaderName, &str)]) -> bool {
        let mut headers = HeaderMap::new();
        for (name, value) in conditions {
            headers.insert(name, HeaderValue::from_str(value).expect("value"));
        }
        let mut validators = HeaderMap::new();
        validators.insert(ETAG, found.meta.etag.clone().expect("etag"));
        validators.insert(
            LAST_MODIFIED,
            found.meta.last_modified.clone().expect("date"),
        );
        client_conditional_matches(&headers, &validators)
    }

    #[test]
    fn validators_answer_conditional_requests_without_reading_the_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("page.html"), b"<p>hello</p>").expect("write");

        let fresh = find(dir.path(), "/page.html", &[]).expect("found");
        assert!(
            matches!(&fresh.content, Content::Whole(file) if file.bytes[..] == b"<p>hello</p>"[..])
        );
        let etag = fresh.meta.etag.clone().expect("etag");
        let etag = etag.to_str().expect("etag text");
        assert!(etag.starts_with('"') && etag.ends_with('"'), "{etag}");
        let modified = fresh.meta.last_modified.clone().expect("last-modified");
        let modified = modified.to_str().expect("date");
        assert!(
            crate::optimization::cache::parse_http_date(modified).is_some(),
            "{modified}"
        );

        for conditions in [
            vec![(IF_NONE_MATCH, etag)],
            vec![(IF_MODIFIED_SINCE, modified)],
        ] {
            assert!(not_modified(&fresh, &conditions));
        }
        assert!(!not_modified(&fresh, &[(IF_NONE_MATCH, "\"other\"")]));

        std::fs::write(dir.path().join("page.html"), b"<p>changed, and longer</p>").expect("write");
        let changed = find(dir.path(), "/page.html", &[]).expect("found");
        assert!(
            !not_modified(&changed, &[(IF_NONE_MATCH, etag)]),
            "a new size is a new validator"
        );
    }

    #[tokio::test]
    async fn served_files_carry_the_same_headers_from_disk_and_from_ram() {
        use crate::config::{DomainMode, OptimizationConfig};
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("site.css"), b"body{}").expect("write");
        std::fs::write(dir.path().join("logo.svg"), b"<svg/>").expect("write");
        let domain = DomainConfig {
            access: Default::default(),
            domain: "static.example".to_string(),
            mode: DomainMode::Static {
                root_dir: dir.path().to_path_buf(),
            },
            protocols: Default::default(),
            tls: Default::default(),
            limits: Default::default(),
            optimization: OptimizationConfig {
                cache_enabled: true,
                cache_ttl_secs: 600,
                cached_extensions: vec!["css".to_string()],
                ..OptimizationConfig::default()
            },
            uptime_monitor: Default::default(),
            waf: Default::default(),
            error_pages: Default::default(),
            challenge: Default::default(),
            cors: Default::default(),
            headers: Default::default(),
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
        };
        let client: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
        let serve = |method: Method, path: &str, condition: Option<(http::HeaderName, String)>| {
            let mut req = Request::builder().method(method).uri(path);
            if let Some((name, value)) = condition {
                req = req.header(name, value);
            }
            let req = req
                .body(crate::server::handler::empty_response_body())
                .expect("request");
            let domain = &domain;
            let root = dir.path().to_path_buf();
            async move {
                let resp = StaticFileServer::new()
                    .serve(&req, domain, &root, client)
                    .await;
                let (parts, body) = resp.into_parts();
                let body = body.collect().await.expect("body").to_bytes();
                (parts.status, parts.headers, body)
            }
        };

        let (status, first, body) = serve(Method::GET, "/site.css", None).await;
        assert_eq!((status, &body[..]), (StatusCode::OK, &b"body{}"[..]));
        let etag = first[ETAG].to_str().expect("etag").to_owned();
        let names: Vec<_> = first.keys().map(http::HeaderName::as_str).collect();
        assert_eq!(
            names,
            [
                "etag",
                "last-modified",
                "cache-control",
                "content-type",
                "content-length"
            ]
        );
        assert_eq!(first[CACHE_CONTROL], "public, max-age=600");
        assert_eq!(first[CONTENT_TYPE], "text/css; charset=utf-8");
        assert_eq!(first[CONTENT_LENGTH], "6");

        let (status, again, body) = serve(Method::GET, "/site.css", None).await;
        assert_eq!(
            (status, &body[..], &again),
            (StatusCode::OK, &b"body{}"[..], &first)
        );

        let (status, head, body) = serve(Method::HEAD, "/site.css", None).await;
        assert_eq!(
            (status, body.is_empty(), &head),
            (StatusCode::OK, true, &first)
        );

        let (status, cached, body) = serve(
            Method::GET,
            "/site.css",
            Some((http::header::IF_NONE_MATCH, etag)),
        )
        .await;
        assert_eq!((status, body.is_empty()), (StatusCode::NOT_MODIFIED, true));
        let names: Vec<_> = cached.keys().map(http::HeaderName::as_str).collect();
        assert_eq!(names, ["etag", "last-modified", "cache-control"]);

        let (status, svg, _) = serve(Method::GET, "/logo.svg", None).await;
        assert_eq!(status, StatusCode::OK);
        assert!(svg.get(CACHE_CONTROL).is_none());
        assert_eq!(svg[CONTENT_TYPE], "image/svg+xml");

        for _ in 0..2 {
            let (status, _, _) = serve(Method::GET, "/missing.css", None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn a_small_file_is_gzipped_once_for_the_clients_that_take_it() {
        use crate::config::{DomainMode, OptimizationConfig};
        use http::header::{CONTENT_ENCODING, VARY};
        use std::io::Read as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let css = "body { color: black; margin: 0 }\n".repeat(64);
        std::fs::write(dir.path().join("site.css"), &css).expect("write");
        std::fs::write(dir.path().join("tiny.css"), b"a{}").expect("write");
        std::fs::write(dir.path().join("logo.png"), css.as_bytes()).expect("write");
        let domain = DomainConfig {
            access: Default::default(),
            domain: "gzip.example".to_string(),
            mode: DomainMode::Static {
                root_dir: dir.path().to_path_buf(),
            },
            protocols: Default::default(),
            tls: Default::default(),
            limits: Default::default(),
            optimization: OptimizationConfig::default(),
            uptime_monitor: Default::default(),
            waf: Default::default(),
            error_pages: Default::default(),
            challenge: Default::default(),
            cors: Default::default(),
            headers: Default::default(),
            redirects: Vec::new(),
            waiting_room: Default::default(),
            grpc: Default::default(),
            rule_tests: Vec::new(),
        };
        let client: std::net::IpAddr = "198.51.100.7".parse().expect("ip");
        let serve = |method: Method, path: &str, gzip: bool, etag: Option<String>| {
            let mut req = Request::builder().method(method).uri(path);
            if let Some(etag) = etag {
                req = req.header(http::header::IF_NONE_MATCH, etag);
            }
            let req = req
                .body(crate::server::handler::empty_response_body())
                .expect("request");
            let domain = &domain;
            let root = dir.path().to_path_buf();
            async move {
                let resp = StaticFileServer::new()
                    .serve_encoded(&req, domain, &root, client, gzip)
                    .await;
                let (parts, body) = resp.into_parts();
                let body = body.collect().await.expect("body").to_bytes();
                (parts.status, parts.headers, body)
            }
        };

        let (status, plain, body) = serve(Method::GET, "/site.css", false, None).await;
        assert_eq!((status, &body[..]), (StatusCode::OK, css.as_bytes()));
        assert!(plain.get(CONTENT_ENCODING).is_none());
        let etag = plain[ETAG].to_str().expect("etag").to_owned();

        let (status, encoded, first) = serve(Method::GET, "/site.css", true, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(encoded[CONTENT_ENCODING], "gzip");
        assert_eq!(encoded[VARY], "Accept-Encoding");
        assert_eq!(encoded[ETAG], format!("W/{etag}"));
        assert_eq!(encoded[CONTENT_LENGTH], first.len().to_string());
        assert!(first.len() < css.len());
        let mut decoded = String::new();
        flate2::read::GzDecoder::new(&first[..])
            .read_to_string(&mut decoded)
            .expect("gzip");
        assert_eq!(decoded, css);

        let (_, _, second) = serve(Method::GET, "/site.css", true, None).await;
        assert_eq!(first.as_ptr(), second.as_ptr(), "compressed once");

        let (status, head, body) = serve(Method::HEAD, "/site.css", true, None).await;
        assert_eq!((status, body.is_empty()), (StatusCode::OK, true));
        assert!(head.get(CONTENT_ENCODING).is_none());

        let (status, unchanged, body) =
            serve(Method::GET, "/site.css", true, Some(etag.clone())).await;
        assert_eq!((status, body.is_empty()), (StatusCode::NOT_MODIFIED, true));
        assert!(unchanged.get(CONTENT_ENCODING).is_none());

        for path in ["/tiny.css", "/logo.png"] {
            let (status, headers, _) = serve(Method::GET, path, true, None).await;
            assert_eq!(status, StatusCode::OK);
            assert!(headers.get(CONTENT_ENCODING).is_none(), "{path}");
        }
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
        assert_eq!(big.meta.len, STATIC_READ_CHUNK_BYTES as u64 + 1);

        for path in ["/docs", "/docs/"] {
            let index = find(dir.path(), path, &[]).expect("found");
            assert_eq!(index.meta.name, "index.html");
            assert!(
                matches!(&index.content, Content::Whole(file) if file.bytes[..] == b"index"[..])
            );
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
                matches!(&found.content, Content::Whole(file) if file.bytes[..] == b"inside"[..]),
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
        assert!(
            matches!(&through_link.content, Content::Whole(file) if file.bytes[..] == b"inside"[..])
        );
    }

    #[test]
    fn own_files_are_never_served_from_a_root_that_holds_them() {
        let dir = tempfile::tempdir().expect("tempdir");
        let base = dir.path().join("node");
        let layout = crate::layout::DirectoryLayout::new(&base);
        layout.ensure_directories().expect("directories");
        std::fs::create_dir(base.join("www")).expect("mkdir");
        std::fs::write(base.join("config.json"), b"secret").expect("write");
        std::fs::write(base.join("state/index.html"), b"secret").expect("write");
        std::fs::write(base.join("www/page.html"), b"page").expect("write");
        std::os::unix::fs::symlink(base.join("config.json"), base.join("www/link.json"))
            .expect("link");
        guard::protect(&layout);

        for (root, path) in [
            (base.clone(), "/config.json"),
            (base.clone(), "/state/"),
            (base.clone(), "/state/index.html"),
            // Through the slow path, as an absolute link inside the root.
            (base.clone(), "/www/link.json"),
            (dir.path().to_path_buf(), "/node/config.json"),
            (base.join("state"), "/"),
        ] {
            let found = find(&root, path, &[]);
            assert!(
                matches!(found, Err(StaticHostError::Forbidden)),
                "{} {path}",
                root.display()
            );
        }
        find(&base, "/www/page.html", &[]).expect("an operator's own directory");
        find(&base.join("www"), "/page.html", &[]).expect("as a root of its own");
    }

    #[cfg(unix)]
    #[test]
    fn canonical_reopen_refuses_a_component_swapped_for_a_link() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().expect("tempdir");
        let root = std::fs::canonicalize(dir.path())
            .expect("canonical")
            .join("root");
        let outside = root.parent().expect("parent").join("outside");
        std::fs::create_dir_all(root.join("dir")).expect("mkdir");
        std::fs::create_dir(&outside).expect("mkdir");
        std::fs::write(root.join("dir/config.json"), b"decoy").expect("write");
        std::fs::write(outside.join("config.json"), b"secret").expect("write");
        symlink(root.join("dir"), root.join("link")).expect("link");

        let found = find(&root, "/link/config.json", &[]).expect("absolute link inside the root");
        assert!(matches!(&found.content, Content::Whole(file) if file.bytes[..] == b"decoy"[..]));

        std::fs::rename(root.join("dir"), root.join("moved")).expect("rename");
        symlink(&outside, root.join("dir")).expect("link");
        symlink(outside.join("config.json"), root.join("leaf.json")).expect("link");
        for checked in [root.join("dir/config.json"), root.join("leaf.json")] {
            assert!(matches!(
                open_without_links(&root, &checked),
                Err(StaticHostError::TraversalAttempt)
            ));
        }
    }
}
