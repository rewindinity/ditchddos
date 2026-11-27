use super::cache::CacheVariant;
use crate::config::OptimizationConfig;
use crate::server::handler::{BodyError, RespBody, empty_response_body, full_response_body};
use async_compression::Level;
use async_compression::tokio::bufread::GzipEncoder as BufReadGzipEncoder;
use bytes::{Buf, Bytes, BytesMut};
use http::header::{
    ACCEPT_ENCODING, ACCEPT_RANGES, CACHE_CONTROL, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE,
    CONTENT_TYPE, ETAG, HeaderMap, HeaderValue, TRANSFER_ENCODING, VARY,
};
use http::{Method, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use std::collections::VecDeque;
use std::io::{self, Write};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncBufRead, AsyncRead, ReadBuf};
use tokio::sync::Semaphore;

const GZIP_STREAM_CHUNK_BYTES: usize = 16 * 1024;
/// Responses compressed as they pass are compressed again for every request, so they trade a
/// little size for CPU. Cached variants are compressed once and can afford more.
const GZIP_DYNAMIC_LEVEL: u32 = 4;
const GZIP_STORED_LEVEL: u32 = 6;
const BROTLI_STORED_QUALITY: u32 = 5;
const BROTLI_WINDOW_BITS: u32 = 22;
const ZSTD_STORED_LEVEL: i32 = 9;
/// Larger inputs are compressed on the blocking pool.
const INLINE_COMPRESS_MAX_BYTES: usize = 16 * 1024;

#[must_use]
pub fn client_accepts_gzip(headers: &HeaderMap) -> bool {
    AcceptedEncodings::of(headers).gzip
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct AcceptedEncodings {
    pub(crate) gzip: bool,
    pub(crate) brotli: bool,
    pub(crate) zstd: bool,
}

impl AcceptedEncodings {
    /// Parses `Accept-Encoding` quality values per RFC 9110 §12.5.3, honoring explicit `q=0`
    /// rejections.
    pub(crate) fn of(headers: &HeaderMap) -> Self {
        let [gzip, brotli, zstd] = accepted_codings(headers);
        Self { gzip, brotli, zstd }
    }

    pub(crate) const fn allows(self, variant: CacheVariant) -> bool {
        match variant {
            CacheVariant::Identity => true,
            CacheVariant::Gzip => self.gzip,
            CacheVariant::Brotli => self.brotli,
            CacheVariant::Zstd => self.zstd,
        }
    }

    /// The densest coding the client takes and the domain offers, for a response stored in the
    /// cache. `gzip_enabled` switches all compression.
    pub(crate) const fn stored_variant(self, opt: &OptimizationConfig) -> Option<CacheVariant> {
        if !opt.gzip_enabled {
            None
        } else if self.zstd && opt.zstd_enabled {
            Some(CacheVariant::Zstd)
        } else if self.brotli && opt.brotli_enabled {
            Some(CacheVariant::Brotli)
        } else if self.gzip {
            Some(CacheVariant::Gzip)
        } else {
            None
        }
    }
}

/// Whether gzip, br and zstd are acceptable, in that order.
fn accepted_codings(headers: &HeaderMap) -> [bool; 3] {
    let mut explicit: [Option<bool>; 3] = [None; 3];
    let mut wildcard: Option<bool> = None;

    for val in headers.get_all(ACCEPT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            continue;
        };
        for item in raw.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }

            let mut parts = trimmed.split(';');
            let Some(coding) = parts.next().map(str::trim) else {
                continue;
            };

            let mut q_positive = true;
            let mut valid_params = true;
            for param in parts {
                let param = param.trim();
                if param.is_empty() {
                    continue;
                }
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    match parse_qvalue_positive(v.trim()) {
                        Some(pos) => q_positive = pos,
                        None => {
                            valid_params = false;
                            break;
                        }
                    }
                }
            }

            if !valid_params {
                continue;
            }

            if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                explicit[0] = Some(q_positive);
            } else if coding.eq_ignore_ascii_case("br") {
                explicit[1] = Some(q_positive);
            } else if coding.eq_ignore_ascii_case("zstd") {
                explicit[2] = Some(q_positive);
            } else if coding == "*" {
                wildcard = Some(q_positive);
            }
        }
    }

    explicit.map(|coding| coding.or(wildcard).unwrap_or(false))
}

fn parse_qvalue_positive(raw: &str) -> Option<bool> {
    let q: f32 = raw.parse().ok()?;
    if !(0.0..=1.0).contains(&q) {
        return None;
    }
    Some(q > 0.0)
}

#[must_use]
pub fn is_compressible_content_type(headers: &HeaderMap) -> bool {
    let Some(raw) = headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    if essence.is_empty() || essence.eq_ignore_ascii_case("text/event-stream") {
        return false;
    }

    let Some((top, sub)) = essence.split_once('/') else {
        return false;
    };
    let top = top.trim();
    let sub = sub.trim();

    if top.eq_ignore_ascii_case("text") {
        return true;
    }
    if top.eq_ignore_ascii_case("application") {
        return sub.eq_ignore_ascii_case("javascript")
            || sub.eq_ignore_ascii_case("x-javascript")
            || sub.eq_ignore_ascii_case("ecmascript")
            || sub.eq_ignore_ascii_case("json")
            || sub.eq_ignore_ascii_case("xml")
            || ends_with_ignore_ascii_case(sub, "+json")
            || ends_with_ignore_ascii_case(sub, "+xml");
    }
    if top.eq_ignore_ascii_case("image") {
        return sub.eq_ignore_ascii_case("svg+xml");
    }

    false
}

fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    haystack.len() >= suffix.len()
        && haystack[haystack.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

#[must_use]
pub(crate) fn has_non_identity_encoding(headers: &HeaderMap) -> bool {
    headers
        .get_all(CONTENT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .any(|tok| !tok.eq_ignore_ascii_case("identity"))
}

#[must_use]
pub(crate) fn is_gzip_encoded(headers: &HeaderMap) -> bool {
    let mut saw_any = false;
    for val in headers.get_all(CONTENT_ENCODING) {
        let Ok(raw) = val.to_str() else {
            return false;
        };
        for tok in raw.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if !tok.eq_ignore_ascii_case("gzip") && !tok.eq_ignore_ascii_case("x-gzip") {
                return false;
            }
            saw_any = true;
        }
    }
    saw_any
}

#[must_use]
pub(crate) fn has_no_transform_directive(headers: &HeaderMap) -> bool {
    headers
        .get_all(CACHE_CONTROL)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|d| {
            d.split('=')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("no-transform")
        })
}

pub(crate) fn ensure_vary_accept_encoding(headers: &mut HeaderMap) {
    let already_varies = headers
        .get_all(VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| {
            let t = tok.trim();
            t == "*" || t.eq_ignore_ascii_case("accept-encoding")
        });

    if already_varies {
        return;
    }

    if let Some(existing) = headers
        .get(VARY)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && let Ok(combined) = HeaderValue::from_str(&format!("{existing}, Accept-Encoding"))
    {
        headers.insert(VARY, combined);
        return;
    }

    headers.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
}

pub(crate) fn apply_gzip_response_headers(
    headers: &mut HeaderMap,
    exact_compressed_len: Option<usize>,
) {
    apply_encoded_response_headers(headers, CacheVariant::Gzip, exact_compressed_len);
}

/// Applies `Content-Encoding`, updates `Vary`, strips `Accept-Ranges`, and converts strong
/// `ETag` validators to weak (`W/...`) per RFC 9110 §8.8.3.2 because payload octets changed.
pub(crate) fn apply_encoded_response_headers(
    headers: &mut HeaderMap,
    variant: CacheVariant,
    exact_compressed_len: Option<usize>,
) {
    headers.insert(CONTENT_ENCODING, HeaderValue::from_static(variant.label()));
    ensure_vary_accept_encoding(headers);
    headers.remove(ACCEPT_RANGES);
    headers.remove(TRANSFER_ENCODING);

    match exact_compressed_len {
        Some(len) => {
            headers.insert(CONTENT_LENGTH, HeaderValue::from(len));
        }
        None => {
            headers.remove(CONTENT_LENGTH);
        }
    }

    if let Some(etag) = headers
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        && etag.starts_with('"')
        && let Ok(weak) = HeaderValue::from_str(&format!("W/{etag}"))
    {
        headers.insert(ETAG, weak);
    }
}

/// Compresses a whole body for the cache. Fails with `WouldBlock` while the node already runs
/// as many stored-level compressions as half its cores, so a miss flood cannot fill the
/// blocking pool; the caller then serves what it already has.
pub(crate) async fn compress_bytes(variant: CacheVariant, input: Bytes) -> io::Result<Bytes> {
    if input.len() <= INLINE_COMPRESS_MAX_BYTES {
        return compress_stored(variant, &input);
    }
    let permit = stored_compressions()
        .clone()
        .try_acquire_owned()
        .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        compress_stored(variant, &input)
    })
    .await
    .map_err(io::Error::other)?
}

fn stored_compressions() -> &'static Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, std::num::NonZero::get);
        Arc::new(Semaphore::new((cores / 2).max(1)))
    })
}

async fn compress_gzip_dynamic(input: Bytes) -> io::Result<Bytes> {
    compress_off_reactor(input, |input| gzip(input, GZIP_DYNAMIC_LEVEL)).await
}

async fn compress_off_reactor(
    input: Bytes,
    work: impl FnOnce(&Bytes) -> io::Result<Bytes> + Send + 'static,
) -> io::Result<Bytes> {
    if input.len() <= INLINE_COMPRESS_MAX_BYTES {
        return work(&input);
    }
    tokio::task::spawn_blocking(move || work(&input))
        .await
        .map_err(io::Error::other)?
}

fn compress_stored(variant: CacheVariant, input: &Bytes) -> io::Result<Bytes> {
    match variant {
        CacheVariant::Identity => Ok(input.clone()),
        CacheVariant::Gzip => gzip(input, GZIP_STORED_LEVEL),
        CacheVariant::Brotli => {
            let mut encoder = brotli::CompressorWriter::new(
                Vec::with_capacity(input.len() / 2 + 32),
                4096,
                BROTLI_STORED_QUALITY,
                BROTLI_WINDOW_BITS,
            );
            encoder.write_all(input)?;
            Ok(Bytes::from(encoder.into_inner()))
        }
        CacheVariant::Zstd => zstd::bulk::compress(input, ZSTD_STORED_LEVEL).map(Bytes::from),
    }
}

fn gzip(input: &[u8], level: u32) -> io::Result<Bytes> {
    let mut encoder = flate2::write::GzEncoder::new(
        Vec::with_capacity(input.len() / 2 + 32),
        flate2::Compression::new(level),
    );
    encoder.write_all(input)?;
    encoder.finish().map(Bytes::from)
}

pub(crate) fn parse_single_content_length(headers: &HeaderMap) -> Option<u64> {
    let mut parsed: Option<u64> = None;
    for val in headers.get_all(CONTENT_LENGTH) {
        let s = val.to_str().ok()?.trim();
        let n = s.parse::<u64>().ok()?;
        match parsed {
            Some(prev) if prev != n => return None,
            None => parsed = Some(n),
            Some(_) => {}
        }
    }
    parsed
}

pub(crate) async fn maybe_gzip_response_stream(
    mut resp: Response<RespBody>,
    req_method: &Method,
    client_wants_gzip: bool,
    gzip_enabled: bool,
    gzip_min_bytes: usize,
) -> Response<RespBody> {
    if !gzip_enabled {
        return resp;
    }

    let status = resp.status();
    if status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return resp;
    }

    if has_non_identity_encoding(resp.headers())
        || has_no_transform_directive(resp.headers())
        || resp.headers().contains_key(CONTENT_RANGE)
        || !is_compressible_content_type(resp.headers())
    {
        return resp;
    }

    ensure_vary_accept_encoding(resp.headers_mut());

    if *req_method == Method::HEAD || !client_wants_gzip {
        return resp;
    }

    if let Some(declared_len) = parse_single_content_length(resp.headers())
        && declared_len <= gzip_min_bytes as u64
    {
        return resp;
    }

    let (mut parts, mut body) = resp.into_parts();
    if body.is_end_stream() {
        return Response::from_parts(parts, body);
    }

    let mut prefetched: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut data_bytes: usize = 0;
    let mut saw_trailers = false;

    loop {
        match body.frame().await {
            None => {
                let replayed = coalesce_or_replay(prefetched, data_bytes, saw_trailers);
                return Response::from_parts(parts, replayed);
            }
            Some(Err(err)) => {
                let err_body = ReplayResponseBody::with_error(prefetched, err).boxed();
                return Response::from_parts(parts, err_body);
            }
            Some(Ok(frame)) => {
                if let Some(data) = frame.data_ref() {
                    data_bytes = data_bytes.saturating_add(data.len());
                } else if frame.is_trailers() {
                    saw_trailers = true;
                }
                prefetched.push_back(frame);

                if data_bytes > gzip_min_bytes {
                    if body.is_end_stream() && !saw_trailers {
                        let raw = merge_data_frames(prefetched, data_bytes);
                        return match compress_gzip_dynamic(raw.clone()).await {
                            Ok(compressed) => {
                                apply_gzip_response_headers(
                                    &mut parts.headers,
                                    Some(compressed.len()),
                                );
                                Response::from_parts(parts, full_response_body(compressed))
                            }
                            Err(_) => Response::from_parts(parts, full_response_body(raw)),
                        };
                    }

                    apply_gzip_response_headers(&mut parts.headers, None);
                    let stream_body = GzipStreamBody::from_prefetched(prefetched, body).boxed();
                    return Response::from_parts(parts, stream_body);
                }

                if body.is_end_stream() {
                    let replayed = coalesce_or_replay(prefetched, data_bytes, saw_trailers);
                    return Response::from_parts(parts, replayed);
                }
            }
        }
    }
}

fn merge_data_frames(mut frames: VecDeque<Frame<Bytes>>, total_len: usize) -> Bytes {
    if frames.len() == 1
        && let Some(single) = frames.pop_front()
        && let Ok(bytes) = single.into_data()
    {
        return bytes;
    }

    let mut buf = BytesMut::with_capacity(total_len);
    for frame in frames {
        if let Ok(data) = frame.into_data() {
            buf.extend_from_slice(&data);
        }
    }
    buf.freeze()
}

fn coalesce_or_replay(
    frames: VecDeque<Frame<Bytes>>,
    total_len: usize,
    saw_trailers: bool,
) -> RespBody {
    if !saw_trailers {
        if total_len == 0 {
            return empty_response_body();
        }
        return full_response_body(merge_data_frames(frames, total_len));
    }
    ReplayResponseBody::new(frames, None).boxed()
}

pub(crate) struct ReplayResponseBody {
    prefetched: VecDeque<Frame<Bytes>>,
    inner: Option<RespBody>,
    terminal_error: Option<BodyError>,
}

impl ReplayResponseBody {
    pub(crate) const fn new(prefetched: VecDeque<Frame<Bytes>>, inner: Option<RespBody>) -> Self {
        Self {
            prefetched,
            inner,
            terminal_error: None,
        }
    }

    pub(crate) const fn with_error(prefetched: VecDeque<Frame<Bytes>>, err: BodyError) -> Self {
        Self {
            prefetched,
            inner: None,
            terminal_error: Some(err),
        }
    }
}

impl Body for ReplayResponseBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();

        if let Some(frame) = this.prefetched.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }

        if let Some(err) = this.terminal_error.take() {
            return Poll::Ready(Some(Err(err)));
        }

        let Some(inner) = &mut this.inner else {
            return Poll::Ready(None);
        };

        match Pin::new(inner).poll_frame(cx) {
            Poll::Ready(None) => {
                this.inner = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.inner = None;
                Poll::Ready(Some(Err(err)))
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.prefetched.is_empty()
            && self.terminal_error.is_none()
            && self.inner.as_ref().is_none_or(Body::is_end_stream)
    }
}

/// Adapts HTTP `Bytes` frames directly as an `AsyncBufRead` source so `GzipEncoder` reads slices
/// without an intermediate copy buffer.
struct BodyBufReader {
    pending: VecDeque<Bytes>,
    inner: RespBody,
    trailers: Option<HeaderMap>,
    upstream_error: Option<BodyError>,
    eof: bool,
}

impl AsyncRead for BodyBufReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let available = match self.as_mut().poll_fill_buf(cx) {
            Poll::Ready(Ok(slice)) => slice,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Pending => return Poll::Pending,
        };

        if available.is_empty() {
            return Poll::Ready(Ok(()));
        }

        let amt = available.len().min(buf.remaining());
        buf.put_slice(&available[..amt]);
        self.consume(amt);
        Poll::Ready(Ok(()))
    }
}

impl AsyncBufRead for BodyBufReader {
    fn poll_fill_buf(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<&[u8]>> {
        let this = self.get_mut();

        while this.pending.front().is_some_and(Bytes::is_empty) {
            this.pending.pop_front();
        }

        if this.pending.is_empty() && !this.eof {
            loop {
                match Pin::new(&mut this.inner).poll_frame(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(None) => {
                        this.eof = true;
                        break;
                    }
                    Poll::Ready(Some(Err(err))) => {
                        this.eof = true;
                        this.upstream_error = Some(err);
                        return Poll::Ready(Err(io::Error::other(
                            "upstream response stream error",
                        )));
                    }
                    Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                        Ok(data) if !data.is_empty() => {
                            this.pending.push_back(data);
                            break;
                        }
                        Ok(_) => continue,
                        Err(other) => {
                            if let Ok(trailers) = other.into_trailers() {
                                match &mut this.trailers {
                                    Some(existing) => existing.extend(trailers),
                                    None => this.trailers = Some(trailers),
                                }
                            }
                        }
                    },
                }
            }
        }

        match this.pending.front() {
            Some(front) => Poll::Ready(Ok(&front[..])),
            None => Poll::Ready(Ok(&[])),
        }
    }

    fn consume(self: Pin<&mut Self>, amt: usize) {
        let this = self.get_mut();
        if amt == 0 {
            return;
        }
        if let Some(front) = this.pending.front_mut() {
            let step = amt.min(front.len());
            front.advance(step);
            if front.is_empty() {
                this.pending.pop_front();
            }
        }
    }
}

struct GzipStreamState {
    encoder: BufReadGzipEncoder<BodyBufReader>,
    scratch: Vec<u8>,
    done: bool,
}

struct GzipStreamBody {
    /// `Mutex` satisfies `BoxBody`'s `Sync` requirement; accessed exclusively via `get_mut()`.
    state: Mutex<GzipStreamState>,
}

impl GzipStreamBody {
    fn from_prefetched(prefetched: VecDeque<Frame<Bytes>>, inner: RespBody) -> Self {
        let mut pending = VecDeque::with_capacity(prefetched.len());
        let mut trailers: Option<HeaderMap> = None;

        for frame in prefetched {
            match frame.into_data() {
                Ok(data) if !data.is_empty() => pending.push_back(data),
                Ok(_) => {}
                Err(other) => {
                    if let Ok(tr) = other.into_trailers() {
                        match &mut trailers {
                            Some(existing) => existing.extend(tr),
                            None => trailers = Some(tr),
                        }
                    }
                }
            }
        }

        let reader = BodyBufReader {
            pending,
            inner,
            trailers,
            upstream_error: None,
            eof: false,
        };

        Self {
            state: Mutex::new(GzipStreamState {
                encoder: BufReadGzipEncoder::with_quality(
                    reader,
                    Level::Precise(GZIP_DYNAMIC_LEVEL as i32),
                ),
                scratch: vec![0u8; GZIP_STREAM_CHUNK_BYTES],
                done: false,
            }),
        }
    }
}

impl Body for GzipStreamBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Ok(state) = self.get_mut().state.get_mut() else {
            return Poll::Ready(None);
        };

        if state.done {
            return Poll::Ready(None);
        }

        let mut read_buf = ReadBuf::new(&mut state.scratch);
        match Pin::new(&mut state.encoder).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n > 0 {
                    let chunk = Bytes::copy_from_slice(read_buf.filled());
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                if let Some(trailers) = state.encoder.get_mut().trailers.take() {
                    state.done = true;
                    return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                }
                state.done = true;
                Poll::Ready(None)
            }
            Poll::Ready(Err(io_err)) => {
                state.done = true;
                if let Some(upstream_err) = state.encoder.get_mut().upstream_error.take() {
                    Poll::Ready(Some(Err(upstream_err)))
                } else {
                    Poll::Ready(Some(Err(BodyError::Compression(io_err))))
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.state.lock().map_or(true, |s| s.done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_encoding_parses_qvalues_and_wildcards() {
        let mut h = HeaderMap::new();
        assert!(!client_accepts_gzip(&h));

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("br, deflate"));
        assert!(!client_accepts_gzip(&h));

        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("deflate, gzip;q=0.8, br"),
        );
        assert!(client_accepts_gzip(&h));

        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_static("gzip;q=0, *;q=0.5"),
        );
        assert!(!client_accepts_gzip(&h));

        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("*;q=0.5"));
        assert!(client_accepts_gzip(&h));
    }

    #[test]
    fn classifies_compressible_text_media_types() {
        let check = |ct: &'static str| {
            let mut h = HeaderMap::new();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
            is_compressible_content_type(&h)
        };

        assert!(check("text/html; charset=utf-8"));
        assert!(check("text/css"));
        assert!(check("application/javascript"));
        assert!(check("text/javascript"));
        assert!(check("application/json; charset=utf-8"));
        assert!(check("application/problem+json"));
        assert!(check("application/xml"));
        assert!(check("text/xml"));
        assert!(check("image/svg+xml"));

        assert!(!check("text/event-stream"));
        assert!(!check("image/png"));
        assert!(!check("image/webp"));
        assert!(!check("font/woff2"));
        assert!(!check("application/octet-stream"));
    }
}
