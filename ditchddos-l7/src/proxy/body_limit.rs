use crate::server::handler::{BodyError, ReqBody};
use bytes::{Bytes, BytesMut};
use http::HeaderMap;
use http::header::CONTENT_LENGTH;
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, Full};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::Sleep;

const INLINE_PREFETCH_CAP: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentLengthVerdict {
    Valid(Option<u64>),
    TooLarge { declared: u64, limit: u64 },
    Invalid,
}

/// Validates `Content-Length` headers (rejecting conflicting values to prevent CL.CL smuggling)
/// and compares both header and lower body size hint against `max_bytes`.
#[must_use]
pub fn inspect_content_length(
    headers: &HeaderMap,
    body: &ReqBody,
    max_bytes: u64,
) -> ContentLengthVerdict {
    let mut parsed_len: Option<u64> = None;

    for raw in headers.get_all(CONTENT_LENGTH) {
        let Ok(text) = raw.to_str() else {
            return ContentLengthVerdict::Invalid;
        };
        let trimmed = text.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return ContentLengthVerdict::Invalid;
        }
        let Ok(val) = trimmed.parse::<u64>() else {
            return ContentLengthVerdict::TooLarge {
                declared: u64::MAX,
                limit: max_bytes,
            };
        };
        match parsed_len {
            Some(prev) if prev != val => return ContentLengthVerdict::Invalid,
            None => parsed_len = Some(val),
            Some(_) => {}
        }
    }

    if let Some(declared) = parsed_len
        && declared > max_bytes
    {
        return ContentLengthVerdict::TooLarge {
            declared,
            limit: max_bytes,
        };
    }

    let hint_lower = body.size_hint().lower();
    if hint_lower > max_bytes {
        return ContentLengthVerdict::TooLarge {
            declared: hint_lower,
            limit: max_bytes,
        };
    }

    ContentLengthVerdict::Valid(parsed_len)
}

/// The declared length the listener already validated, so the proxy need not parse it again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CheckedContentLength(pub(crate) Option<u64>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyAbortReason {
    PayloadTooLarge,
    ClientReadTimeout,
    ClientStreamError,
}

impl BodyAbortReason {
    const fn to_code(self) -> u8 {
        match self {
            Self::PayloadTooLarge => 1,
            Self::ClientReadTimeout => 2,
            Self::ClientStreamError => 3,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::PayloadTooLarge),
            2 => Some(Self::ClientReadTimeout),
            3 => Some(Self::ClientStreamError),
            _ => None,
        }
    }
}

/// Coordinates immediate upstream cancellation when a streaming request body violates limits mid-flight.
#[derive(Debug, Default)]
pub(crate) struct BodyAbortSignal {
    state: AtomicU8,
    notify: Notify,
}

impl BodyAbortSignal {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn trigger(&self, reason: BodyAbortReason) {
        if self
            .state
            .compare_exchange(0, reason.to_code(), Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            self.notify.notify_waiters();
        }
    }

    #[must_use]
    pub(crate) fn reason(&self) -> Option<BodyAbortReason> {
        BodyAbortReason::from_code(self.state.load(Ordering::Acquire))
    }

    pub(crate) async fn wait(&self) -> BodyAbortReason {
        loop {
            if let Some(reason) = self.reason() {
                return reason;
            }
            let notified = self.notify.notified();
            if let Some(reason) = self.reason() {
                return reason;
            }
            notified.await;
        }
    }
}

pub(crate) enum PreparedRequestBody {
    Empty,
    Buffered(Bytes),
    Streaming {
        body: ReqBody,
        declared_len: Option<u64>,
        signal: Arc<BodyAbortSignal>,
    },
}

impl PreparedRequestBody {
    #[must_use]
    pub(crate) fn into_parts(
        self,
    ) -> (
        ReqBody,
        Option<u64>,
        Option<Arc<BodyAbortSignal>>,
        Option<Bytes>,
    ) {
        match self {
            Self::Empty => (
                Empty::<Bytes>::new()
                    .map_err(|never| match never {})
                    .boxed(),
                Some(0),
                None,
                Some(Bytes::new()),
            ),
            Self::Buffered(bytes) => {
                let len = bytes.len() as u64;
                let replay = bytes.clone();
                (
                    Full::new(bytes).map_err(|never| match never {}).boxed(),
                    Some(len),
                    None,
                    Some(replay),
                )
            }
            Self::Streaming {
                body,
                declared_len,
                signal,
            } => (body, declared_len, Some(signal), None),
        }
    }
}

pub(crate) async fn prepare_request_body(
    mut body: ReqBody,
    declared_len: Option<u64>,
    max_bytes: u64,
    frame_timeout: Option<Duration>,
) -> Result<PreparedRequestBody, BodyAbortReason> {
    if body.is_end_stream() {
        return Ok(PreparedRequestBody::Empty);
    }

    let prefetch_budget = max_bytes.min(INLINE_PREFETCH_CAP as u64) as usize;
    let mut prefetched_frames: VecDeque<Frame<Bytes>> = VecDeque::new();
    let mut total_bytes: u64 = 0;
    let mut saw_trailers = false;

    loop {
        let next_frame = match frame_timeout {
            Some(timeout) => match tokio::time::timeout(timeout, body.frame()).await {
                Ok(res) => res,
                Err(_) => return Err(BodyAbortReason::ClientReadTimeout),
            },
            None => body.frame().await,
        };

        let Some(frame_res) = next_frame else {
            return Ok(coalesce_completed_prefetch(
                prefetched_frames,
                total_bytes as usize,
                saw_trailers,
            ));
        };

        let frame = frame_res.map_err(|_| BodyAbortReason::ClientStreamError)?;
        if let Some(data) = frame.data_ref() {
            total_bytes = total_bytes.saturating_add(data.len() as u64);
            if total_bytes > max_bytes {
                return Err(BodyAbortReason::PayloadTooLarge);
            }
        } else if frame.is_trailers() {
            saw_trailers = true;
        }

        prefetched_frames.push_back(frame);

        if body.is_end_stream() {
            return Ok(coalesce_completed_prefetch(
                prefetched_frames,
                total_bytes as usize,
                saw_trailers,
            ));
        }

        if max_bytes > INLINE_PREFETCH_CAP as u64 && total_bytes as usize >= prefetch_budget {
            let signal = Arc::new(BodyAbortSignal::new());
            let stream_body = LimitedRequestBody {
                prefetched: prefetched_frames,
                inner: body,
                bytes_read: total_bytes,
                max_bytes,
                declared_len,
                frame_timeout,
                frame_sleep: None,
                signal: Arc::clone(&signal),
                aborted: false,
            }
            .boxed();

            return Ok(PreparedRequestBody::Streaming {
                body: stream_body,
                declared_len,
                signal,
            });
        }
    }
}

fn coalesce_completed_prefetch(
    mut frames: VecDeque<Frame<Bytes>>,
    total_data_len: usize,
    saw_trailers: bool,
) -> PreparedRequestBody {
    if frames.is_empty() || (!saw_trailers && total_data_len == 0) {
        return PreparedRequestBody::Empty;
    }

    if !saw_trailers {
        if frames.len() == 1
            && let Some(single) = frames.pop_front()
            && let Ok(bytes) = single.into_data()
        {
            return PreparedRequestBody::Buffered(bytes);
        }

        let mut merged = BytesMut::with_capacity(total_data_len);
        for frame in frames {
            if let Ok(data) = frame.into_data() {
                merged.extend_from_slice(&data);
            }
        }
        return PreparedRequestBody::Buffered(merged.freeze());
    }

    let signal = Arc::new(BodyAbortSignal::new());
    let stream_body = LimitedRequestBody {
        prefetched: frames,
        inner: Empty::<Bytes>::new()
            .map_err(|never| match never {})
            .boxed(),
        bytes_read: total_data_len as u64,
        max_bytes: total_data_len as u64,
        declared_len: None,
        frame_timeout: None,
        frame_sleep: None,
        signal: Arc::clone(&signal),
        aborted: false,
    }
    .boxed();

    PreparedRequestBody::Streaming {
        body: stream_body,
        declared_len: None,
        signal,
    }
}

struct LimitedRequestBody {
    prefetched: VecDeque<Frame<Bytes>>,
    inner: ReqBody,
    bytes_read: u64,
    max_bytes: u64,
    declared_len: Option<u64>,
    frame_timeout: Option<Duration>,
    frame_sleep: Option<Pin<Box<Sleep>>>,
    signal: Arc<BodyAbortSignal>,
    aborted: bool,
}

impl Body for LimitedRequestBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.aborted {
            return Poll::Ready(None);
        }

        if let Some(frame) = self.prefetched.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }

        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.frame_sleep = None;
                if let Some(data) = frame.data_ref() {
                    this.bytes_read = this.bytes_read.saturating_add(data.len() as u64);
                    if this.bytes_read > this.max_bytes {
                        this.aborted = true;
                        this.signal.trigger(BodyAbortReason::PayloadTooLarge);
                        return Poll::Ready(Some(Err(BodyError::PayloadTooLarge)));
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                this.frame_sleep = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(err))) => {
                this.frame_sleep = None;
                this.aborted = true;
                this.signal.trigger(BodyAbortReason::ClientStreamError);
                Poll::Ready(Some(Err(err)))
            }
            Poll::Pending => {
                if let Some(timeout) = this.frame_timeout {
                    let sleep = this
                        .frame_sleep
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                    if sleep.as_mut().poll(cx).is_ready() {
                        this.frame_sleep = None;
                        this.aborted = true;
                        this.signal.trigger(BodyAbortReason::ClientReadTimeout);
                        return Poll::Ready(Some(Err(BodyError::ClientReadTimeout)));
                    }
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.aborted || (self.prefetched.is_empty() && self.inner.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if let Some(exact) = self.declared_len {
            let mut hint = SizeHint::new();
            hint.set_exact(exact);
            hint
        } else {
            let mut hint = SizeHint::new();
            hint.set_upper(self.max_bytes);
            hint
        }
    }
}
