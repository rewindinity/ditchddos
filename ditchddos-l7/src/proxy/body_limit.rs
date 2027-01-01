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
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

pub(crate) const BODY_LIMIT_RULE_ID: &str = "body-size-limit";
pub(crate) const INVALID_LENGTH_RULE_ID: &str = "invalid-content-length";

const INLINE_PREFETCH_CAP: usize = 64 * 1024;

/// Data frames up to this size are merged with their neighbours while they wait in a [`FrameQueue`].
const SMALL_FRAME: usize = 4 * 1024;

/// Frames held for a later replay. A `Frame` takes about a hundred bytes however little data it
/// carries, so small ones are merged, or a body sent byte by byte would cost that much per byte.
#[derive(Default)]
pub(crate) struct FrameQueue {
    frames: VecDeque<Frame<Bytes>>,
    /// Small pieces being merged; they come after everything in `frames`.
    tail: BytesMut,
}

impl FrameQueue {
    pub(crate) fn push(&mut self, frame: Frame<Bytes>) {
        let data = match frame.into_data() {
            Ok(data) => data,
            Err(trailers) => {
                self.flush();
                self.frames.push_back(trailers);
                return;
            }
        };
        if data.is_empty() {
            return;
        }
        if data.len() > SMALL_FRAME {
            self.flush();
            self.frames.push_back(Frame::data(data));
            return;
        }
        if self.tail.is_empty() {
            // A small body in one piece, the usual case, is never copied.
            match self.frames.back().and_then(Frame::data_ref) {
                Some(last) if last.len() <= SMALL_FRAME => {
                    self.tail.extend_from_slice(last);
                    self.frames.pop_back();
                }
                _ => {
                    self.frames.push_back(Frame::data(data));
                    return;
                }
            }
        }
        self.tail.extend_from_slice(&data);
    }

    fn flush(&mut self) {
        if !self.tail.is_empty() {
            let merged = std::mem::take(&mut self.tail).freeze();
            self.frames.push_back(Frame::data(merged));
        }
    }

    pub(crate) fn into_frames(mut self) -> VecDeque<Frame<Bytes>> {
        self.flush();
        self.frames
    }
}

/// The slowest a whole body may arrive: after `grace`, at least `min_rate_bytes` a second on
/// average, so trickling a byte at a time cannot hold a connection for weeks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BodyPace {
    pub(crate) min_rate_bytes: u64,
    pub(crate) grace: Duration,
}

impl BodyPace {
    /// What the ports outside any domain hold their clients to.
    pub(crate) const DEFAULT: Self = Self {
        min_rate_bytes: 512,
        grace: Duration::from_secs(10),
    };

    #[must_use]
    pub(crate) fn of(limits: &crate::config::DomainLimits) -> Option<Self> {
        (limits.body_min_rate_bytes > 0).then(|| Self {
            min_rate_bytes: limits.body_min_rate_bytes,
            grace: Duration::from_secs(limits.body_grace_secs),
        })
    }

    #[must_use]
    pub(crate) fn deadline(self, started: Instant, received: u64) -> Instant {
        let earned = received.saturating_mul(1000) / self.min_rate_bytes.max(1);
        started + self.grace + Duration::from_millis(earned)
    }
}

/// The sooner of the next gap's end and the body's pace deadline.
fn next_deadline(
    gap: Option<Duration>,
    pace: Option<BodyPace>,
    started: Instant,
    received: u64,
) -> Option<Instant> {
    let gap = gap.map(|gap| Instant::now() + gap);
    let paced = pace.map(|pace| pace.deadline(started, received));
    match (gap, paced) {
        (Some(gap), Some(paced)) => Some(gap.min(paced)),
        (gap, paced) => gap.or(paced),
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum CollectError {
    TooLarge,
    TimedOut,
    Stream,
}

/// Reads a whole body the edge answers itself, within `limit` bytes, `pace` and `cap`.
pub(crate) async fn collect_paced<B>(
    mut body: B,
    limit: usize,
    pace: BodyPace,
    cap: Duration,
) -> Result<Bytes, CollectError>
where
    B: Body<Data = Bytes> + Unpin,
{
    let started = Instant::now();
    let mut collected = BytesMut::new();
    loop {
        let deadline = pace
            .deadline(started, collected.len() as u64)
            .min(started + cap);
        let frame = match tokio::time::timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(CollectError::TimedOut),
            Ok(None) => return Ok(collected.freeze()),
            Ok(Some(Err(_))) => return Err(CollectError::Stream),
            Ok(Some(Ok(frame))) => frame,
        };
        if let Ok(data) = frame.into_data() {
            if collected.len().saturating_add(data.len()) > limit {
                return Err(CollectError::TooLarge);
            }
            collected.extend_from_slice(&data);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentLengthVerdict {
    Valid(Option<u64>),
    TooLarge { declared: u64, limit: u64 },
    Invalid,
}

impl ContentLengthVerdict {
    /// The checked length, or the status, body and rule id of the answer that refuses it.
    pub(crate) const fn length_or_refusal(
        self,
    ) -> Result<Option<u64>, (http::StatusCode, &'static str, &'static str)> {
        match self {
            Self::Valid(len) => Ok(len),
            Self::TooLarge { .. } => Err((
                http::StatusCode::PAYLOAD_TOO_LARGE,
                "Payload Too Large\n",
                BODY_LIMIT_RULE_ID,
            )),
            Self::Invalid => Err((
                http::StatusCode::BAD_REQUEST,
                "Invalid Content-Length header\n",
                INVALID_LENGTH_RULE_ID,
            )),
        }
    }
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
    ended: AtomicBool,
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

    /// Whether the body is gone: sent to the backend in full, or given up.
    pub(crate) fn has_ended(&self) -> bool {
        self.ended.load(Ordering::Acquire)
    }

    pub(crate) async fn ended(&self) {
        loop {
            let notified = self.notify.notified();
            if self.has_ended() {
                return;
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
    pace: Option<BodyPace>,
) -> Result<PreparedRequestBody, BodyAbortReason> {
    if body.is_end_stream() {
        return Ok(PreparedRequestBody::Empty);
    }

    let started = Instant::now();
    let prefetch_budget = max_bytes.min(INLINE_PREFETCH_CAP as u64) as usize;
    let mut prefetched_frames = FrameQueue::default();
    let mut total_bytes: u64 = 0;
    let mut saw_trailers = false;

    loop {
        let next_frame = match next_deadline(frame_timeout, pace, started, total_bytes) {
            Some(deadline) => match tokio::time::timeout_at(deadline, body.frame()).await {
                Ok(res) => res,
                Err(_) => return Err(BodyAbortReason::ClientReadTimeout),
            },
            None => body.frame().await,
        };

        let Some(frame_res) = next_frame else {
            return Ok(coalesce_completed_prefetch(
                prefetched_frames.into_frames(),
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

        prefetched_frames.push(frame);

        if body.is_end_stream() {
            return Ok(coalesce_completed_prefetch(
                prefetched_frames.into_frames(),
                total_bytes as usize,
                saw_trailers,
            ));
        }

        if max_bytes > INLINE_PREFETCH_CAP as u64 && total_bytes as usize >= prefetch_budget {
            let signal = Arc::new(BodyAbortSignal::new());
            let stream_body = LimitedRequestBody {
                prefetched: prefetched_frames.into_frames(),
                inner: body,
                bytes_read: total_bytes,
                max_bytes,
                declared_len,
                frame_timeout,
                pace,
                started,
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
        pace: None,
        started: Instant::now(),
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
    pace: Option<BodyPace>,
    started: Instant,
    frame_sleep: Option<Pin<Box<Sleep>>>,
    signal: Arc<BodyAbortSignal>,
    aborted: bool,
}

/// Hyper drops the body once it has written all of it, or when its connection ends.
impl Drop for LimitedRequestBody {
    fn drop(&mut self) {
        self.signal.ended.store(true, Ordering::Release);
        self.signal.notify.notify_waiters();
    }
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
                if this.frame_sleep.is_none()
                    && let Some(deadline) =
                        next_deadline(this.frame_timeout, this.pace, this.started, this.bytes_read)
                {
                    this.frame_sleep = Some(Box::pin(tokio::time::sleep_until(deadline)));
                }
                if let Some(sleep) = this.frame_sleep.as_mut()
                    && sleep.as_mut().poll(cx).is_ready()
                {
                    this.frame_sleep = None;
                    this.aborted = true;
                    this.signal.trigger(BodyAbortReason::ClientReadTimeout);
                    return Poll::Ready(Some(Err(BodyError::ClientReadTimeout)));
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

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt as _;
    use http_body_util::StreamBody;

    /// `count` pieces of `piece` bytes, one every `every`.
    fn trickle(count: usize, piece: usize, every: Duration) -> ReqBody {
        let stream = futures_util::stream::iter(0..count).then(move |_| async move {
            tokio::time::sleep(every).await;
            Ok::<_, BodyError>(Frame::data(Bytes::from(vec![b'x'; piece])))
        });
        BodyExt::boxed(StreamBody::new(stream))
    }

    const PACE: BodyPace = BodyPace {
        min_rate_bytes: 512,
        grace: Duration::from_secs(10),
    };

    async fn drain(prepared: PreparedRequestBody) -> Result<u64, BodyError> {
        let (mut body, ..) = prepared.into_parts();
        let mut total = 0;
        while let Some(frame) = body.frame().await {
            total += frame?.into_data().map_or(0, |data| data.len() as u64);
        }
        Ok(total)
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_trickles_a_byte_a_second_times_out_at_its_deadline() {
        let started = Instant::now();
        let refused = prepare_request_body(
            trickle(3600, 1, Duration::from_secs(1)),
            None,
            2 * 1024 * 1024,
            Some(Duration::from_secs(30)),
            Some(PACE),
        )
        .await;
        assert!(matches!(refused, Err(BodyAbortReason::ClientReadTimeout)));
        // Ten seconds of grace, and each byte earns two milliseconds more.
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(10), "{took:?}");
        assert!(took < Duration::from_secs(11), "{took:?}");
    }

    #[tokio::test]
    async fn tiny_pieces_are_held_as_few_frames_and_replayed_unchanged() {
        let sent: Vec<u8> = (0..INLINE_PREFETCH_CAP + 100).map(|n| n as u8).collect();
        let pieces: Vec<_> = sent
            .iter()
            .map(|&byte| Ok::<_, BodyError>(Frame::data(Bytes::copy_from_slice(&[byte]))))
            .collect();
        let body = BodyExt::boxed(StreamBody::new(futures_util::stream::iter(pieces)));
        let prepared = prepare_request_body(body, None, 2 * 1024 * 1024, None, None)
            .await
            .expect("prepared");
        assert!(matches!(prepared, PreparedRequestBody::Streaming { .. }));
        let (mut body, ..) = prepared.into_parts();
        let (mut frames, mut replayed) = (0, Vec::new());
        while let Some(frame) = body.frame().await {
            frames += 1;
            replayed.extend_from_slice(&frame.expect("frame").into_data().expect("data"));
        }
        assert!(replayed == sent, "the bytes changed");
        assert!(frames <= 100 + 16, "{frames} frames");
    }

    #[tokio::test(start_paused = true)]
    async fn a_streamed_body_that_slows_down_is_cut_off() {
        // Fast enough to be streamed, then a byte a second.
        let fast = trickle(2, INLINE_PREFETCH_CAP, Duration::from_millis(10));
        let slow = trickle(3600, 1, Duration::from_secs(1));
        let body = BodyExt::boxed(StreamBody::new(
            fast.into_data_stream()
                .chain(slow.into_data_stream())
                .map(|piece| piece.map(Frame::data)),
        ));
        let started = Instant::now();
        let prepared = prepare_request_body(
            body,
            None,
            2 * 1024 * 1024,
            Some(Duration::from_secs(30)),
            Some(PACE),
        )
        .await
        .expect("prepared");
        assert!(matches!(prepared, PreparedRequestBody::Streaming { .. }));
        assert!(matches!(
            drain(prepared).await,
            Err(BodyError::ClientReadTimeout)
        ));
        // 128 KiB earned 256 s on top of the grace.
        let took = started.elapsed();
        assert!(took >= Duration::from_secs(266), "{took:?}");
        assert!(took < Duration::from_secs(268), "{took:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_fast_two_mebibyte_body_is_unaffected() {
        let body = trickle(32, 64 * 1024, Duration::from_millis(50));
        let prepared = prepare_request_body(
            body,
            Some(2 * 1024 * 1024),
            2 * 1024 * 1024,
            Some(Duration::from_secs(30)),
            Some(PACE),
        )
        .await
        .expect("prepared");
        assert_eq!(drain(prepared).await.expect("body"), 2 * 1024 * 1024);
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_pace_only_the_gap_counts() {
        let body = trickle(40, 1, Duration::from_secs(1));
        let prepared = prepare_request_body(
            body,
            None,
            2 * 1024 * 1024,
            Some(Duration::from_secs(30)),
            None,
        )
        .await
        .expect("prepared");
        assert_eq!(drain(prepared).await.expect("body"), 40);
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_the_edge_reads_itself_is_held_to_the_pace_and_its_cap() {
        let started = Instant::now();
        let slow = collect_paced(
            trickle(3600, 1, Duration::from_secs(1)),
            16 * 1024,
            PACE,
            Duration::from_secs(120),
        )
        .await;
        assert_eq!(slow, Err(CollectError::TimedOut));
        assert!(started.elapsed() < Duration::from_secs(11));

        let large = collect_paced(
            trickle(3, 8 * 1024, Duration::from_millis(1)),
            16 * 1024,
            PACE,
            Duration::from_secs(120),
        )
        .await;
        assert_eq!(large, Err(CollectError::TooLarge));

        let fine = collect_paced(
            trickle(2, 100, Duration::from_millis(1)),
            16 * 1024,
            PACE,
            Duration::from_secs(120),
        )
        .await;
        assert_eq!(fine.expect("body").len(), 200);
    }
}
