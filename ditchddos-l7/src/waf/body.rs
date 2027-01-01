use crate::server::handler::{BodyError, ReqBody};
use bytes::{Bytes, BytesMut};
use http::{HeaderMap, HeaderValue};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

/// `limits.read_timeout_ms` may be 0 for no limit, but a body held back here must end somewhere.
const UNLIMITED_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// Every this many bytes buy a second more, so a slow upload that keeps coming is waited for.
const BYTES_PER_SECOND: usize = 4096;

pub(super) const SLOW_RULE_ID: &str = "body:slow";
pub(super) const ENCODED_RULE_ID: &str = "body:encoded";

/// The media types a request declares, each with its whole header value, read as loosely as the
/// most lenient backends do: PHP ends a type at a space or `,` as well as at `;`, and what follows
/// may hold any byte.
pub(super) fn media_types(headers: &HeaderMap) -> impl Iterator<Item = (&[u8], &HeaderValue)> {
    headers
        .get_all(http::header::CONTENT_TYPE)
        .iter()
        .map(|value| {
            let bytes = value.as_bytes().trim_ascii_start();
            let end = bytes
                .iter()
                .position(|&byte| matches!(byte, b';' | b',') || byte.is_ascii_whitespace())
                .unwrap_or(bytes.len());
            (&bytes[..end], value)
        })
}

/// Whether the body is compressed, so that its bytes say nothing about what the backend will read.
pub(crate) fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_ENCODING)
        .iter()
        .flat_map(|value| value.as_bytes().split(|&byte| byte == b','))
        .map(<[u8]>::trim_ascii)
        .any(|coding| !coding.is_empty() && !coding.eq_ignore_ascii_case(b"identity"))
}

/// The start of a body, held back for inspection.
pub(super) struct Held {
    /// Up to the asked number of bytes.
    pub(super) prefix: Bytes,
    /// Replays what was read before going on with the rest.
    pub(super) body: ReqBody,
    /// The time ran out before the asked bytes or the end of the body arrived. What is missing was
    /// not seen, and the client chose when to stop.
    pub(super) stalled: bool,
    /// The body ended within the prefix.
    pub(super) whole: bool,
}

/// Reads until `limit` bytes are held, the body ends, or `timeout` passes, which grows with the
/// bytes that arrive.
pub(super) async fn buffer_prefix(mut body: ReqBody, limit: usize, timeout: Duration) -> Held {
    let timeout = if timeout.is_zero() {
        UNLIMITED_READ_TIMEOUT
    } else {
        timeout
    };
    let started = Instant::now();
    // One buffer instead of the frames as they came, since a frame takes far more memory than the
    // single byte a client may put in it.
    let mut prefix = BytesMut::new();
    let mut surplus = Bytes::new();
    let mut trailers = None;
    let mut failure = None;
    let (mut ended, mut stalled) = (false, false);

    while prefix.len() < limit {
        let earned = Duration::from_secs((prefix.len() / BYTES_PER_SECOND) as u64);
        match tokio::time::timeout_at(started + timeout + earned, body.frame()).await {
            Ok(Some(Ok(frame))) => match frame.into_data() {
                Ok(mut data) => {
                    let room = data.len().min(limit - prefix.len());
                    prefix.extend_from_slice(&data.split_to(room));
                    surplus = data;
                }
                Err(frame) => trailers = Some(frame),
            },
            Ok(Some(Err(err))) => {
                failure = Some(err);
                break;
            }
            Ok(None) => {
                ended = true;
                break;
            }
            Err(_) => {
                stalled = true;
                break;
            }
        }
    }

    let prefix = prefix.freeze();
    let held = [prefix.clone(), surplus]
        .into_iter()
        .filter(|data| !data.is_empty())
        .map(Frame::data)
        .chain(trailers)
        .collect();
    let whole = ended || (failure.is_none() && !stalled && body.is_end_stream());
    let replay = Replay {
        held,
        failure,
        rest: (!ended).then_some(body),
    };
    Held {
        prefix,
        body: replay.boxed(),
        stalled,
        whole,
    }
}

/// Reads a body of up to `limit` bytes. One that is longer, breaks off or takes too long comes back
/// as it was, to be refused or sent on.
pub(crate) async fn read_whole(
    body: ReqBody,
    limit: usize,
    timeout: Duration,
) -> Result<Bytes, ReqBody> {
    let held = buffer_prefix(body, limit.saturating_add(1), timeout).await;
    if held.whole && held.prefix.len() <= limit {
        Ok(held.prefix)
    } else {
        Err(held.body)
    }
}

struct Replay {
    held: VecDeque<Frame<Bytes>>,
    failure: Option<BodyError>,
    rest: Option<ReqBody>,
}

impl Body for Replay {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        if let Some(frame) = self.held.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if let Some(err) = self.failure.take() {
            return Poll::Ready(Some(Err(err)));
        }
        match self.rest.as_mut() {
            Some(rest) => Pin::new(rest).poll_frame(cx),
            None => Poll::Ready(None),
        }
    }

    fn is_end_stream(&self) -> bool {
        self.held.is_empty()
            && self.failure.is_none()
            && self.rest.as_ref().is_none_or(Body::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        let held: u64 = self
            .held
            .iter()
            .filter_map(Frame::data_ref)
            .map(|data| data.len() as u64)
            .sum();
        let rest = self
            .rest
            .as_ref()
            .map_or_else(|| SizeHint::with_exact(0), Body::size_hint);
        let mut hint = SizeHint::new();
        hint.set_lower(rest.lower() + held);
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper + held);
        }
        hint
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::StreamBody;

    fn frames(frames: Vec<Frame<Bytes>>) -> ReqBody {
        StreamBody::new(futures_util::stream::iter(
            frames.into_iter().map(Ok::<_, BodyError>),
        ))
        .boxed()
    }

    #[tokio::test]
    async fn a_body_that_is_not_read_whole_comes_back_as_it_was() {
        let parts = || {
            [&b"abc"[..], b"def"]
                .map(|part| Frame::data(Bytes::from_static(part)))
                .into()
        };
        let second = Duration::from_secs(1);
        let read = read_whole(frames(parts()), 6, second).await;
        assert_eq!(read.ok(), Some(Bytes::from_static(b"abcdef")));
        let Err(body) = read_whole(frames(parts()), 5, second).await else {
            panic!("over the limit");
        };
        let all = body.collect().await.expect("body").to_bytes();
        assert_eq!(&all[..], b"abcdef");
    }

    #[tokio::test]
    async fn a_body_of_tiny_frames_is_held_in_one_piece_and_replayed_whole() {
        let bytes: Vec<u8> = (0..60_000_u32).map(|n| (n % 251) as u8).collect();
        let mut sent: Vec<Frame<Bytes>> = bytes
            .iter()
            .map(|byte| Frame::data(Bytes::copy_from_slice(&[*byte])))
            .collect();
        let mut trailers = HeaderMap::new();
        trailers.insert("x-sum", HeaderValue::from_static("1"));
        sent.push(Frame::trailers(trailers.clone()));

        let held = buffer_prefix(frames(sent), 1 << 20, Duration::from_secs(1)).await;
        assert!(held.whole && !held.stalled);
        assert_eq!(held.prefix, bytes);
        let mut body = held.body;
        let first = body.frame().await.expect("frame").expect("data");
        assert_eq!(first.into_data().expect("data"), bytes);
        let second = body.frame().await.expect("frame").expect("trailers");
        assert_eq!(second.into_trailers().expect("trailers"), trailers);
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn a_frame_past_the_limit_is_replayed_whole() {
        let sent = ["abc", "defgh", "ij"].map(|part| Frame::data(Bytes::from(part)));
        let held = buffer_prefix(frames(sent.into()), 5, Duration::from_secs(1)).await;
        assert!(!held.whole && !held.stalled);
        assert_eq!(held.prefix, "abcde");
        assert_eq!(held.body.size_hint().lower(), 8);
        let all = held.body.collect().await.expect("body").to_bytes();
        assert_eq!(all, "abcdefghij");
    }

    #[tokio::test(start_paused = true)]
    async fn a_stall_is_told_apart_from_the_end_and_from_a_slow_upload() {
        let slow = |pieces: usize, size: usize, gap: Duration| {
            let stream = futures_util::stream::unfold(0, move |n| async move {
                if n == pieces {
                    return None;
                }
                tokio::time::sleep(gap).await;
                Some((
                    Ok::<_, BodyError>(Frame::data(Bytes::from(vec![b'a'; size]))),
                    n + 1,
                ))
            });
            BodyExt::boxed(StreamBody::new(Box::pin(stream)))
        };
        let read = |body| buffer_prefix(body, 64 * 1024, Duration::from_secs(5));
        assert!(read(slow(2, 4, Duration::from_secs(6))).await.stalled);
        let steady = read(slow(10, 8 * 1024, Duration::from_secs(1))).await;
        assert!(!steady.stalled, "8 KiB/s outlasts the timeout");
        let forever = buffer_prefix(
            slow(1, 4, Duration::from_secs(10)),
            64 * 1024,
            Duration::ZERO,
        );
        assert!(forever.await.whole, "0 is no limit, not no time");
    }
}
