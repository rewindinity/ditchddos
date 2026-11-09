use crate::server::handler::{BodyError, ReqBody};
use bytes::{Bytes, BytesMut};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::time::Instant;

/// Reads frames until `limit` bytes are held, the body ends, or `timeout` passes. Returns the held
/// bytes, up to `limit`, and a body that replays every frame read before continuing with the rest.
pub(super) async fn buffer_prefix(
    mut body: ReqBody,
    limit: usize,
    timeout: Duration,
) -> (Bytes, ReqBody) {
    let deadline = Instant::now() + timeout;
    let mut held = VecDeque::new();
    let mut prefix = BytesMut::new();
    let mut failure = None;
    let mut ended = false;

    while prefix.len() < limit {
        match tokio::time::timeout_at(deadline, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    let room = limit - prefix.len();
                    prefix.extend_from_slice(&data[..data.len().min(room)]);
                }
                held.push_back(frame);
            }
            Ok(Some(Err(err))) => {
                failure = Some(err);
                break;
            }
            Ok(None) => {
                ended = true;
                break;
            }
            Err(_) => break,
        }
    }

    let replay = Replay {
        held,
        failure,
        rest: (!ended).then_some(body),
    };
    (prefix.freeze(), replay.boxed())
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
