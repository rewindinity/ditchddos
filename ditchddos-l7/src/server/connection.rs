use super::handler::RespBody;
use super::limits::ConnectionSlot;
use crate::config::{Http1Limits, Http2Limits};
use bytes::Bytes;
use http::Response;
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::Notify;
use tokio::time::Instant;
use tracing::debug;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER_LEN: usize = 9;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FLAG_ACK: u8 = 0x1;

struct State {
    in_flight: usize,
    /// Bytes of a new HTTP/1.1 request head have arrived while nothing was in flight.
    head_started: bool,
    since: Instant,
}

/// What the connection is doing, for timers hyper cannot express: its HTTP/1.1 header timer also
/// runs while the connection is idle, so one value could not bound both.
pub(crate) struct Activity {
    state: Mutex<State>,
    changed: Notify,
    requests: AtomicU64,
    http2: AtomicBool,
}

impl Activity {
    pub(crate) fn new(http2: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                in_flight: 0,
                head_started: !http2,
                since: Instant::now(),
            }),
            changed: Notify::new(),
            requests: AtomicU64::new(0),
            http2: AtomicBool::new(http2),
        })
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn set_http2(&self) {
        self.http2.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }

    fn read_bytes(&self) {
        if self.http2.load(Ordering::Acquire) {
            return;
        }
        let mut state = self.state();
        if state.in_flight == 0 && !state.head_started {
            state.head_started = true;
            state.since = Instant::now();
            drop(state);
            self.changed.notify_waiters();
        }
    }

    /// Returns the request's number on this connection, counting from 1.
    pub(crate) fn begin_request(self: &Arc<Self>) -> (u64, InFlight) {
        let mut state = self.state();
        state.in_flight += 1;
        state.head_started = false;
        drop(state);
        self.changed.notify_waiters();
        let number = self.requests.fetch_add(1, Ordering::AcqRel) + 1;
        (number, InFlight(Arc::clone(self)))
    }

    pub(crate) async fn expired(&self, http1: Http1Limits, http2: Http2Limits) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let deadline = {
                let state = self.state();
                let limit_secs = if state.in_flight > 0 {
                    0
                } else if self.http2.load(Ordering::Acquire) {
                    http2.idle_timeout_secs
                } else if state.head_started {
                    http1.header_read_timeout_secs
                } else {
                    http1.keep_alive_timeout_secs
                };
                (limit_secs > 0).then(|| state.since + Duration::from_secs(limit_secs))
            };

            match deadline {
                None => notified.await,
                Some(deadline) => tokio::select! {
                    () = tokio::time::sleep_until(deadline) => return,
                    () = notified => {}
                },
            }
        }
    }
}

/// Lives until the response body is dropped, which hyper does once it has sent the last byte.
pub(crate) struct InFlight(Arc<Activity>);

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.in_flight -= 1;
        if state.in_flight == 0 {
            state.since = Instant::now();
        }
        drop(state);
        self.0.changed.notify_waiters();
    }
}

struct TrackedBody {
    body: RespBody,
    _in_flight: InFlight,
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = super::handler::BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

pub(crate) fn track(response: Response<RespBody>, in_flight: InFlight) -> Response<RespBody> {
    response.map(|body| {
        TrackedBody {
            body,
            _in_flight: in_flight,
        }
        .boxed()
    })
}

enum Scan {
    Preface(usize),
    Header([u8; FRAME_HEADER_LEN], usize),
    Payload(usize),
    Off,
}

/// Rate limits for HTTP/2 frames whose handling h2 does not bound: it answers every PING and
/// SETTINGS and counts only some resets.
struct FrameBudget {
    limits: [u32; 3],
    counts: [u32; 3],
    window: Instant,
}

impl FrameBudget {
    fn new(limits: &Http2Limits) -> Self {
        Self {
            limits: [
                limits.max_settings_per_sec,
                limits.max_pings_per_sec,
                limits.max_resets_per_sec,
            ],
            counts: [0; 3],
            window: Instant::now(),
        }
    }

    fn admit(&mut self, kind: u8, flags: u8) -> Result<(), &'static str> {
        let (slot, name) = match kind {
            FRAME_SETTINGS if flags & FLAG_ACK == 0 => (0, "SETTINGS"),
            FRAME_PING if flags & FLAG_ACK == 0 => (1, "PING"),
            FRAME_RST_STREAM => (2, "RST_STREAM"),
            _ => return Ok(()),
        };
        let now = Instant::now();
        if now.duration_since(self.window) >= Duration::from_secs(1) {
            self.window = now;
            self.counts = [0; 3];
        }
        self.counts[slot] += 1;
        if self.limits[slot] > 0 && self.counts[slot] > self.limits[slot] {
            return Err(name);
        }
        Ok(())
    }
}

/// Wraps what hyper reads and writes, after TLS. It holds the connection's slot so that an upgraded
/// connection keeps counting, and fails the read side on an HTTP/2 control frame flood.
pub(crate) struct ConnIo<IO> {
    inner: IO,
    peer: SocketAddr,
    activity: Arc<Activity>,
    scan: Scan,
    budget: FrameBudget,
    _slot: ConnectionSlot,
}

impl<IO> ConnIo<IO> {
    /// `may_be_http2` starts by looking for the HTTP/2 preface, which an HTTP/1.1 request fails on
    /// its first byte.
    pub(crate) fn new(
        inner: IO,
        peer: SocketAddr,
        activity: Arc<Activity>,
        may_be_http2: bool,
        limits: &Http2Limits,
        slot: ConnectionSlot,
    ) -> Self {
        Self {
            inner,
            peer,
            activity,
            scan: if may_be_http2 {
                Scan::Preface(0)
            } else {
                Scan::Off
            },
            budget: FrameBudget::new(limits),
            _slot: slot,
        }
    }

    fn inspect(&mut self, mut data: &[u8]) -> Result<(), &'static str> {
        while !data.is_empty() {
            match &mut self.scan {
                Scan::Off => return Ok(()),
                Scan::Preface(matched) => {
                    let take = (H2_PREFACE.len() - *matched).min(data.len());
                    if data[..take] != H2_PREFACE[*matched..*matched + take] {
                        self.scan = Scan::Off;
                        return Ok(());
                    }
                    *matched += take;
                    data = &data[take..];
                    if *matched == H2_PREFACE.len() {
                        self.scan = Scan::Header([0; FRAME_HEADER_LEN], 0);
                        self.activity.set_http2();
                    }
                }
                Scan::Header(header, have) => {
                    let take = (FRAME_HEADER_LEN - *have).min(data.len());
                    header[*have..*have + take].copy_from_slice(&data[..take]);
                    *have += take;
                    data = &data[take..];
                    if *have == FRAME_HEADER_LEN {
                        let length = usize::from(header[0]) << 16
                            | usize::from(header[1]) << 8
                            | usize::from(header[2]);
                        self.budget.admit(header[3], header[4])?;
                        self.scan = if length == 0 {
                            Scan::Header([0; FRAME_HEADER_LEN], 0)
                        } else {
                            Scan::Payload(length)
                        };
                    }
                }
                Scan::Payload(left) => {
                    let take = (*left).min(data.len());
                    *left -= take;
                    data = &data[take..];
                    if *left == 0 {
                        self.scan = Scan::Header([0; FRAME_HEADER_LEN], 0);
                    }
                }
            }
        }
        Ok(())
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for ConnIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let read = &buf.filled()[before..];
        if read.is_empty() {
            return Poll::Ready(Ok(()));
        }
        self.activity.read_bytes();
        if let Err(frame) = self.inspect(read) {
            debug!(peer = %self.peer, frame, "Closing an HTTP/2 connection for a control frame flood");
            buf.set_filled(before);
            return Poll::Ready(Err(io::Error::other("HTTP/2 control frame flood")));
        }
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for ConnIo<IO> {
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
    use crate::config::ListenerConfig;
    use crate::server::limits::ConnectionLimiter;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut bytes = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
        bytes.extend_from_slice(&[0, 0, 0, 1]);
        bytes.extend_from_slice(payload);
        bytes
    }

    fn slot() -> ConnectionSlot {
        Arc::new(ConnectionLimiter::default())
            .admit_tcp("192.0.2.1".parse().expect("ip"), &ListenerConfig::default())
            .expect("slot")
    }

    async fn feed(input: Vec<u8>, chunk: usize, limits: Http2Limits) -> (bool, Arc<Activity>) {
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let activity = Activity::new(false);
        let mut io = ConnIo::new(
            server,
            "192.0.2.1:1".parse().expect("peer"),
            Arc::clone(&activity),
            true,
            &limits,
            slot(),
        );
        for piece in input.chunks(chunk) {
            client.write_all(piece).await.expect("write");
        }
        drop(client);

        let mut sink = Vec::new();
        (io.read_to_end(&mut sink).await.is_err(), activity)
    }

    fn h2(frames: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
        let mut bytes = H2_PREFACE.to_vec();
        bytes.extend(frames.into_iter().flatten());
        bytes
    }

    #[tokio::test]
    async fn control_frames_within_their_budget_pass_however_they_are_split() {
        let input = h2([
            frame(FRAME_SETTINGS, 0, &[0; 6]),
            frame(FRAME_SETTINGS, FLAG_ACK, &[]),
            frame(0x1, 0x4, &[0; 40]),
            frame(FRAME_PING, 0, &[0; 8]),
            frame(FRAME_RST_STREAM, 0, &[0; 4]),
        ]);

        for chunk in [1, 5, 9, 1024] {
            let (failed, activity) = feed(input.clone(), chunk, Http2Limits::default()).await;
            assert!(!failed, "chunk {chunk}");
            assert!(activity.http2.load(Ordering::Acquire));
        }
    }

    #[tokio::test]
    async fn a_flood_of_each_control_frame_closes_the_connection() {
        for (kind, payload) in [
            (FRAME_SETTINGS, &[0u8; 6][..]),
            (FRAME_PING, &[0; 8]),
            (FRAME_RST_STREAM, &[0; 4]),
        ] {
            let limits = Http2Limits {
                max_settings_per_sec: 3,
                max_pings_per_sec: 3,
                max_resets_per_sec: 3,
                ..Http2Limits::default()
            };
            let three = h2((0..3).map(|_| frame(kind, 0, payload)));
            let four = h2((0..4).map(|_| frame(kind, 0, payload)));

            assert!(!feed(three, 7, limits).await.0, "{kind}");
            assert!(feed(four, 7, limits).await.0, "{kind}");
        }
    }

    #[tokio::test]
    async fn acknowledgements_and_a_zero_budget_are_not_limited() {
        let limits = Http2Limits {
            max_pings_per_sec: 0,
            max_settings_per_sec: 1,
            ..Http2Limits::default()
        };
        let input = h2((0..50).flat_map(|_| {
            [
                frame(FRAME_PING, 0, &[0; 8]),
                frame(FRAME_SETTINGS, FLAG_ACK, &[]),
            ]
        }));

        assert!(!feed(input, 64, limits).await.0);
    }

    #[tokio::test]
    async fn http1_is_never_parsed_as_frames() {
        let request = b"GET / HTTP/1.1\r\nHost: a\r\n\r\n".repeat(100);

        let (failed, activity) = feed(
            request,
            3,
            Http2Limits {
                max_settings_per_sec: 1,
                max_pings_per_sec: 1,
                max_resets_per_sec: 1,
                ..Http2Limits::default()
            },
        )
        .await;

        assert!(!failed);
        assert!(!activity.http2.load(Ordering::Acquire));
    }

    fn http1(header_read: u64, keep_alive: u64) -> Http1Limits {
        Http1Limits {
            header_read_timeout_secs: header_read,
            keep_alive_timeout_secs: keep_alive,
            max_requests_per_connection: 0,
        }
    }

    async fn expires_within(activity: &Activity, limits: Http1Limits, secs: u64) -> bool {
        tokio::time::timeout(
            Duration::from_secs(secs) + Duration::from_millis(1),
            activity.expired(limits, Http2Limits::default()),
        )
        .await
        .is_ok()
    }

    #[tokio::test(start_paused = true)]
    async fn the_first_head_gets_the_header_timeout_then_idle_gets_keep_alive() {
        let activity = Activity::new(false);
        assert!(!expires_within(&activity, http1(5, 30), 4).await);
        assert!(expires_within(&activity, http1(5, 30), 1).await);

        let (_, in_flight) = activity.begin_request();
        assert!(
            !expires_within(&activity, http1(5, 30), 100).await,
            "in flight"
        );
        drop(in_flight);

        assert!(!expires_within(&activity, http1(5, 30), 29).await);
        assert!(expires_within(&activity, http1(5, 30), 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_of_a_new_head_switch_to_the_header_timeout() {
        let activity = Activity::new(false);
        drop(activity.begin_request().1);
        tokio::time::advance(Duration::from_secs(20)).await;

        activity.read_bytes();

        assert!(!expires_within(&activity, http1(5, 30), 4).await);
        assert!(expires_within(&activity, http1(5, 30), 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn http2_uses_its_idle_timeout_and_zero_means_never() {
        let activity = Activity::new(true);
        let idle = |secs| Http2Limits {
            idle_timeout_secs: secs,
            ..Http2Limits::default()
        };
        activity.read_bytes();

        let expired = |limits| {
            tokio::time::timeout(
                Duration::from_secs(61),
                activity.expired(http1(1, 1), limits),
            )
        };
        assert!(expired(idle(60)).await.is_ok());
        assert!(expired(idle(0)).await.is_err());
    }

    #[test]
    fn requests_are_numbered_per_connection() {
        let activity = Activity::new(false);

        assert_eq!(activity.begin_request().0, 1);
        assert_eq!(activity.begin_request().0, 2);
    }
}
