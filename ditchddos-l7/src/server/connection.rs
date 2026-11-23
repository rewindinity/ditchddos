use super::handler::{BodyError, RespBody, guard_body};
use super::limits::ConnectionSlot;
use crate::config::{DomainLimits, Http1Limits, Http2Limits};
use crate::metrics::{OpenConnection, Protocol, metrics};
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
use tokio::sync::{AcquireError, Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::debug;

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_HEADER_LEN: usize = 9;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FLAG_ACK: u8 = 0x1;
/// The most a watched body hands over at once. A cached object is one frame of up to 64 MiB, and
/// hyper polls again only once most of a frame is sent, so a slow but steady client would look
/// stalled for the whole of it.
pub(crate) const MAX_SEND_PIECE: usize = 64 * 1024;

/// How many responses of one connection may pull from their source while their client has not
/// taken the last piece. HTTP/2 multiplexes many streams, and a client that stops reading would
/// otherwise make each of them hold a piece and a source chunk until the write stall.
const SEND_BUDGET_PIECES: usize = 32;

/// How long a response may wait on its client, from its domain's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SendLimits {
    pub(crate) stall: Option<Duration>,
    pub(crate) lifetime: Option<Duration>,
}

impl SendLimits {
    pub(crate) fn of(limits: &DomainLimits) -> Self {
        Self {
            stall: (limits.write_timeout_ms > 0)
                .then(|| Duration::from_millis(limits.write_timeout_ms)),
            lifetime: (limits.max_response_secs > 0)
                .then(|| Duration::from_secs(limits.max_response_secs)),
        }
    }
}

impl Default for SendLimits {
    fn default() -> Self {
        Self::of(&DomainLimits::default())
    }
}

/// A response being sent. Hyper stops polling a body while its client takes nothing, so the
/// body cannot time itself out; the connection's timer reads this instead.
struct Sending {
    /// Milliseconds after [`Activity::epoch`], plus one, since the body handed over a frame that
    /// the client has not made room for. `0` while it waits on its own source instead.
    waiting_since: AtomicU64,
    stall: Option<Duration>,
    expires: Option<Instant>,
}

struct State {
    in_flight: usize,
    /// Bytes of a new HTTP/1.1 request head have arrived while nothing was in flight.
    head_started: bool,
    since: Instant,
    sending: Vec<Arc<Sending>>,
    /// The deadline the waiter in [`Activity::expired`] sleeps until, `None` while it waits for a
    /// change. Only a change that brings the deadline before it has to wake the waiter.
    armed: Option<Instant>,
    idle: IdleLimits,
}

#[derive(Clone, Copy, Default)]
struct IdleLimits {
    header_read_secs: u64,
    keep_alive_secs: u64,
    http2_secs: u64,
}

/// What the connection is doing, for timers hyper cannot express: its HTTP/1.1 header timer also
/// runs while the connection is idle, so one value could not bound both.
pub(crate) struct Activity {
    state: Mutex<State>,
    changed: Notify,
    requests: AtomicU64,
    http2: AtomicBool,
    epoch: Instant,
    send_budget: Arc<Semaphore>,
}

impl Activity {
    pub(crate) fn new(http2: bool) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            state: Mutex::new(State {
                in_flight: 0,
                head_started: !http2,
                since: now,
                sending: Vec::new(),
                armed: None,
                idle: IdleLimits::default(),
            }),
            changed: Notify::new(),
            requests: AtomicU64::new(0),
            http2: AtomicBool::new(http2),
            epoch: now,
            send_budget: Arc::new(Semaphore::new(SEND_BUDGET_PIECES)),
        })
    }

    fn mark(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX - 1) + 1
    }

    fn start_sending(&self, limits: SendLimits) -> Arc<Sending> {
        let sending = Arc::new(Sending {
            waiting_since: AtomicU64::new(self.mark()),
            stall: limits.stall,
            expires: limits.lifetime.map(|lifetime| Instant::now() + lifetime),
        });
        let mut state = self.state();
        state.sending.push(Arc::clone(&sending));
        self.wake_if_sooner(state);
        sending
    }

    fn stop_sending(&self, sending: &Arc<Sending>) {
        let mut state = self.state();
        if let Some(index) = state
            .sending
            .iter()
            .position(|other| Arc::ptr_eq(other, sending))
        {
            state.sending.swap_remove(index);
        }
    }

    /// The earliest moment a response runs out of time. One that is not waiting on its client is
    /// looked at again a stall later, as it cannot run out before that.
    fn sending_deadline(&self, state: &State, now: Instant) -> Option<(Instant, &'static str)> {
        state
            .sending
            .iter()
            .flat_map(|sending| {
                let stalled = sending.stall.map(|stall| {
                    let since = match sending.waiting_since.load(Ordering::Acquire) {
                        0 => now,
                        mark => self.epoch + Duration::from_millis(mark - 1),
                    };
                    (since + stall, "a client stopped taking a response")
                });
                let expired = sending
                    .expires
                    .map(|expires| (expires, "a response outlived max_response_secs"));
                stalled.into_iter().chain(expired)
            })
            .min_by_key(|(deadline, _)| *deadline)
    }

    fn deadline(&self, state: &State, now: Instant) -> Option<(Instant, &'static str)> {
        if state.in_flight > 0 {
            return self.sending_deadline(state, now);
        }
        let (limit_secs, reason) = if self.http2.load(Ordering::Acquire) {
            (state.idle.http2_secs, "it idled")
        } else if state.head_started {
            (state.idle.header_read_secs, "a request head stalled")
        } else {
            (state.idle.keep_alive_secs, "it idled")
        };
        (limit_secs > 0).then(|| (state.since + Duration::from_secs(limit_secs), reason))
    }

    fn wake_if_sooner(&self, state: std::sync::MutexGuard<'_, State>) {
        let sooner = self
            .deadline(&state, Instant::now())
            .is_some_and(|(deadline, _)| state.armed.is_none_or(|armed| deadline < armed));
        drop(state);
        if sooner {
            self.changed.notify_waiters();
        }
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
            self.wake_if_sooner(state);
        }
    }

    /// Returns the request's number on this connection, counting from 1. A request in flight with
    /// nothing being sent has no deadline, so the waiter needs no wake-up.
    pub(crate) fn begin_request(self: &Arc<Self>) -> (u64, InFlight) {
        let mut state = self.state();
        state.in_flight += 1;
        state.head_started = false;
        drop(state);
        let number = self.requests.fetch_add(1, Ordering::AcqRel) + 1;
        (number, InFlight(Arc::clone(self)))
    }

    /// Returns why the connection should close.
    pub(crate) async fn expired(&self, http1: Http1Limits, http2: Http2Limits) -> &'static str {
        let idle = IdleLimits {
            header_read_secs: http1.header_read_timeout_secs,
            keep_alive_secs: http1.keep_alive_timeout_secs,
            http2_secs: http2.idle_timeout_secs,
        };
        let sleep = tokio::time::sleep_until(Instant::now());
        tokio::pin!(sleep);
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            let now = Instant::now();
            let deadline = {
                let mut state = self.state();
                state.idle = idle;
                let deadline = self.deadline(&state, now);
                state.armed = deadline.map(|(deadline, _)| deadline);
                deadline
            };

            match deadline {
                None => notified.await,
                Some((deadline, reason)) if deadline <= now => return reason,
                Some((deadline, _)) => {
                    sleep.as_mut().reset(deadline);
                    tokio::select! {
                        () = &mut sleep => {}
                        () = notified => {}
                    }
                }
            }
        }
    }
}

pub(crate) struct InFlight(Arc<Activity>);

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut state = self.0.state();
        state.in_flight -= 1;
        if state.in_flight == 0 {
            state.since = Instant::now();
            self.0.wake_if_sooner(state);
        }
    }
}

pub(crate) fn track(
    response: Response<RespBody>,
    in_flight: InFlight,
    limits: SendLimits,
) -> Response<RespBody> {
    if limits.stall.is_none() && limits.lifetime.is_none() {
        return response.map(|body| guard_body(body, in_flight));
    }
    let activity = Arc::clone(&in_flight.0);
    let sending = activity.start_sending(limits);
    response.map(|body| {
        WatchedBody {
            body,
            rest: Bytes::new(),
            sending,
            budget: Arc::clone(&activity.send_budget),
            held: None,
            acquiring: None,
            activity,
            _in_flight: in_flight,
        }
        .boxed()
    })
}

type Acquiring =
    Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send + Sync>>;

struct WatchedBody {
    body: RespBody,
    /// What is left of a frame larger than [`MAX_SEND_PIECE`].
    rest: Bytes,
    sending: Arc<Sending>,
    activity: Arc<Activity>,
    budget: Arc<Semaphore>,
    /// Held from a pull until the client's side asks for more, which means it took the piece.
    held: Option<OwnedSemaphorePermit>,
    acquiring: Option<Acquiring>,
    _in_flight: InFlight,
}

impl WatchedBody {
    fn poll_budget(&mut self, cx: &mut Context<'_>) -> Poll<OwnedSemaphorePermit> {
        if self.acquiring.is_none() {
            if let Ok(permit) = Arc::clone(&self.budget).try_acquire_owned() {
                return Poll::Ready(permit);
            }
            self.acquiring = Some(Box::pin(Arc::clone(&self.budget).acquire_owned()));
        }
        let acquiring = self.acquiring.as_mut().expect("set above");
        let permit = ready!(acquiring.as_mut().poll(cx));
        self.acquiring = None;
        Poll::Ready(permit.expect("the budget is never closed"))
    }
}

impl Body for WatchedBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        self.sending.waiting_since.store(0, Ordering::Release);
        let this = &mut *self;
        let frame = if this.rest.is_empty() {
            this.held = None;
            let permit = ready!(this.poll_budget(cx));
            let polled = ready!(Pin::new(&mut this.body).poll_frame(cx));
            this.held = Some(permit);
            match polled {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(mut data) if data.len() > MAX_SEND_PIECE => {
                        let piece = data.split_to(MAX_SEND_PIECE);
                        this.rest = data;
                        Frame::data(piece)
                    }
                    Ok(data) => Frame::data(data),
                    Err(frame) => frame,
                },
                other => return Poll::Ready(other),
            }
        } else {
            let take = this.rest.len().min(MAX_SEND_PIECE);
            Frame::data(this.rest.split_to(take))
        };
        if !this.is_end_stream() {
            let mark = this.activity.mark();
            this.sending.waiting_since.store(mark, Ordering::Release);
        }
        Poll::Ready(Some(Ok(frame)))
    }

    fn is_end_stream(&self) -> bool {
        self.rest.is_empty() && self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Drop for WatchedBody {
    fn drop(&mut self) {
        self.activity.stop_sending(&self.sending);
    }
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
    open: OpenConnection,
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
        let protocol = if activity.http2.load(Ordering::Acquire) {
            Protocol::Http2
        } else {
            Protocol::Http1
        };
        Self {
            inner,
            peer,
            open: metrics().open_connection(protocol),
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
                        self.open.switch_to(Protocol::Http2);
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
            .admit_tcp(
                "192.0.2.1".parse().expect("ip"),
                &ListenerConfig::default(),
                false,
            )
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

    struct Feed(tokio::sync::mpsc::UnboundedReceiver<Bytes>);

    impl Body for Feed {
        type Data = Bytes;
        type Error = BodyError;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
            self.0
                .poll_recv(cx)
                .map(|chunk| chunk.map(|chunk| Ok(Frame::data(chunk))))
        }
    }

    fn sending(
        activity: &Arc<Activity>,
        limits: SendLimits,
    ) -> (RespBody, tokio::sync::mpsc::UnboundedSender<Bytes>) {
        let (feed, source) = tokio::sync::mpsc::unbounded_channel();
        let (_, in_flight) = activity.begin_request();
        let response = track(Response::new(Feed(source).boxed()), in_flight, limits);
        (response.into_body(), feed)
    }

    const STALL: SendLimits = SendLimits {
        stall: Some(Duration::from_secs(5)),
        lifetime: None,
    };

    #[tokio::test(start_paused = true)]
    async fn a_response_its_client_stops_taking_closes_the_connection() {
        let activity = Activity::new(false);
        let (mut body, feed) = sending(&activity, STALL);
        feed.send(Bytes::from_static(b"part")).expect("feed");

        body.frame().await.expect("frame").expect("data");

        assert!(!expires_within(&activity, http1(5, 30), 4).await);
        assert!(expires_within(&activity, http1(5, 30), 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_waiting_on_its_source_or_moving_is_not_stalled() {
        let activity = Activity::new(false);
        let (mut body, feed) = sending(&activity, STALL);

        for _ in 0..10 {
            feed.send(Bytes::from_static(b"part")).expect("feed");
            body.frame().await.expect("frame").expect("data");
            assert!(!expires_within(&activity, http1(5, 30), 4).await);
        }
        assert!(
            tokio::time::timeout(Duration::from_secs(1), body.frame())
                .await
                .is_err()
        );
        assert!(!expires_within(&activity, http1(5, 30), 100).await);

        drop(body);
        assert!(!expires_within(&activity, http1(5, 30), 29).await);
        assert!(expires_within(&activity, http1(5, 30), 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_response_past_its_lifetime_closes_the_connection_however_it_moves() {
        let activity = Activity::new(true);
        let limits = SendLimits {
            lifetime: Some(Duration::from_secs(10)),
            ..STALL
        };
        let (mut body, feed) = sending(&activity, limits);

        for _ in 0..3 {
            feed.send(Bytes::from_static(b"part")).expect("feed");
            body.frame().await.expect("frame").expect("data");
            assert!(!expires_within(&activity, http1(5, 30), 3).await);
        }
        assert!(expires_within(&activity, http1(5, 30), 1).await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_large_frame_is_handed_over_in_pieces_that_each_count_as_progress() {
        let activity = Activity::new(false);
        let (mut body, feed) = sending(&activity, STALL);
        let large: Bytes = (0..MAX_SEND_PIECE * 2 + 10).map(|i| i as u8).collect();
        feed.send(large.clone()).expect("feed");
        drop(feed);

        let mut received = Vec::new();
        while let Some(frame) = body.frame().await {
            let data = frame.expect("frame").into_data().expect("data");
            assert!(data.len() <= MAX_SEND_PIECE);
            received.extend_from_slice(&data);
            if !body.is_end_stream() {
                assert!(!expires_within(&activity, http1(5, 30), 4).await);
            }
        }
        assert_eq!(received, large);
    }

    #[tokio::test(start_paused = true)]
    async fn streams_whose_client_stopped_taking_pieces_hold_the_connection_budget() {
        let activity = Activity::new(true);
        let mut stalled = Vec::new();
        for _ in 0..SEND_BUDGET_PIECES {
            let (mut body, feed) = sending(&activity, STALL);
            feed.send(Bytes::from_static(b"part")).expect("feed");
            body.frame().await.expect("frame").expect("data");
            stalled.push((body, feed));
        }

        let (mut waiting, feed) = sending(&activity, STALL);
        feed.send(Bytes::from_static(b"part")).expect("feed");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), waiting.frame())
                .await
                .is_err()
        );

        let (mut idle, _idle_feed) = sending(&activity, STALL);
        let (mut moving, _moving_feed) = stalled.pop().expect("stalled");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), moving.frame())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(10), idle.frame())
                .await
                .is_err()
        );
        waiting.frame().await.expect("frame").expect("data");
    }

    #[tokio::test(start_paused = true)]
    async fn without_limits_a_response_is_never_timed() {
        let activity = Activity::new(false);
        let unlimited = SendLimits {
            stall: None,
            lifetime: None,
        };
        let (mut body, feed) = sending(&activity, unlimited);
        feed.send(Bytes::from_static(b"part")).expect("feed");
        body.frame().await.expect("frame").expect("data");

        assert!(!expires_within(&activity, http1(5, 30), 1000).await);
    }

    #[test]
    fn requests_are_numbered_per_connection() {
        let activity = Activity::new(false);

        assert_eq!(activity.begin_request().0, 1);
        assert_eq!(activity.begin_request().0, 2);
    }
}
