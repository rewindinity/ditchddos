use super::h2_fingerprint::{Http2Fingerprint, Recorder};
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

/// How much time spent waiting on the client one measure of its reading rate covers.
pub(crate) const SEND_RATE_WINDOW: Duration = Duration::from_secs(30);

const STALLED: &str = "a client stopped taking a response";
const TOO_SLOW: &str = "a client took a response too slowly";
const OUTLIVED: &str = "a response outlived max_response_secs";

/// A connection closed while a response is cut off has to discard what the kernel still holds
/// of it: an orphaned socket would go on feeding the slow reader from kernel memory.
pub(crate) fn resets_on_close(reason: &str) -> bool {
    matches!(reason, STALLED | TOO_SLOW | OUTLIVED)
}

/// Makes closing `fd` send a reset and drop unsent data.
#[cfg(unix)]
pub(crate) fn reset_on_close(fd: std::os::fd::RawFd) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `fd` belongs to a connection that is still open, and `setsockopt` only reads the
    // struct it is given.
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

/// How long a response may wait on its client, from its domain's limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SendLimits {
    pub(crate) stall: Option<Duration>,
    pub(crate) lifetime: Option<Duration>,
    pub(crate) pace: Option<SendPace>,
}

/// The slowest a client may take a response once `grace` has passed, measured over each `window`
/// spent waiting on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SendPace {
    pub(crate) min_rate_bytes: u64,
    pub(crate) grace: Duration,
    pub(crate) window: Duration,
}

impl SendPace {
    /// What a client must take in one window spent waiting on it.
    pub(crate) fn per_window(self) -> u64 {
        self.min_rate_bytes.saturating_mul(self.window.as_secs())
    }
}

/// For HTTP/3, where each write waits on the client's flow control and so is a wait on the client.
pub(crate) struct PaceMeter {
    pace: SendPace,
    from: Instant,
    waited: Duration,
    taken: u64,
}

impl PaceMeter {
    pub(crate) fn new(pace: SendPace) -> Self {
        Self {
            pace,
            from: Instant::now() + pace.grace,
            waited: Duration::ZERO,
            taken: 0,
        }
    }

    /// After a write of `bytes` that began at `started`. False once a full window of waiting
    /// took less than the pace allows.
    pub(crate) fn record(&mut self, started: Instant, bytes: u64) -> bool {
        let now = Instant::now();
        self.waited += now.saturating_duration_since(started.max(self.from));
        self.taken = self.taken.saturating_add(bytes);
        if self.waited < self.pace.window {
            return true;
        }
        let kept_up = self.taken >= self.pace.per_window();
        *self = Self {
            pace: self.pace,
            from: now,
            waited: Duration::ZERO,
            taken: 0,
        };
        kept_up
    }
}

impl SendLimits {
    pub(crate) fn of(limits: &DomainLimits, rate_window: Duration) -> Self {
        Self {
            stall: (limits.write_timeout_ms > 0)
                .then(|| Duration::from_millis(limits.write_timeout_ms)),
            lifetime: (limits.max_response_secs > 0)
                .then(|| Duration::from_secs(limits.max_response_secs)),
            pace: (limits.send_min_rate_bytes > 0).then(|| SendPace {
                min_rate_bytes: limits.send_min_rate_bytes,
                grace: Duration::from_secs(limits.body_grace_secs),
                window: rate_window,
            }),
        }
    }
}

impl Default for SendLimits {
    fn default() -> Self {
        Self::of(&DomainLimits::default(), SEND_RATE_WINDOW)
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
    pace: Option<SendPace>,
    window: Mutex<RateWindow>,
}

/// Kernel and TLS buffers take a slow reader's response in pieces, so the stall timer sees
/// progress; what the connection wrote while the response waited on its client tells instead.
/// Time spent waiting on the source never counts against the client.
struct RateWindow {
    /// Waiting before this counts for nothing: the grace, or the start of the last window.
    from: Instant,
    /// Spent waiting on the client in this window, before the current wait.
    waited: Duration,
    /// [`Activity::written`] when this window began.
    written: u64,
    /// Whether `written` was read once the grace ended; what buffers took before then is no
    /// measure of the client.
    anchored: bool,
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

impl IdleLimits {
    /// As nginx does near its connection limit, so that idle clients make room for new ones.
    fn under_pressure(self) -> Self {
        let half = |secs: u64| if secs > 1 { secs / 2 } else { secs };
        Self {
            header_read_secs: half(self.header_read_secs),
            keep_alive_secs: half(self.keep_alive_secs),
            http2_secs: half(self.http2_secs),
        }
    }
}

/// What the connection is doing, for timers hyper cannot express: its HTTP/1.1 header timer also
/// runs while the connection is idle, so one value could not bound both.
pub(crate) struct Activity {
    state: Mutex<State>,
    changed: Notify,
    requests: AtomicU64,
    /// Bytes the connection handed to its socket, or to TLS, so far.
    written: AtomicU64,
    http2: AtomicBool,
    epoch: Instant,
    send_budget: Arc<Semaphore>,
    pressure: Option<Arc<super::limits::Pressure>>,
}

impl Activity {
    #[cfg(test)]
    pub(crate) fn new(http2: bool) -> Arc<Self> {
        Self::watching(http2, None)
    }

    /// One whose idle timeouts halve while its listener's connections are near the budget.
    pub(crate) fn watching(
        http2: bool,
        pressure: Option<Arc<super::limits::Pressure>>,
    ) -> Arc<Self> {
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
            written: AtomicU64::new(0),
            http2: AtomicBool::new(http2),
            epoch: now,
            send_budget: Arc::new(Semaphore::new(SEND_BUDGET_PIECES)),
            pressure,
        })
    }

    fn mark(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX - 1) + 1
    }

    fn instant_of(&self, mark: u64) -> Instant {
        self.epoch + Duration::from_millis(mark.saturating_sub(1))
    }

    fn start_sending(&self, limits: SendLimits) -> Arc<Sending> {
        let now = Instant::now();
        let sending = Arc::new(Sending {
            waiting_since: AtomicU64::new(self.mark()),
            stall: limits.stall,
            expires: limits.lifetime.map(|lifetime| now + lifetime),
            pace: limits.pace,
            window: Mutex::new(RateWindow {
                from: now + limits.pace.map_or(Duration::ZERO, |pace| pace.grace),
                waited: Duration::ZERO,
                written: self.written.load(Ordering::Acquire),
                anchored: false,
            }),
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
                let waiting = sending.waiting_since.load(Ordering::Acquire);
                let stalled = sending.stall.map(|stall| {
                    let since = match waiting {
                        0 => now,
                        mark => self.instant_of(mark),
                    };
                    (since + stall, STALLED)
                });
                let expired = sending.expires.map(|expires| (expires, OUTLIVED));
                let slow = self.pace_deadline(sending, waiting, now);
                stalled.into_iter().chain(expired).chain(slow)
            })
            .min_by_key(|(deadline, _)| *deadline)
    }

    /// When the window of time spent waiting on the client fills, it is judged: too few bytes
    /// written closes the connection at once, enough starts the next window. One waiting on its
    /// source is looked at again when the window could fill at the soonest.
    fn pace_deadline(
        &self,
        sending: &Sending,
        waiting: u64,
        now: Instant,
    ) -> Option<(Instant, &'static str)> {
        let pace = sending.pace?;
        let mut window = sending
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !window.anchored {
            if now < window.from {
                return Some((window.from, TOO_SLOW));
            }
            window.anchored = true;
            window.written = self.written.load(Ordering::Acquire);
        }
        if waiting == 0 {
            let left = pace.window.saturating_sub(window.waited);
            return Some((now.max(window.from) + left, TOO_SLOW));
        }
        let origin = self.instant_of(waiting).max(window.from);
        let full = origin + pace.window.saturating_sub(window.waited);
        if full > now {
            return Some((full, TOO_SLOW));
        }
        let written = self.written.load(Ordering::Acquire);
        if written.saturating_sub(window.written) < pace.per_window() {
            return Some((now, TOO_SLOW));
        }
        *window = RateWindow {
            from: now,
            waited: Duration::ZERO,
            written,
            anchored: true,
        };
        Some((now + pace.window, TOO_SLOW))
    }

    /// Adds a finished wait on the client to its window.
    fn waited(&self, sending: &Sending, since_mark: u64) {
        if sending.pace.is_none() || since_mark == 0 {
            return;
        }
        let mut window = sending
            .window
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let origin = self.instant_of(since_mark).max(window.from);
        window.waited += Instant::now().saturating_duration_since(origin);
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

    pub(crate) fn in_flight(&self) -> u32 {
        u32::try_from(self.state().in_flight).unwrap_or(u32::MAX)
    }

    pub(crate) fn written(&self) -> u64 {
        self.written.load(Ordering::Acquire)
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
            let pressure = async {
                match &self.pressure {
                    Some(pressure) => pressure.changed.notified().await,
                    None => std::future::pending().await,
                }
            };
            tokio::pin!(pressure);

            let now = Instant::now();
            let deadline = {
                let mut state = self.state();
                state.idle = if self.pressure.as_ref().is_some_and(|p| p.is_on()) {
                    idle.under_pressure()
                } else {
                    idle
                };
                let deadline = self.deadline(&state, now);
                state.armed = deadline.map(|(deadline, _)| deadline);
                deadline
            };

            match deadline {
                None => {
                    tokio::select! {
                        () = notified => {}
                        () = pressure => {}
                    }
                }
                Some((deadline, reason)) if deadline <= now => return reason,
                Some((deadline, _)) => {
                    sleep.as_mut().reset(deadline);
                    tokio::select! {
                        () = &mut sleep => {}
                        () = notified => {}
                        () = pressure => {}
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
    if limits.stall.is_none() && limits.lifetime.is_none() && limits.pace.is_none() {
        return response.map(|body| guard_body(body, in_flight));
    }
    let sending = in_flight.0.start_sending(limits);
    response.map(|body| {
        WatchedBody {
            body,
            rest: Bytes::new(),
            sending,
            held: None,
            acquiring: None,
            in_flight,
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
    /// Held from a pull until the client's side asks for more, which means it took the piece.
    held: Option<OwnedSemaphorePermit>,
    acquiring: Option<Acquiring>,
    in_flight: InFlight,
}

impl WatchedBody {
    fn poll_budget(&mut self, cx: &mut Context<'_>) -> Poll<OwnedSemaphorePermit> {
        if self.acquiring.is_none() {
            let budget = &self.in_flight.0.send_budget;
            if let Ok(permit) = Arc::clone(budget).try_acquire_owned() {
                return Poll::Ready(permit);
            }
            self.acquiring = Some(Box::pin(Arc::clone(budget).acquire_owned()));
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
        let waited = self.sending.waiting_since.swap(0, Ordering::AcqRel);
        self.in_flight.0.waited(&self.sending, waited);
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
            let mark = this.in_flight.0.mark();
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
        self.in_flight.0.stop_sending(&self.sending);
    }
}

enum Scan {
    Preface(usize),
    Header([u8; FRAME_HEADER_LEN], usize),
    Payload {
        left: usize,
        kind: u8,
        flags: u8,
        stream: u32,
    },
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
    fingerprint: Option<(Recorder, Arc<Http2Fingerprint>)>,
    open: OpenConnection,
    _slot: ConnectionSlot,
}

impl<IO> ConnIo<IO> {
    fn count_written(&self, written: io::Result<usize>) -> io::Result<usize> {
        if let Ok(count) = written {
            self.activity
                .written
                .fetch_add(count as u64, Ordering::Release);
        }
        written
    }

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
            fingerprint: None,
            _slot: slot,
        }
    }

    /// Fills `slot` from the frames ahead of the first request.
    pub(crate) fn fingerprinting(mut self, slot: Arc<Http2Fingerprint>) -> Self {
        self.fingerprint = Some((Recorder::default(), slot));
        self
    }

    fn end_frame(&mut self, kind: u8, flags: u8, stream: u32) {
        if let Some((recorder, slot)) = &mut self.fingerprint
            && let Some(found) = recorder.frame(kind, flags, stream)
        {
            let _ = slot.set(found);
            self.fingerprint = None;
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
                        let (kind, flags) = (header[3], header[4]);
                        let stream =
                            u32::from_be_bytes([header[5], header[6], header[7], header[8]])
                                & 0x7fff_ffff;
                        self.budget.admit(kind, flags)?;
                        if length == 0 {
                            self.scan = Scan::Header([0; FRAME_HEADER_LEN], 0);
                            self.end_frame(kind, flags, stream);
                        } else {
                            self.scan = Scan::Payload {
                                left: length,
                                kind,
                                flags,
                                stream,
                            };
                        }
                    }
                }
                Scan::Payload {
                    left,
                    kind,
                    flags,
                    stream,
                } => {
                    let take = (*left).min(data.len());
                    *left -= take;
                    if let Some((recorder, _)) = &mut self.fingerprint {
                        recorder.payload(*kind, &data[..take]);
                    }
                    data = &data[take..];
                    if *left == 0 {
                        let (kind, flags, stream) = (*kind, *flags, *stream);
                        self.scan = Scan::Header([0; FRAME_HEADER_LEN], 0);
                        self.end_frame(kind, flags, stream);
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
        let written = ready!(Pin::new(&mut self.inner).poll_write(cx, buf));
        Poll::Ready(self.count_written(written))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = ready!(Pin::new(&mut self.inner).poll_write_vectored(cx, bufs));
        Poll::Ready(self.count_written(written))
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
        pace: None,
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
    async fn idle_connections_get_half_their_time_while_the_budget_is_nearly_full() {
        let pressure = Arc::new(super::super::limits::Pressure::default());
        let activity = Activity::watching(false, Some(Arc::clone(&pressure)));
        let (_, in_flight) = activity.begin_request();
        drop(in_flight);
        let waiting = {
            let activity = Arc::clone(&activity);
            tokio::spawn(
                async move { activity.expired(http1(5, 30), Http2Limits::default()).await },
            )
        };
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert!(!waiting.is_finished());
        // The waiter slept toward 30 seconds; turning pressure on wakes it into 15.
        pressure.force(true);
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(waiting.is_finished());
    }

    const PACED: SendLimits = SendLimits {
        stall: Some(Duration::from_secs(5)),
        lifetime: None,
        pace: Some(SendPace {
            min_rate_bytes: 1024,
            grace: Duration::from_secs(10),
            window: SEND_RATE_WINDOW,
        }),
    };

    /// A client that makes room every `every` seconds while the connection writes `bytes`.
    async fn take_pieces(
        activity: &Arc<Activity>,
        body: &mut RespBody,
        feed: &tokio::sync::mpsc::UnboundedSender<Bytes>,
        pieces: usize,
        every: u64,
        bytes: u64,
    ) -> bool {
        for _ in 0..pieces {
            feed.send(Bytes::from_static(b"part")).expect("feed");
            body.frame().await.expect("frame").expect("data");
            if expires_within(activity, http1(5, 30), every).await {
                return true;
            }
            activity.written.fetch_add(bytes, Ordering::Release);
        }
        false
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_reading_below_the_rate_is_closed_after_the_grace_and_one_window() {
        let activity = Activity::new(false);
        let (mut body, feed) = sending(&activity, PACED);
        // Never still for the stall, yet 32 bytes a second.
        let closed = take_pieces(&activity, &mut body, &feed, 20, 2, 64).await;
        assert!(closed);
        let started = activity.epoch;
        let at = Instant::now().duration_since(started);
        assert!(
            at >= Duration::from_secs(38) && at <= Duration::from_secs(42),
            "{at:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_reading_above_the_rate_or_a_slow_source_is_not_closed() {
        let activity = Activity::new(false);
        let (mut body, feed) = sending(&activity, PACED);
        assert!(!take_pieces(&activity, &mut body, &feed, 60, 2, 4096).await);

        // A backend that sends a little now and then, to a client that takes it at once.
        for _ in 0..10 {
            feed.send(Bytes::from_static(b"tick")).expect("feed");
            body.frame().await.expect("frame").expect("data");
            activity.written.fetch_add(4, Ordering::Release);
            assert!(
                tokio::time::timeout(Duration::from_secs(20), body.frame())
                    .await
                    .is_err()
            );
            assert!(!expires_within(&activity, http1(5, 30), 25).await);
        }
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
            pace: None,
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
