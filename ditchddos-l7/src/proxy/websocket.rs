use crate::config::{DomainConfig, DomainMode, normalize_domain};
use crate::error_pages::{RayId, mark_rejected};
use crate::proxy::pool::{IoTimeoutBudget, ParsedBackendTarget, TimeoutIo, UpstreamPool};
use crate::proxy::upstream::ActiveRequest;
use crate::proxy::{
    ProxyError, apply_forwarding_headers, extract_client_host, headers_contain_token,
    map_proxy_error_response, set_upstream_host, strip_hop_by_hop_headers_preserving_upgrade,
};
use crate::server::handler::{ReqBody, RespBody, empty_response_body, plain_status_response};
use crate::server::metadata::RequestContext;
use crate::telemetry::ByteMeter;
use bytes::Bytes;
use http::header::{CONNECTION, HeaderValue, UPGRADE};
use http::{Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt, Empty};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tracing::debug;

const TUNNEL_IO_BUF_SIZE: usize = 16 * 1024;
const EXACT_RATE_WINDOW_CAP: u32 = 4096;
const BUCKET_SLOTS: usize = 20;
const BUCKET_WIDTH_MS: u64 = 50;
const UPGRADE_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const HALF_CLOSE_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum WsFrameViolation {
    #[error("client WebSocket frame payload ({payload_len} bytes) exceeded limit ({limit} bytes)")]
    FrameTooLarge { payload_len: u64, limit: usize },

    #[error("client WebSocket frame rate exceeded {limit_per_sec} frames/sec")]
    FrameRateExceeded { limit_per_sec: u32 },

    #[error("malformed RFC 6455 WebSocket frame header from client")]
    MalformedFrame,
}

#[must_use]
pub fn is_websocket_upgrade<B>(req: &Request<B>) -> bool {
    req.method() == Method::GET
        && headers_contain_token(req.headers(), &CONNECTION, "upgrade")
        && headers_contain_token(req.headers(), &UPGRADE, "websocket")
}

/// Tracks active WebSocket tunnels per `(canonical_domain, client_ip)` to enforce `max_ws_connections_per_ip`.
#[derive(Debug, Default, Clone)]
pub struct WsConnectionTracker {
    per_ip: Arc<Mutex<HashMap<(String, IpAddr), u32>>>,
    total_active: Arc<AtomicUsize>,
}

impl WsConnectionTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn try_acquire(
        &self,
        domain: &str,
        client_ip: IpAddr,
        max_per_ip: u32,
    ) -> Option<WsConnectionGuard> {
        if max_per_ip == 0 {
            return None;
        }

        let key = (
            normalize_domain(domain).into_owned(),
            crate::net::client_bucket(client_ip),
        );
        let mut map = self.per_ip.lock().ok()?;
        let current = map.get(&key).copied().unwrap_or(0);
        if current >= max_per_ip {
            return None;
        }

        map.insert(key.clone(), current + 1);
        self.total_active.fetch_add(1, Ordering::AcqRel);
        drop(map);

        Some(WsConnectionGuard {
            per_ip: Arc::clone(&self.per_ip),
            total_active: Arc::clone(&self.total_active),
            key: Some(key),
        })
    }

    #[must_use]
    pub fn active_for_ip(&self, domain: &str, client_ip: IpAddr) -> u32 {
        let key = (
            normalize_domain(domain).into_owned(),
            crate::net::client_bucket(client_ip),
        );
        self.per_ip
            .lock()
            .ok()
            .and_then(|map| map.get(&key).copied())
            .unwrap_or(0)
    }

    #[must_use]
    pub fn total_active(&self) -> usize {
        self.total_active.load(Ordering::Acquire)
    }
}

pub struct WsConnectionGuard {
    per_ip: Arc<Mutex<HashMap<(String, IpAddr), u32>>>,
    total_active: Arc<AtomicUsize>,
    key: Option<(String, IpAddr)>,
}

impl Drop for WsConnectionGuard {
    fn drop(&mut self) {
        let Some(key) = self.key.take() else {
            return;
        };
        self.total_active.fetch_sub(1, Ordering::AcqRel);
        if let Ok(mut map) = self.per_ip.lock()
            && let Some(count) = map.get_mut(&key)
        {
            if *count <= 1 {
                map.remove(&key);
            } else {
                *count -= 1;
            }
        }
    }
}

enum SlidingFrameRateLimiter {
    ZeroAllowed,
    Exact {
        limit: u32,
        timestamps: VecDeque<Instant>,
    },
    Bucketed {
        limit: u32,
        buckets: [u32; BUCKET_SLOTS],
        anchor: Instant,
        last_tick: u64,
        window_sum: u64,
    },
}

impl SlidingFrameRateLimiter {
    fn new(limit_per_sec: u32) -> Self {
        if limit_per_sec == 0 {
            Self::ZeroAllowed
        } else if limit_per_sec <= EXACT_RATE_WINDOW_CAP {
            Self::Exact {
                limit: limit_per_sec,
                timestamps: VecDeque::with_capacity((limit_per_sec as usize).min(64)),
            }
        } else {
            Self::Bucketed {
                limit: limit_per_sec,
                buckets: [0; BUCKET_SLOTS],
                anchor: Instant::now(),
                last_tick: 0,
                window_sum: 0,
            }
        }
    }

    fn check_and_record(&mut self, now: Instant) -> Result<(), WsFrameViolation> {
        match self {
            Self::ZeroAllowed => Err(WsFrameViolation::FrameRateExceeded { limit_per_sec: 0 }),
            Self::Exact { limit, timestamps } => {
                while let Some(&oldest) = timestamps.front() {
                    if now.saturating_duration_since(oldest) >= Duration::from_secs(1) {
                        timestamps.pop_front();
                    } else {
                        break;
                    }
                }
                if timestamps.len() >= *limit as usize {
                    return Err(WsFrameViolation::FrameRateExceeded {
                        limit_per_sec: *limit,
                    });
                }
                timestamps.push_back(now);
                Ok(())
            }
            Self::Bucketed {
                limit,
                buckets,
                anchor,
                last_tick,
                window_sum,
            } => {
                let tick =
                    now.saturating_duration_since(*anchor).as_millis() as u64 / BUCKET_WIDTH_MS;
                if tick > *last_tick {
                    let steps = (tick - *last_tick).min(BUCKET_SLOTS as u64);
                    for i in 1..=steps {
                        let idx = ((*last_tick + i) as usize) % BUCKET_SLOTS;
                        *window_sum = window_sum.saturating_sub(u64::from(buckets[idx]));
                        buckets[idx] = 0;
                    }
                    *last_tick = tick;
                }
                if *window_sum >= u64::from(*limit) {
                    return Err(WsFrameViolation::FrameRateExceeded {
                        limit_per_sec: *limit,
                    });
                }
                let slot = (tick as usize) % BUCKET_SLOTS;
                buckets[slot] = buckets[slot].saturating_add(1);
                *window_sum += 1;
                Ok(())
            }
        }
    }
}

enum FrameParseState {
    Header { buf: [u8; 10], filled: usize },
    Payload { remaining: u64 },
}

/// Zero-payload-allocation RFC 6455 stream inspector that validates every client frame header
/// before emitting its bytes to the upstream backend socket.
pub struct ClientWsFrameInspector {
    max_frame_size: usize,
    rate_limiter: SlidingFrameRateLimiter,
    state: FrameParseState,
}

impl ClientWsFrameInspector {
    #[must_use]
    pub fn new(max_frame_size: usize, max_frames_per_sec: u32) -> Self {
        Self {
            max_frame_size,
            rate_limiter: SlidingFrameRateLimiter::new(max_frames_per_sec),
            state: FrameParseState::Header {
                buf: [0u8; 10],
                filled: 0,
            },
        }
    }

    pub fn inspect_and_emit(
        &mut self,
        chunk: &[u8],
        now: Instant,
        out: &mut Vec<u8>,
    ) -> Result<(), WsFrameViolation> {
        self.inspect(chunk, now)?;
        out.extend_from_slice(chunk);
        Ok(())
    }

    /// Validates a chunk without changing it, so the caller forwards the bytes it read.
    pub fn inspect(&mut self, chunk: &[u8], now: Instant) -> Result<(), WsFrameViolation> {
        let mut cursor = 0usize;

        while cursor < chunk.len() {
            match &mut self.state {
                FrameParseState::Header { buf, filled } => {
                    if *filled < 2 {
                        let take = (2 - *filled).min(chunk.len() - cursor);
                        buf[*filled..*filled + take].copy_from_slice(&chunk[cursor..cursor + take]);
                        *filled += take;
                        cursor += take;
                        if *filled < 2 {
                            break;
                        }
                    }

                    let len7 = buf[1] & 0x7F;
                    let expected_header_len = match len7 {
                        0..=125 => 2,
                        126 => 4,
                        _ => 10,
                    };

                    if *filled < expected_header_len {
                        let take = (expected_header_len - *filled).min(chunk.len() - cursor);
                        buf[*filled..*filled + take].copy_from_slice(&chunk[cursor..cursor + take]);
                        *filled += take;
                        cursor += take;
                        if *filled < expected_header_len {
                            break;
                        }
                    }

                    // RFC 6455 §5.5: control frames (opcode MSB = 1) must have payload <= 125 bytes.
                    if (buf[0] & 0x08) != 0 && len7 > 125 {
                        return Err(WsFrameViolation::MalformedFrame);
                    }

                    let payload_len = match len7 {
                        0..=125 => u64::from(len7),
                        126 => u64::from(u16::from_be_bytes([buf[2], buf[3]])),
                        _ => {
                            let raw = u64::from_be_bytes([
                                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
                            ]);
                            if (raw >> 63) != 0 {
                                return Err(WsFrameViolation::MalformedFrame);
                            }
                            raw
                        }
                    };

                    if payload_len > self.max_frame_size as u64 {
                        return Err(WsFrameViolation::FrameTooLarge {
                            payload_len,
                            limit: self.max_frame_size,
                        });
                    }

                    self.rate_limiter.check_and_record(now)?;

                    let mask_len = if (buf[1] & 0x80) != 0 { 4u64 } else { 0u64 };
                    let remaining = mask_len.saturating_add(payload_len);
                    self.state = if remaining == 0 {
                        FrameParseState::Header {
                            buf: [0u8; 10],
                            filled: 0,
                        }
                    } else {
                        FrameParseState::Payload { remaining }
                    };
                }
                FrameParseState::Payload { remaining } => {
                    let avail = (chunk.len() - cursor) as u64;
                    let take = (*remaining).min(avail) as usize;
                    cursor += take;
                    *remaining -= take as u64;
                    if *remaining == 0 {
                        self.state = FrameParseState::Header {
                            buf: [0u8; 10],
                            filled: 0,
                        };
                    }
                }
            }
        }

        Ok(())
    }
}

pub(crate) async fn handle_websocket_upgrade(
    mut req: Request<ReqBody>,
    ctx: &RequestContext,
    domain_cfg: &DomainConfig,
    target: &ParsedBackendTarget,
    pool: &UpstreamPool,
    ws_tracker: &WsConnectionTracker,
    active: ActiveRequest,
) -> Response<RespBody> {
    if req.version() != Version::HTTP_11 {
        return plain_status_response(
            StatusCode::BAD_REQUEST,
            "WebSocket upgrade requires HTTP/1.1\n",
        );
    }

    let limits = &domain_cfg.limits;
    let client_ip = ctx.client_ip();

    let Some(ws_guard) = ws_tracker.try_acquire(
        &domain_cfg.domain,
        client_ip,
        limits.max_ws_connections_per_ip,
    ) else {
        return mark_rejected(
            plain_status_response(
                StatusCode::TOO_MANY_REQUESTS,
                "Maximum WebSocket connections per IP exceeded\n",
            ),
            RayId::generate(),
        );
    };

    let client_on_upgrade = hyper::upgrade::on(&mut req);
    let meter = req.extensions_mut().remove::<ByteMeter>();
    let still_allowed = req.extensions_mut().remove::<TunnelCheck>();
    let target_uri = match target.build_origin_form_uri(req.uri()) {
        Ok(uri) => uri,
        Err(err) => return map_proxy_error_response(&err),
    };

    let connect_timeout = duration_from_ms(limits.connect_timeout_ms);
    let read_timeout = duration_from_ms(limits.read_timeout_ms);
    let write_timeout = duration_from_ms(limits.write_timeout_ms);

    let stream = match pool.dial_stream(&target.origin, connect_timeout).await {
        Ok(s) => s,
        Err(err) => return map_proxy_error_response(&err),
    };

    let budget = Arc::new(IoTimeoutBudget::new());
    budget.activate(limits.read_timeout_ms, limits.write_timeout_ms);
    let timeout_io = TimeoutIo::new(stream, Arc::clone(&budget));

    let handshake_res = match connect_timeout {
        Some(timeout) => tokio::time::timeout(
            timeout,
            hyper::client::conn::http1::Builder::new()
                .preserve_header_case(true)
                .handshake(TokioIo::new(timeout_io)),
        )
        .await
        .map_err(|_| ProxyError::ConnectTimeout)
        .and_then(|r| r.map_err(ProxyError::UpstreamHttp)),
        None => hyper::client::conn::http1::Builder::new()
            .preserve_header_case(true)
            .handshake(TokioIo::new(timeout_io))
            .await
            .map_err(ProxyError::UpstreamHttp),
    };

    let (mut sender, conn) = match handshake_res {
        Ok(pair) => pair,
        Err(err) => return map_proxy_error_response(&err),
    };

    let conn_task = tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let client_host = extract_client_host(&req, ctx.host()).into_owned();
    let (mut parts, _old_body) = req.into_parts();
    parts.uri = target_uri;
    parts.version = Version::HTTP_11;

    strip_hop_by_hop_headers_preserving_upgrade(&mut parts.headers);
    parts
        .headers
        .insert(CONNECTION, HeaderValue::from_static("Upgrade"));
    parts
        .headers
        .insert(UPGRADE, HeaderValue::from_static("websocket"));
    let client_host = HeaderValue::from_str(&client_host).ok();
    let passed_headers = match &domain_cfg.mode {
        DomainMode::Proxy(proxy) => proxy.pass_client_headers.as_slice(),
        DomainMode::Static { .. } => &[],
    };
    set_upstream_host(&mut parts.headers, client_host.as_ref());
    apply_forwarding_headers(
        &mut parts.headers,
        ctx.client(),
        ctx.connection().is_encrypted(),
        client_host,
        passed_headers,
    );
    crate::edge::rewrite_request(&mut parts);

    let upstream_req = Request::from_parts(parts, Empty::<Bytes>::new());
    let send_res = match read_timeout {
        Some(timeout) => {
            match tokio::time::timeout(timeout, sender.send_request(upstream_req)).await {
                Ok(Ok(resp)) => Ok(resp),
                Ok(Err(err)) => Err(classify_ws_handshake_error(err, &budget)),
                Err(_) => Err(ProxyError::ReadTimeout),
            }
        }
        None => sender
            .send_request(upstream_req)
            .await
            .map_err(|err| classify_ws_handshake_error(err, &budget)),
    };

    let mut upstream_resp = match send_res {
        Ok(resp) => resp,
        Err(err) => {
            conn_task.abort();
            return map_proxy_error_response(&err);
        }
    };

    if upstream_resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        drop(ws_guard);
        let (mut resp_parts, incoming) = upstream_resp.into_parts();
        crate::proxy::strip_hop_by_hop_headers(&mut resp_parts.headers);
        let body = collect_non_upgraded_body(incoming, read_timeout, conn_task).await;
        return match body {
            Ok(resp_body) => Response::from_parts(resp_parts, resp_body),
            Err(err) => map_proxy_error_response(&err),
        };
    }

    // Disable handshake read deadline so quiet long-lived WebSocket tunnels are not cut off;
    // keep write_timeout_ms active on the underlying stream to prevent stalled backend writes.
    budget.activate(0, limits.write_timeout_ms);

    let backend_on_upgrade = hyper::upgrade::on(&mut upstream_resp);
    let (resp_parts, _) = upstream_resp.into_parts();
    let response = Response::from_parts(resp_parts, empty_response_body());

    let tunnel = TunnelLimits {
        max_frame_size: limits.max_ws_frame_size,
        max_frames_per_sec: limits.max_ws_frames_per_sec,
        write_timeout,
    };

    tokio::spawn(async move {
        let _active = active;
        run_guarded_ws_tunnel(
            client_on_upgrade,
            backend_on_upgrade,
            ws_guard,
            tunnel,
            meter,
            still_allowed,
        )
        .await;
    });

    response
}

fn classify_ws_handshake_error(err: hyper::Error, budget: &IoTimeoutBudget) -> ProxyError {
    match budget.timed_out() {
        Some(crate::proxy::pool::TimeoutPhase::Read) => ProxyError::ReadTimeout,
        Some(crate::proxy::pool::TimeoutPhase::Write) => ProxyError::WriteTimeout,
        None => ProxyError::UpstreamHttp(err),
    }
}

async fn collect_non_upgraded_body(
    incoming: hyper::body::Incoming,
    read_timeout: Option<Duration>,
    conn_task: tokio::task::JoinHandle<()>,
) -> Result<RespBody, ProxyError> {
    let collect_fut = incoming.collect();
    let collected = match read_timeout {
        Some(timeout) => tokio::time::timeout(timeout, collect_fut)
            .await
            .map_err(|_| ProxyError::ReadTimeout)?
            .map_err(ProxyError::UpstreamHttp)?,
        None => collect_fut.await.map_err(ProxyError::UpstreamHttp)?,
    };
    conn_task.abort();
    Ok(crate::server::handler::full_response_body(
        collected.to_bytes(),
    ))
}

#[derive(Clone, Copy)]
struct TunnelLimits {
    max_frame_size: usize,
    max_frames_per_sec: u32,
    write_timeout: Option<Duration>,
}

async fn run_guarded_ws_tunnel(
    client_upgrade: OnUpgrade,
    backend_upgrade: OnUpgrade,
    _ws_guard: WsConnectionGuard,
    limits: TunnelLimits,
    meter: Option<ByteMeter>,
    still_allowed: Option<TunnelCheck>,
) {
    let TunnelLimits {
        max_frame_size,
        max_frames_per_sec,
        write_timeout,
    } = limits;
    let Ok(Ok(client_upgraded)) =
        tokio::time::timeout(UPGRADE_RESOLVE_TIMEOUT, client_upgrade).await
    else {
        return;
    };
    let Ok(Ok(backend_upgraded)) =
        tokio::time::timeout(UPGRADE_RESOLVE_TIMEOUT, backend_upgrade).await
    else {
        return;
    };

    let (mut client_rd, mut client_wr) = tokio::io::split(TokioIo::new(client_upgraded));
    let (mut backend_rd, mut backend_wr) = tokio::io::split(TokioIo::new(backend_upgraded));

    let c2b = pump_client_to_backend(
        &mut client_rd,
        &mut backend_wr,
        max_frame_size,
        max_frames_per_sec,
        write_timeout,
        meter.clone(),
    );
    let b2c = pump_backend_to_client(&mut backend_rd, &mut client_wr, write_timeout, meter);
    tokio::pin!(c2b);
    tokio::pin!(b2c);
    let revoked = async {
        let Some(still_allowed) = still_allowed else {
            return std::future::pending().await;
        };
        let mut every = tokio::time::interval(TUNNEL_RECHECK);
        every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        every.tick().await;
        loop {
            every.tick().await;
            if !(still_allowed.0)() {
                return;
            }
        }
    };
    tokio::pin!(revoked);

    tokio::select! {
        res = &mut c2b => {
            if res.is_ok() {
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut b2c).await;
            }
        }
        res = &mut b2c => {
            if res.is_ok() {
                let _ = tokio::time::timeout(HALF_CLOSE_DRAIN_TIMEOUT, &mut c2b).await;
            }
        }
        () = &mut revoked => {}
    }
}

/// How often an open tunnel asks whether its client may still have it.
const TUNNEL_RECHECK: Duration = Duration::from_secs(5);

/// Whether a tunnel admitted earlier may stay open: the request path checks a client once, and a
/// tunnel lives for hours. Put on the upgrade request by the handler.
#[derive(Clone)]
pub(crate) struct TunnelCheck(pub(crate) Arc<dyn Fn() -> bool + Send + Sync>);

async fn pump_client_to_backend<R, W>(
    client_rd: &mut R,
    backend_wr: &mut W,
    max_frame_size: usize,
    max_frames_per_sec: u32,
    write_timeout: Option<Duration>,
    mut meter: Option<ByteMeter>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut inspector = ClientWsFrameInspector::new(max_frame_size, max_frames_per_sec);
    let mut read_buf = vec![0u8; TUNNEL_IO_BUF_SIZE];

    loop {
        let n = client_rd.read(&mut read_buf).await?;
        if n == 0 {
            let _ = backend_wr.shutdown().await;
            return Ok(());
        }
        if let Some(meter) = &mut meter {
            meter.add(n);
        }

        if let Err(violation) = inspector.inspect(&read_buf[..n], Instant::now()) {
            debug!(%violation, "Closing WebSocket tunnel due to client frame policy violation");
            return Err(io::Error::new(io::ErrorKind::InvalidData, violation));
        }
        write_and_flush_bounded(backend_wr, &read_buf[..n], write_timeout).await?;
    }
}

async fn pump_backend_to_client<R, W>(
    backend_rd: &mut R,
    client_wr: &mut W,
    write_timeout: Option<Duration>,
    mut meter: Option<ByteMeter>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut read_buf = vec![0u8; TUNNEL_IO_BUF_SIZE];

    loop {
        let n = backend_rd.read(&mut read_buf).await?;
        if n == 0 {
            let _ = client_wr.shutdown().await;
            return Ok(());
        }
        if let Some(meter) = &mut meter {
            meter.add(n);
        }

        write_and_flush_bounded(client_wr, &read_buf[..n], write_timeout).await?;
    }
}

async fn write_and_flush_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
    write_timeout: Option<Duration>,
) -> io::Result<()> {
    let io_fut = async {
        writer.write_all(bytes).await?;
        writer.flush().await
    };
    match write_timeout {
        Some(timeout) => tokio::time::timeout(timeout, io_fut)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket write timed out"))?,
        None => io_fut.await,
    }
}

const fn duration_from_ms(ms: u64) -> Option<Duration> {
    if ms == 0 {
        None
    } else {
        Some(Duration::from_millis(ms))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_cap_counts_one_ipv6_client_prefix() {
        let tracker = WsConnectionTracker::new();
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let second: IpAddr = "2001:db8:1:2::2".parse().unwrap();
        let other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let _a = tracker.try_acquire("site.test", first, 2).unwrap();
        let _b = tracker.try_acquire("site.test", second, 2).unwrap();
        assert!(tracker.try_acquire("site.test", second, 2).is_none());
        assert_eq!(tracker.active_for_ip("site.test", first), 2);
        assert!(tracker.try_acquire("site.test", other, 2).is_some());
    }

    fn encode_masked_ws_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));
        if payload.len() <= 125 {
            frame.push(0x80 | (payload.len() as u8));
        } else if payload.len() <= u16::MAX as usize {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        frame
    }

    #[test]
    fn frame_inspector_reassembles_byte_by_byte_headers_and_enforces_size_limit() {
        let mut inspector = ClientWsFrameInspector::new(300, 100);
        let now = Instant::now();

        let valid_medium = encode_masked_ws_frame(0x02, &[0xAB; 200]);
        let mut emitted = Vec::new();
        for &byte in &valid_medium {
            inspector
                .inspect_and_emit(std::slice::from_ref(&byte), now, &mut emitted)
                .expect("valid 16-bit extended length frame");
        }
        assert_eq!(emitted, valid_medium);

        let oversized = encode_masked_ws_frame(0x02, &[0xCD; 301]);
        let mut rejected_out = Vec::new();
        let err = inspector
            .inspect_and_emit(&oversized, now, &mut rejected_out)
            .unwrap_err();
        assert_eq!(
            err,
            WsFrameViolation::FrameTooLarge {
                payload_len: 301,
                limit: 300
            }
        );
        assert!(
            rejected_out.is_empty(),
            "oversized frame header must never be emitted to backend"
        );
    }

    #[test]
    fn frame_inspector_enforces_sliding_per_second_rate_limit() {
        let mut inspector = ClientWsFrameInspector::new(1024, 3);
        let t0 = Instant::now();
        let small = encode_masked_ws_frame(0x01, b"ok");
        let mut out = Vec::new();

        for i in 0..3 {
            inspector
                .inspect_and_emit(&small, t0 + Duration::from_millis(i * 100), &mut out)
                .expect("within 3 frames/sec");
        }
        assert_eq!(out.len(), small.len() * 3);

        // Once the oldest frame (t0) ages past 1s, another frame is permitted; an immediate burst frame after that is rejected.
        inspector
            .inspect_and_emit(&small, t0 + Duration::from_millis(1005), &mut out)
            .expect("oldest frame expired after 1s");
        assert_eq!(out.len(), small.len() * 4);

        let burst_err = inspector
            .inspect_and_emit(&small, t0 + Duration::from_millis(1050), &mut out)
            .unwrap_err();
        assert_eq!(
            burst_err,
            WsFrameViolation::FrameRateExceeded { limit_per_sec: 3 }
        );
        assert_eq!(out.len(), small.len() * 4);
    }
}
