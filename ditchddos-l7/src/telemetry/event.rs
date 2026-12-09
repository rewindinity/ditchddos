use super::Telemetry;
use super::aggregate::DomainTally;
use crate::config::{TelemetryMode, WafAction};
use crate::proxy::is_ws_upgrade_request;
use crate::server::handler::{BodyError, ReqBody, RespBody};
use crate::server::metadata::{ConnectionMetadata, RequestContext};
use crate::waf::WafDecision;
use bytes::Bytes;
use http::header::USER_AGENT;
use http::{Method, Request, Response};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::SystemTime;

// These bound what an attacker can pin in RAM per queued event, as `full` copies them per request.
const MAX_METHOD_BYTES: usize = 32;
const MAX_URL_PATH_BYTES: usize = 2048;
const MAX_USER_AGENT_BYTES: usize = 512;

/// nginx's code for a client that left first. Nothing was sent, so no real status applies.
const CLIENT_CLOSED_STATUS: u16 = 499;

/// Reports long transfers as they go, so that they spread over windows instead of landing as one
/// spike when they end.
const BYTES_REPORT_THRESHOLD: u64 = 1024 * 1024;

pub(crate) struct RequestDetail {
    pub(super) timestamp: SystemTime,
    pub(super) connection: Arc<ConnectionMetadata>,
    pub(super) client_ip: IpAddr,
    pub(super) proxy_ip: Option<IpAddr>,
    pub(super) method: Method,
    pub(super) url_path: String,
    pub(super) user_agent: Option<String>,
    pub(super) matched_rule_id: Option<crate::waf::RuleId>,
}

/// Only requests that get a log row are queued; every request is counted in its [`DomainTally`].
pub(crate) struct RequestEvent {
    pub(super) domain: Arc<DomainTally>,
    pub(super) action: WafAction,
    pub(super) status: u16,
    pub(super) detail: Box<RequestDetail>,
}

fn bounded_method(method: &Method) -> Method {
    match method.as_str().as_bytes() {
        bytes if bytes.len() > MAX_METHOD_BYTES => Method::from_bytes(&bytes[..MAX_METHOD_BYTES])
            .expect("a prefix of a method is a method"),
        _ => method.clone(),
    }
}

fn bounded(value: &str, limit: usize) -> String {
    value[..value.floor_char_boundary(limit)].to_owned()
}

fn bounded_lossy(value: &[u8], limit: usize) -> String {
    String::from_utf8_lossy(&value[..value.len().min(limit)]).into_owned()
}

/// Follows one request to its end. Dropping it unfinished means the client left while the request
/// was in progress, which is also what HTTP/2 rapid reset looks like, so that still counts.
pub struct RequestProbe {
    tally: Arc<DomainTally>,
    transport: super::aggregate::Transport,
    /// In `full` mode, where a described request is queued for a log row.
    logging: Option<Telemetry>,
    detail: Option<Box<RequestDetail>>,
    finished: bool,
}

impl RequestProbe {
    /// Counts the request without its detail, which [`Self::describe`] adds for those worth a row.
    pub(super) fn begin(telemetry: &Telemetry, ctx: &RequestContext) -> Option<Self> {
        let mode = ctx.config().telemetry.mode;
        if mode == TelemetryMode::Off || !telemetry.is_running() {
            return None;
        }
        let slot = &ctx.domain_runtime()?.telemetry;
        let tally = match slot.get(&telemetry.shared) {
            Some(tally) => Arc::clone(tally),
            None => {
                let tally = telemetry.shared.tallies.domain(&ctx.domain()?.domain);
                slot.set(&telemetry.shared, Arc::clone(&tally));
                tally
            }
        };

        Some(Self {
            tally,
            transport: super::aggregate::Transport::of(ctx.connection()),
            logging: (mode == TelemetryMode::Full).then(|| telemetry.clone()),
            detail: None,
            finished: false,
        })
    }

    pub fn describe(&mut self, req: &Request<ReqBody>, ctx: &RequestContext) {
        if self.logging.is_none() || self.detail.is_some() {
            return;
        }
        self.detail = Some(Box::new(RequestDetail {
            timestamp: SystemTime::now(),
            connection: Arc::clone(ctx.connection_arc()),
            client_ip: ctx.client_ip(),
            proxy_ip: ctx.client().proxy,
            method: bounded_method(req.method()),
            url_path: bounded(req.uri().path(), MAX_URL_PATH_BYTES),
            user_agent: req
                .headers()
                .get(USER_AGENT)
                .map(|agent| bounded_lossy(agent.as_bytes(), MAX_USER_AGENT_BYTES)),
            matched_rule_id: None,
        }));
    }

    #[must_use]
    pub fn meter_request(&self, req: Request<ReqBody>) -> Request<ReqBody> {
        if is_ws_upgrade_request(&req) {
            let mut req = req;
            req.extensions_mut().insert(self.meter());
            return req;
        }
        if req.body().is_end_stream() {
            return req;
        }
        let meter = self.meter();
        req.map(|body| MeteredBody { inner: body, meter }.boxed())
    }

    #[must_use]
    pub fn finish(
        mut self,
        response: Response<RespBody>,
        decision: Option<WafDecision>,
    ) -> Response<RespBody> {
        let (action, rule_id) = decision.map_or((WafAction::Pass, None), |decision| {
            (decision.verdict.action(), Some(decision.rule_id))
        });
        self.record(action, response.status().as_u16(), rule_id);

        if response.body().is_end_stream() {
            return response;
        }
        let meter = self.meter();
        response.map(|body| MeteredBody { inner: body, meter }.boxed())
    }

    fn meter(&self) -> ByteMeter {
        ByteMeter {
            tally: Arc::clone(&self.tally),
            pending: 0,
        }
    }

    fn record(
        &mut self,
        action: WafAction,
        status: u16,
        matched_rule_id: Option<crate::waf::RuleId>,
    ) {
        self.finished = true;
        self.tally.count(action);
        self.tally.count_transport(self.transport);
        if let (Some(mut detail), Some(telemetry)) = (self.detail.take(), self.logging.take()) {
            detail.matched_rule_id = matched_rule_id;
            telemetry.send(RequestEvent {
                domain: Arc::clone(&self.tally),
                action,
                status,
                detail,
            });
        }
    }
}

impl Drop for RequestProbe {
    fn drop(&mut self) {
        if !self.finished {
            self.record(WafAction::Pass, CLIENT_CLOSED_STATUS, None);
        }
    }
}

/// Counts what remains when dropped, so that an aborted transfer counts as far as it got.
#[derive(Debug)]
pub(crate) struct ByteMeter {
    tally: Arc<DomainTally>,
    pending: u64,
}

impl ByteMeter {
    pub(crate) fn add(&mut self, bytes: usize) {
        self.pending += bytes as u64;
        if self.pending >= BYTES_REPORT_THRESHOLD {
            self.report();
        }
    }

    fn report(&mut self) {
        self.tally.add_bytes(std::mem::take(&mut self.pending));
    }
}

/// A clone starts from zero, so that nothing is counted twice.
impl Clone for ByteMeter {
    fn clone(&self) -> Self {
        Self {
            tally: Arc::clone(&self.tally),
            pending: 0,
        }
    }
}

impl Drop for ByteMeter {
    fn drop(&mut self) {
        if self.pending > 0 {
            self.report();
        }
    }
}

struct MeteredBody {
    inner: RespBody,
    meter: ByteMeter,
}

impl Body for MeteredBody {
    type Data = Bytes;
    type Error = BodyError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            this.meter.add(data.len());
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::super::test_support::{Connected, connected_telemetry, context_for, counted};
    use super::*;
    use crate::server::handler::{empty_response_body, full_response_body};
    use crate::waf::WafVerdict;
    use futures_util::stream;
    use http::{HeaderMap, StatusCode};
    use http_body_util::StreamBody;

    fn request(path: &str) -> Request<ReqBody> {
        Request::builder()
            .method(Method::POST)
            .uri(path)
            .header(USER_AGENT, "agent/1.0")
            .body(empty_response_body())
            .expect("request")
    }

    fn ok(body: &'static str) -> Response<RespBody> {
        Response::new(full_response_body(body))
    }

    fn body_of(frames: Vec<Frame<Bytes>>) -> RespBody {
        let frames = frames.into_iter().map(Ok::<_, BodyError>);
        StreamBody::new(stream::iter(frames)).boxed()
    }

    async fn drain(body: RespBody) {
        body.collect().await.expect("collect body");
    }

    fn requests(connected: &mut Connected) -> Vec<RequestEvent> {
        let mut seen = Vec::new();
        while let Ok(event) = connected.events.try_recv() {
            seen.push(event);
        }
        seen
    }

    fn metered_bytes(connected: &mut Connected) -> u64 {
        counted(&connected.telemetry).bytes_transferred
    }

    #[test]
    fn bounded_never_splits_a_character() {
        assert_eq!(bounded("/plain", 64), "/plain");
        assert_eq!(bounded("/abcdef", 4), "/abc");
        assert_eq!(bounded("/\u{17c}\u{17c}", 4), "/\u{17c}");
        assert_eq!(bounded("/\u{17c}\u{17c}", 2), "/");
    }

    #[test]
    fn bounded_lossy_survives_bytes_that_are_not_utf8() {
        assert_eq!(bounded_lossy(b"ok\xff", 64), "ok\u{fffd}");
        assert_eq!(bounded_lossy(b"abcdef", 3), "abc");
    }

    #[test]
    fn nothing_is_sent_or_captured_in_off_mode() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Off);

        assert!(connected.telemetry.begin(&request("/"), &ctx).is_none());
        assert!(connected.events.try_recv().is_err());
    }

    #[test]
    fn nothing_is_captured_while_no_pipeline_runs() {
        let telemetry = Telemetry::default();
        let ctx = context_for(TelemetryMode::Full);

        assert!(telemetry.begin(&request("/"), &ctx).is_none());
    }

    #[test]
    fn requests_for_unknown_domains_are_not_counted() {
        let connected = connected_telemetry(8);
        let known = context_for(TelemetryMode::Full);
        let unknown = RequestContext::new(
            Arc::clone(known.connection_arc()),
            Arc::clone(known.config_arc()),
            "random.example.net".to_string(),
            None,
        );

        assert!(connected.telemetry.begin(&request("/"), &unknown).is_none());
    }

    #[test]
    fn overall_mode_counts_without_queueing_anything() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        let _ = probe.finish(ok(""), None);

        assert!(requests(&mut connected).is_empty());
        let counts = counted(&connected.telemetry);
        assert_eq!((counts.total_requests, counts.pass_count), (1, 1));
    }

    #[test]
    fn full_mode_captures_the_request_without_its_query_string() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);
        let probe = connected
            .telemetry
            .begin(&request("/login?token=secret"), &ctx)
            .expect("probe");

        let drop = WafVerdict::Drop {
            status: StatusCode::FORBIDDEN,
        };
        let _ = probe.finish(ok(""), Some(WafDecision::new("ip-blacklist", drop)));

        let events = requests(&mut connected);
        let detail = &events[0].detail;
        assert_eq!(events[0].action, WafAction::Drop);
        assert_eq!(detail.method, "POST");
        assert_eq!(detail.url_path, "/login");
        assert_eq!(detail.user_agent.as_deref(), Some("agent/1.0"));
        assert_eq!(detail.matched_rule_id.as_deref(), Some("ip-blacklist"));
    }

    #[test]
    fn a_counted_request_is_logged_only_once_it_is_described() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);

        let only_counted = connected.telemetry.begin_counting(&ctx).expect("probe");
        let _ = only_counted.finish(ok(""), None);
        let mut described = connected.telemetry.begin_counting(&ctx).expect("probe");
        described.describe(&request("/later"), &ctx);
        let _ = described.finish(ok(""), None);

        let events = requests(&mut connected);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].detail.url_path, "/later");
        assert_eq!(counted(&connected.telemetry).total_requests, 2);
    }

    #[test]
    fn requests_count_by_how_their_connection_was_secured() {
        use crate::metrics::KeyExchange;
        use crate::server::metadata::ConnectionMetadata;
        use crate::tls::TlsProtocolVersion;
        let connected = connected_telemetry(8);
        let peer = "198.51.100.1:1000".parse().expect("peer");
        let local = "127.0.0.1:443".parse().expect("local");
        let tls = |key_exchange| {
            ConnectionMetadata::tls(peer, local, TlsProtocolVersion::Tls13, None, None, None)
                .with_key_exchange(key_exchange)
        };
        let quic = ConnectionMetadata::quic(peer, local, None, None, None)
            .with_key_exchange(Some(KeyExchange::X25519MlKem768));
        for connection in [
            ConnectionMetadata::plaintext(peer, local),
            tls(Some(KeyExchange::X25519)),
            tls(None),
            tls(Some(KeyExchange::X25519MlKem768)),
            quic,
        ] {
            let ctx = super::super::test_support::context_over(connection, TelemetryMode::Overall);
            let probe = connected.telemetry.begin_counting(&ctx).expect("probe");
            let _ = probe.finish(ok(""), None);
        }

        let counters = counted(&connected.telemetry);
        assert_eq!(counters.total_requests, 5);
        assert_eq!(counters.tls_requests, 4);
        assert_eq!(counters.pq_requests, 2);
    }

    #[test]
    fn describing_adds_nothing_outside_full_mode() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);

        let mut probe = connected.telemetry.begin_counting(&ctx).expect("probe");
        probe.describe(&request("/"), &ctx);
        let _ = probe.finish(ok(""), None);

        assert!(requests(&mut connected).is_empty());
        assert_eq!(counted(&connected.telemetry).total_requests, 1);
    }

    #[test]
    fn oversized_request_fields_are_cut_before_they_are_queued() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);
        let req = Request::builder()
            .method(Method::from_bytes("M".repeat(4096).as_bytes()).expect("method"))
            .uri(format!("/{}", "a".repeat(32 * 1024)))
            .header(USER_AGENT, "u".repeat(64 * 1024))
            .body(empty_response_body())
            .expect("request");

        let probe = connected.telemetry.begin(&req, &ctx).expect("probe");
        let _ = probe.finish(ok(""), None);

        let events = requests(&mut connected);
        let detail = &events[0].detail;
        assert_eq!(detail.method.as_str(), "M".repeat(MAX_METHOD_BYTES));
        assert_eq!(detail.url_path.len(), MAX_URL_PATH_BYTES);
        assert_eq!(
            detail.user_agent.as_ref().map(String::len),
            Some(MAX_USER_AGENT_BYTES)
        );
    }

    #[test]
    fn a_request_without_a_user_agent_records_none() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);
        let req = Request::new(empty_response_body());

        let _ = connected
            .telemetry
            .begin(&req, &ctx)
            .expect("probe")
            .finish(ok(""), None);

        let events = requests(&mut connected);
        assert_eq!(events[0].detail.user_agent, None);
    }

    #[test]
    fn a_whitelist_bypass_counts_as_pass_and_keeps_its_rule() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        let bypass = WafDecision::new("ip-whitelist", WafVerdict::Bypass);
        let _ = probe.finish(ok(""), Some(bypass));

        let events = requests(&mut connected);
        assert_eq!(events[0].action, WafAction::Pass);
        assert_eq!(
            events[0].detail.matched_rule_id.as_deref(),
            Some("ip-whitelist")
        );
    }

    #[test]
    fn a_client_that_leaves_mid_request_is_still_counted() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);

        drop(
            connected
                .telemetry
                .begin(&request("/"), &ctx)
                .expect("probe"),
        );

        let events = requests(&mut connected);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].status, CLIENT_CLOSED_STATUS);
        assert_eq!(events[0].action, WafAction::Pass);
    }

    #[test]
    fn a_finished_probe_records_exactly_once() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Full);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        drop(probe.finish(Response::new(empty_response_body()), None));

        assert_eq!(requests(&mut connected).len(), 1);
        assert_eq!(counted(&connected.telemetry).total_requests, 1);
    }

    #[tokio::test]
    async fn a_full_channel_loses_the_log_row_but_never_the_count() {
        let mut connected = connected_telemetry(1);
        let ctx = context_for(TelemetryMode::Full);

        for _ in 0..3 {
            let probe = connected
                .telemetry
                .begin(&request("/"), &ctx)
                .expect("probe");
            let _ = probe.finish(Response::new(empty_response_body()), None);
        }

        assert_eq!(requests(&mut connected).len(), 1);
        assert_eq!(connected.telemetry.lost_events(), 2);
        assert_eq!(counted(&connected.telemetry).total_requests, 3);
    }

    #[tokio::test]
    async fn response_bytes_are_counted_as_they_are_sent() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        let response = probe.finish(ok("twelve bytes"), None);
        assert_eq!(metered_bytes(&mut connected), 0, "nothing sent yet");

        drain(response.into_body()).await;
        assert_eq!(metered_bytes(&mut connected), 12);
    }

    #[tokio::test]
    async fn an_aborted_transfer_counts_as_far_as_it_got() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");
        let body = body_of(vec![
            Frame::data(Bytes::from_static(b"sent")),
            Frame::data(Bytes::from_static(b"never read")),
        ]);

        let mut body = probe.finish(Response::new(body), None).into_body();
        let first = body.frame().await.expect("frame").expect("data");
        assert_eq!(first.data_ref().map(Bytes::len), Some(4));
        drop(body);

        assert_eq!(metered_bytes(&mut connected), 4);
    }

    #[tokio::test]
    async fn trailers_are_not_counted_as_data() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");
        let body = body_of(vec![
            Frame::data(Bytes::from_static(b"abc")),
            Frame::trailers(HeaderMap::new()),
        ]);

        drain(probe.finish(Response::new(body), None).into_body()).await;

        assert_eq!(metered_bytes(&mut connected), 3);
    }

    #[tokio::test]
    async fn long_transfers_report_before_they_end() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");
        let chunk = Bytes::from(vec![0u8; BYTES_REPORT_THRESHOLD as usize]);
        let body = body_of(vec![
            Frame::data(chunk),
            Frame::data(Bytes::from_static(b"x")),
        ]);

        let mut body = probe.finish(Response::new(body), None).into_body();
        let _ = body.frame().await.expect("frame").expect("data");

        assert_eq!(metered_bytes(&mut connected), BYTES_REPORT_THRESHOLD);
        let _ = body.frame().await.expect("frame").expect("data");
        drop(body);
        assert_eq!(metered_bytes(&mut connected), 1);
    }

    #[test]
    fn metering_keeps_the_framing_that_hyper_reads_from_the_body() {
        let connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        let response = probe.finish(ok("12345"), None);

        assert_eq!(response.body().size_hint().exact(), Some(5));
        assert!(!response.body().is_end_stream());
    }

    #[tokio::test]
    async fn request_bodies_are_metered_without_changing_their_content() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let req = Request::new(full_response_body("upload"));
        let probe = connected.telemetry.begin(&req, &ctx).expect("probe");

        let (_, body) = probe.meter_request(req).into_parts();
        let bytes = body.collect().await.expect("collect").to_bytes();

        assert_eq!(bytes, "upload");
        assert_eq!(metered_bytes(&mut connected), 6);
    }

    #[test]
    fn websocket_upgrades_carry_a_meter_for_the_tunnel() {
        let connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let req = Request::builder()
            .uri("/ws")
            .header(http::header::CONNECTION, "Upgrade")
            .header(http::header::UPGRADE, "websocket")
            .body(empty_response_body())
            .expect("request");
        let probe = connected.telemetry.begin(&req, &ctx).expect("probe");

        let metered = probe.meter_request(req);

        assert!(metered.extensions().get::<ByteMeter>().is_some());
    }

    #[test]
    fn cloning_a_meter_does_not_count_pending_bytes_twice() {
        let mut connected = connected_telemetry(8);
        let ctx = context_for(TelemetryMode::Overall);
        let probe = connected
            .telemetry
            .begin(&request("/"), &ctx)
            .expect("probe");

        let mut meter = probe.meter();
        meter.add(10);
        let mut clone = meter.clone();
        clone.add(5);
        drop(meter);
        drop(clone);

        assert_eq!(metered_bytes(&mut connected), 15);
    }
}
