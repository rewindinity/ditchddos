//! A domain's waiting room: up to `max_active` visitors are inside at once, and the rest wait their
//! turn on a page that asks again every `refresh_secs`. Places are handed out in the order visitors
//! arrived, by a ticket each one holds in a signed cookie. Each node counts its own visitors, so a
//! cluster lets in up to `max_active` per node.

use crate::config::{DomainConfig, WaitingRoomConfig};
use crate::i18n::Locale;
use crate::server::handler::{ReqBody, RespBody, full_response_body};
use crate::server::metadata::RequestContext;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dashmap::DashMap;
use http::header::{
    ACCEPT, ACCEPT_LANGUAGE, CACHE_CONTROL, CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue,
    RETRY_AFTER, SET_COOKIE,
};
use http::{Request, Response, StatusCode};
use ring::hmac;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const COOKIE_NAME: &str = "__ditch_room";
/// A ticket outlives a long wait, but not a day.
const TICKET_SECS: u64 = 6 * 3600;
const PRUNE_EVERY_MS: u64 = 1000;
/// Past this, admitted visitors whose node restarted are let in without being counted again.
const MAX_TRACKED: usize = 1 << 18;
/// One client, as [`crate::net::client_bucket`] counts them, may always hold a place in this many
/// of the room, and more only while over half of the room is free. Without a bound, a client that
/// sends no cookie takes a new place with every request; the bound is this wide because many
/// visitors of a mobile carrier or an office share one address.
const CLIENT_SHARE: u32 = 4;
/// How many tickets one client may hold in line, whatever the size of the room.
const MIN_CLIENT_TICKETS: usize = 32;

static ROOMS: LazyLock<DashMap<String, Arc<Room>>> = LazyLock::new(DashMap::new);

#[derive(Debug)]
struct Visitor {
    /// In milliseconds.
    last_seen: u64,
    /// Whose share the place counts towards, even after the visitor moves to another address.
    client: IpAddr,
}

#[derive(Debug, Default)]
struct Client {
    inside: u32,
    /// Tickets whose turn has not come yet.
    tickets: Vec<u64>,
}

/// Kept across configuration reloads, which must not empty the room or reshuffle the queue.
#[derive(Default)]
struct Room {
    active: DashMap<u64, Visitor, foldhash::fast::RandomState>,
    clients: DashMap<IpAddr, Client>,
    /// Tickets that have been let in, until their cookie expires (in seconds). A ticket admits
    /// once: replayed, or handed to others, it would take a new place every time.
    consumed: DashMap<u64, u64>,
    counted: AtomicUsize,
    /// The ticket the next new visitor gets; tickets start at 1.
    next_ticket: AtomicU64,
    /// Every ticket up to this one has had its turn.
    admitted_upto: AtomicU64,
    last_admit_ms: AtomicU64,
    last_prune_ms: AtomicU64,
    /// Since when a place has stood free, or `0`.
    free_since_ms: AtomicU64,
    /// The lowest ticket that asked in the current window of two refreshes, and in the one before,
    /// which tells live tickets from abandoned ones.
    window_min: AtomicU64,
    previous_min: AtomicU64,
    window_started_ms: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pass {
    Inside { id: u64, expires: u64 },
    Ticket { ticket: u64, expires: u64 },
}

#[derive(Debug, PartialEq, Eq)]
enum Decision {
    /// `cookie` is a fresh or renewed pass to set.
    Enter { cookie: Option<Pass> },
    Wait {
        ticket: u64,
        ahead: u64,
        cookie: Option<Pass>,
    },
}

pub(crate) enum Outcome {
    Enter(Option<HeaderValue>),
    Wait(Response<RespBody>),
}

/// Visitors with an earlier ticket who are not in yet; a ticket within reach of the free places has
/// none.
fn ahead(ticket: u64, upto: u64, free: u64) -> u64 {
    ticket
        .saturating_sub(upto.saturating_add(free))
        .saturating_sub(1)
}

impl Room {
    fn new() -> Self {
        Self {
            next_ticket: AtomicU64::new(1),
            window_min: AtomicU64::new(u64::MAX),
            previous_min: AtomicU64::new(u64::MAX),
            ..Self::default()
        }
    }

    fn roll(&self, now_ms: u64, quiet_ms: u64) {
        let started = self.window_started_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(started) > quiet_ms
            && self
                .window_started_ms
                .compare_exchange(started, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let lowest = self.window_min.swap(u64::MAX, Ordering::AcqRel);
            self.previous_min.store(lowest, Ordering::Release);
        }
    }

    fn get(domain: &str) -> Arc<Self> {
        if let Some(room) = ROOMS.get(domain) {
            return Arc::clone(&room);
        }
        Arc::clone(
            &ROOMS
                .entry(domain.to_string())
                .or_insert_with(|| Arc::new(Self::new())),
        )
    }

    fn inside(&self, now_ms: u64, settings: &WaitingRoomConfig) -> usize {
        let last = self.last_prune_ms.load(Ordering::Acquire);
        if now_ms.saturating_sub(last) >= PRUNE_EVERY_MS
            && self
                .last_prune_ms
                .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
        {
            let since = now_ms.saturating_sub(settings.session_secs.saturating_mul(1000));
            self.active.retain(|_, visitor| {
                let stays = visitor.last_seen >= since;
                if !stays && let Some(mut client) = self.clients.get_mut(&visitor.client) {
                    client.inside = client.inside.saturating_sub(1);
                }
                stays
            });
            let upto = self.admitted_upto.load(Ordering::Acquire);
            self.clients.retain(|_, client| {
                client.tickets.retain(|ticket| *ticket > upto);
                client.inside > 0 || !client.tickets.is_empty()
            });
            let now = now_ms / 1000;
            self.consumed.retain(|_, expires| *expires > now);
            self.counted.store(self.active.len(), Ordering::Release);
        }
        self.counted.load(Ordering::Acquire)
    }

    fn admit(&self, id: u64, client: IpAddr, now_ms: u64) {
        if let Some(mut visitor) = self.active.get_mut(&id) {
            visitor.last_seen = now_ms;
            return;
        }
        // Not `active.len()`, which locks every shard in turn, for each request of a visitor.
        let visitor = Visitor {
            last_seen: now_ms,
            client,
        };
        if self.counted.load(Ordering::Acquire) < MAX_TRACKED
            && self.active.insert(id, visitor).is_none()
        {
            self.counted.fetch_add(1, Ordering::AcqRel);
            self.clients.entry(client).or_default().inside += 1;
        }
        self.last_admit_ms.store(now_ms, Ordering::Release);
    }

    fn may_take_place(&self, client: IpAddr, free: u64, settings: &WaitingRoomConfig) -> bool {
        free > u64::from(settings.max_active / 2)
            || self
                .clients
                .get(&client)
                .is_none_or(|client| client.inside < settings.max_active.div_ceil(CLIENT_SHARE))
    }

    /// A new place in line, or `None` when the client holds as many as it may.
    fn issue_ticket(&self, client: IpAddr, settings: &WaitingRoomConfig) -> Option<u64> {
        if self.clients.len() >= MAX_TRACKED && !self.clients.contains_key(&client) {
            return Some(self.next_ticket.fetch_add(1, Ordering::AcqRel));
        }
        let most = (settings.max_active.div_ceil(CLIENT_SHARE) as usize).max(MIN_CLIENT_TICKETS);
        let mut client = self.clients.entry(client).or_default();
        if client.tickets.len() >= most {
            let upto = self.admitted_upto.load(Ordering::Acquire);
            client.tickets.retain(|ticket| *ticket > upto);
            if client.tickets.len() >= most {
                return None;
            }
        }
        let ticket = self.next_ticket.fetch_add(1, Ordering::AcqRel);
        client.tickets.push(ticket);
        Some(ticket)
    }

    /// Tickets whose holders stopped asking would hold the line forever. Every live holder asks
    /// at least once in two refreshes, so once a place has stood free that long without anyone
    /// taking it, every ticket below the lowest one that asked in the last window is skipped.
    fn skip_abandoned(&self, now_ms: u64, free: u64, quiet_ms: u64) {
        if free == 0 {
            self.free_since_ms.store(0, Ordering::Release);
            return;
        }
        let since = self.free_since_ms.load(Ordering::Acquire);
        if since == 0 {
            let _ =
                self.free_since_ms
                    .compare_exchange(0, now_ms, Ordering::AcqRel, Ordering::Acquire);
            return;
        }
        if now_ms.saturating_sub(since) <= quiet_ms
            || now_ms.saturating_sub(self.last_admit_ms.load(Ordering::Acquire)) <= quiet_ms
        {
            return;
        }
        let issued = self.next_ticket.load(Ordering::Acquire).saturating_sub(1);
        let lowest = self.previous_min.load(Ordering::Acquire);
        let skipped = if lowest == u64::MAX {
            issued
        } else {
            lowest.saturating_sub(1)
        };
        if skipped > self.admitted_upto.fetch_max(skipped, Ordering::AcqRel) {
            self.free_since_ms.store(now_ms, Ordering::Release);
        }
    }

    /// Marks a ticket as let in; false when it was already, as by a replay racing this one. Past
    /// the cap the ticket is let in unmarked, as the room cannot hold more.
    fn consume(&self, ticket: u64, expires: u64) -> bool {
        if self.consumed.len() >= MAX_TRACKED {
            return true;
        }
        self.consumed.insert(ticket, expires).is_none()
    }

    fn decide(
        &self,
        pass: Option<Pass>,
        client: IpAddr,
        now_ms: u64,
        settings: &WaitingRoomConfig,
        new_id: impl FnOnce() -> u64,
    ) -> Decision {
        let now = now_ms / 1000;
        let session = settings.session_secs.max(1);
        let enter = |id: u64| Pass::Inside {
            id,
            expires: now + session,
        };
        if let Some(Pass::Inside { id, expires }) = pass
            && expires > now
        {
            self.admit(id, client, now_ms);
            // Renewed once a quarter of the session has passed, not on every request.
            let renew = expires.saturating_sub(now) < session - session / 4;
            return Decision::Enter {
                cookie: renew.then(|| enter(id)),
            };
        }

        let quiet_ms = u64::from(settings.refresh_secs.max(1)) * 2000;
        self.roll(now_ms, quiet_ms);
        let inside = self.inside(now_ms, settings) as u64;
        let free = u64::from(settings.max_active).saturating_sub(inside);
        self.skip_abandoned(now_ms, free, quiet_ms);
        let upto = self.admitted_upto.load(Ordering::Acquire);
        let issued = self.next_ticket.load(Ordering::Acquire).saturating_sub(1);

        let held = match pass {
            Some(Pass::Ticket { ticket, expires })
                if expires > now && ticket <= issued && !self.consumed.contains_key(&ticket) =>
            {
                Some((ticket, expires))
            }
            _ => None,
        };
        let may_enter = free > 0 && self.may_take_place(client, free, settings);
        // The turn of a client past its share goes to the next in line, who would otherwise wait
        // behind it beside free places. The ticket stays good for when the client has room again.
        let queue = |ticket: u64| {
            if may_enter || free == 0 {
                self.window_min.fetch_min(ticket, Ordering::AcqRel);
            } else if ticket <= upto.saturating_add(free) {
                self.admitted_upto.fetch_max(ticket, Ordering::AcqRel);
            }
        };
        if let Some((ticket, _)) = held {
            queue(ticket);
        }
        match held {
            Some((ticket, expires))
                if ticket <= upto.saturating_add(free)
                    && may_enter
                    && self.consume(ticket, expires) =>
            {
                self.admitted_upto.fetch_max(ticket, Ordering::AcqRel);
                let id = new_id();
                self.admit(id, client, now_ms);
                Decision::Enter {
                    cookie: Some(enter(id)),
                }
            }
            Some((ticket, _)) => Decision::Wait {
                ticket,
                ahead: ahead(ticket, upto, free),
                cookie: None,
            },
            // Nobody in line and a place free: straight in.
            None if may_enter && issued <= upto => {
                let id = new_id();
                self.admit(id, client, now_ms);
                Decision::Enter {
                    cookie: Some(enter(id)),
                }
            }
            None => {
                let Some(ticket) = self.issue_ticket(client, settings) else {
                    return Decision::Wait {
                        ticket: issued + 1,
                        ahead: ahead(issued + 1, upto, free),
                        cookie: None,
                    };
                };
                queue(ticket);
                Decision::Wait {
                    ticket,
                    ahead: ahead(ticket, upto, free),
                    cookie: Some(Pass::Ticket {
                        ticket,
                        expires: now + TICKET_SECS,
                    }),
                }
            }
        }
    }
}

struct Signer {
    key: hmac::Key,
}

impl Signer {
    /// `network` is the client's network as [`client_network`] gives it, so a pass works only near
    /// where it was handed out and cannot be shared with a fleet of clients elsewhere.
    fn new(secret: &str, domain: &str, network: &[u8]) -> Self {
        let mut material = Vec::with_capacity(secret.len() + domain.len() + network.len() + 26);
        material.extend_from_slice(b"ditchddos waiting room\0");
        material.extend_from_slice(secret.as_bytes());
        material.push(0);
        material.extend_from_slice(domain.as_bytes());
        material.push(0);
        material.extend_from_slice(network);
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, &material),
        }
    }

    fn fields(pass: Pass) -> (char, u64, u64) {
        match pass {
            Pass::Inside { id, expires } => ('a', id, expires),
            Pass::Ticket { ticket, expires } => ('q', ticket, expires),
        }
    }

    fn write(&self, pass: Pass) -> String {
        let (kind, number, expires) = Self::fields(pass);
        let body = format!("{kind}.{number}.{expires}");
        let tag = hmac::sign(&self.key, body.as_bytes());
        format!("{body}.{}", URL_SAFE_NO_PAD.encode(&tag.as_ref()[..16]))
    }

    fn read(&self, value: &str) -> Option<Pass> {
        let (body, mac) = value.rsplit_once('.')?;
        let mac = URL_SAFE_NO_PAD.decode(mac).ok()?;
        let tag = hmac::sign(&self.key, body.as_bytes());
        // Compared without stopping at the first difference, so timing says nothing of the tag.
        let differs = tag.as_ref()[..16]
            .iter()
            .zip(&mac)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        if mac.len() != 16 || differs != 0 {
            return None;
        }
        let mut parts = body.split('.');
        let kind = parts.next()?;
        let number = parts.next()?.parse().ok()?;
        let expires = parts.next()?.parse().ok()?;
        match kind {
            "a" => Some(Pass::Inside {
                id: number,
                expires,
            }),
            "q" => Some(Pass::Ticket {
                ticket: number,
                expires,
            }),
            _ => None,
        }
    }
}

fn cookie_value<'h>(headers: &'h HeaderMap, name: &str) -> Option<&'h str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
}

fn set_cookie(signer: &Signer, pass: Pass, secure: bool) -> Option<HeaderValue> {
    let (_, _, expires) = Signer::fields(pass);
    let max_age = expires.saturating_sub(unix_now_ms() / 1000);
    let secure = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}",
        signer.write(pass)
    ))
    .ok()
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}

/// A /16 for IPv4 and a /32 for IPv6: wide enough that a phone moving between addresses of its
/// carrier keeps its place, narrow enough that a pass does not travel across networks.
fn client_network(ip: IpAddr) -> Vec<u8> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.octets()[..2].to_vec(),
        IpAddr::V6(v6) => {
            let mut network = vec![6];
            network.extend_from_slice(&v6.octets()[..4]);
            network
        }
    }
}

fn random_id() -> u64 {
    let mut bytes = [0u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).is_err() {
        return unix_now_ms() ^ 0x9E37_79B9_7F4A_7C15;
    }
    u64::from_le_bytes(bytes)
}

/// Signs passes while `server_secret_key` is one an attacker could know. They end with the process.
static OWN_SECRET: LazyLock<String> = LazyLock::new(|| {
    tracing::warn!(
        "`server_secret_key` is weak, so waiting room passes are signed with a key of this process"
    );
    (0..4).map(|_| format!("{:016x}", random_id())).collect()
});

/// Whether this request must pass through the room at all.
#[must_use]
pub fn applies(domain: &DomainConfig, uri: &http::Uri) -> bool {
    let room = &domain.waiting_room;
    if !room.enabled {
        return false;
    }
    // As the backend resolves it, so `/exempt/../checkout` is not exempt.
    let path = crate::waf::normalized_path(uri);
    !room.exempt_paths.iter().any(|prefix| {
        let prefix = prefix.trim().trim_end_matches('/');
        !prefix.is_empty()
            && path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

pub fn validate_waiting_room(room: &WaitingRoomConfig, domain: &str) -> Result<(), String> {
    if !room.enabled {
        return Ok(());
    }
    if room.max_active == 0 {
        return Err(format!(
            "{domain}: waiting_room.max_active must be at least 1"
        ));
    }
    if !(10..=86_400).contains(&room.session_secs) {
        return Err(format!(
            "{domain}: waiting_room.session_secs must be between 10 and 86400"
        ));
    }
    if !(5..=300).contains(&room.refresh_secs) {
        return Err(format!(
            "{domain}: waiting_room.refresh_secs must be between 5 and 300"
        ));
    }
    if let Some(path) = room.exempt_paths.iter().find(|path| !path.starts_with('/')) {
        return Err(format!(
            "{domain}: waiting_room.exempt_paths entry `{path}` must start with `/`"
        ));
    }
    Ok(())
}

pub(crate) fn check(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    domain: &DomainConfig,
) -> Outcome {
    let settings = &domain.waiting_room;
    let config = ctx.config();
    let secret = if config.has_strong_server_secret() {
        &config.server_secret_key
    } else {
        &*OWN_SECRET
    };
    let signer = Signer::new(secret, &domain.domain, &client_network(ctx.client_ip()));
    let pass = cookie_value(req.headers(), COOKIE_NAME).and_then(|value| signer.read(value));
    let room = Room::get(&domain.domain);
    let secure = ctx.connection().is_encrypted();
    match room.decide(
        pass,
        crate::net::client_bucket(ctx.client_ip()),
        unix_now_ms(),
        settings,
        random_id,
    ) {
        Decision::Enter { cookie } => {
            Outcome::Enter(cookie.and_then(|pass| set_cookie(&signer, pass, secure)))
        }
        Decision::Wait {
            ticket,
            ahead,
            cookie,
        } => {
            let mut resp = waiting_response(req, ctx, settings, ahead);
            if let Some(value) = cookie.and_then(|pass| set_cookie(&signer, pass, secure)) {
                resp.headers_mut().append(SET_COOKIE, value);
            }
            tracing::trace!(domain = %domain.domain, ticket, ahead, "Visitor waits");
            Outcome::Wait(resp)
        }
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn waiting_response(
    req: &Request<ReqBody>,
    ctx: &RequestContext,
    settings: &WaitingRoomConfig,
    ahead: u64,
) -> Response<RespBody> {
    let refresh = settings.refresh_secs.max(1);
    let wants_page = req
        .headers()
        .get(ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    let l = crate::i18n::domain_page_locale(
        ctx.config(),
        ctx.domain(),
        req.headers().get(ACCEPT_LANGUAGE),
    );
    let (content_type, body) = if wants_page {
        ("text/html; charset=utf-8", page(l, refresh, ahead))
    } else {
        (
            "text/plain; charset=utf-8",
            format!(
                "{}\n",
                l.trf(
                    "The site is busy. Try again in {seconds} seconds.",
                    &[("seconds", &refresh)]
                )
            ),
        )
    };
    let mut resp = Response::new(full_response_body(body));
    *resp.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    let headers = resp.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(RETRY_AFTER, HeaderValue::from(refresh));
    crate::waf::without_body_for_head(resp, req)
}

fn page(l: &Locale, refresh: u32, ahead: u64) -> String {
    let title = escape(l.tr("You are in line"));
    let lead = escape(l.tr(
        "The site has more visitors than it can serve right now, so you wait your turn here. This page checks again by itself; keep it open.",
    ));
    let position = escape(&l.trn(
        ahead,
        "About {n} visitor is ahead of you.",
        "About {n} visitors are ahead of you.",
        &[("n", &crate::i18n::grouped(ahead))],
    ));
    let next = escape(&l.trf("Next check in {seconds} seconds.", &[("seconds", &refresh)]));
    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"refresh\" content=\"{refresh}\">\n<meta name=\"robots\" content=\"noindex\">\n\
         <title>{title}</title>\n<style>\nbody{{margin:0;min-height:100vh;display:grid;place-items:center;\
         font:16px/1.5 system-ui,sans-serif;background:#f6f7f9;color:#1d2330}}\n\
         main{{max-width:30rem;padding:2rem;text-align:center}}\nh1{{font-size:1.5rem;margin:0 0 .75rem}}\n\
         .position{{font-size:1.125rem;font-weight:600;margin:1.25rem 0 .25rem}}\n.hint{{color:#5b6475;font-size:.875rem}}\n\
         @media (prefers-color-scheme:dark){{body{{background:#14171c;color:#e6e8ec}}.hint{{color:#9aa3b2}}}}\n\
         </style>\n</head>\n<body>\n<main>\n<h1>{title}</h1>\n<p>{lead}</p>\n\
         <p class=\"position\">{position}</p>\n<p class=\"hint\">{next}</p>\n</main>\n</body>\n</html>\n",
        lang = l.code(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(max_active: u32) -> WaitingRoomConfig {
        WaitingRoomConfig {
            enabled: true,
            max_active,
            session_secs: 60,
            refresh_secs: 10,
            exempt_paths: Vec::new(),
        }
    }

    /// A client nobody else is.
    fn any() -> IpAddr {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
        std::net::Ipv4Addr::from(0x0a00_0000 | NEXT.fetch_add(1, Ordering::Relaxed)).into()
    }

    fn fresh() -> Room {
        Room::new()
    }

    fn cookie(decision: &Decision) -> Option<Pass> {
        match decision {
            Decision::Enter { cookie } | Decision::Wait { cookie, .. } => *cookie,
        }
    }

    #[test]
    fn visitors_enter_until_the_room_is_full_then_wait_in_order() {
        let room = fresh();
        let limits = settings(2);
        let mut ids = 0;
        let mut id = || {
            ids += 1;
            ids
        };
        let t = 1_000_000;
        let first = room.decide(None, any(), t, &limits, &mut id);
        assert!(matches!(first, Decision::Enter { cookie: Some(_) }));
        assert!(matches!(
            room.decide(None, any(), t, &limits, &mut id),
            Decision::Enter { .. }
        ));

        let third = room.decide(None, any(), t, &limits, &mut id);
        assert!(
            matches!(
                third,
                Decision::Wait {
                    ticket: 1,
                    ahead: 0,
                    ..
                }
            ),
            "{third:?}"
        );
        let fourth = room.decide(None, any(), t, &limits, &mut id);
        assert!(matches!(
            fourth,
            Decision::Wait {
                ticket: 2,
                ahead: 1,
                ..
            }
        ));

        // Someone inside keeps their place while they keep coming back.
        let inside = cookie(&first);
        assert!(matches!(
            room.decide(inside, any(), t + 5_000, &limits, &mut id),
            Decision::Enter { .. }
        ));

        // Once both inside have gone quiet for a session, the two in line get their places.
        let later = t + 66_000 + PRUNE_EVERY_MS;
        let second_in_line = room.decide(cookie(&fourth), any(), later, &limits, &mut id);
        assert!(
            matches!(second_in_line, Decision::Enter { .. }),
            "{second_in_line:?}"
        );
        let first_in_line = room.decide(cookie(&third), any(), later, &limits, &mut id);
        assert!(matches!(first_in_line, Decision::Enter { .. }));
        let newcomer = room.decide(None, any(), later, &limits, id);
        assert!(
            matches!(newcomer, Decision::Wait { ticket: 3, .. }),
            "{newcomer:?}"
        );
    }

    #[test]
    fn a_newcomer_does_not_jump_the_line() {
        let room = fresh();
        let limits = settings(1);
        let id = || 7;
        let t = 5_000_000;
        room.decide(None, any(), t, &limits, id);
        let waiting = room.decide(None, any(), t, &limits, id);
        assert!(matches!(waiting, Decision::Wait { ticket: 1, .. }));
        // The place frees up; a newcomer still queues behind ticket 1, who is let in when it asks.
        let later = t + 61_000 + PRUNE_EVERY_MS;
        let newcomer = room.decide(None, any(), later, &limits, id);
        assert!(
            matches!(newcomer, Decision::Wait { ticket: 2, .. }),
            "{newcomer:?}"
        );
        assert!(matches!(
            room.decide(cookie(&waiting), any(), later, &limits, id),
            Decision::Enter { .. }
        ));
    }

    #[test]
    fn abandoned_tickets_stop_holding_the_line() {
        let room = fresh();
        let limits = settings(1);
        let id = || 9;
        let t = 9_000_000;
        room.decide(None, any(), t, &limits, id);
        for _ in 0..5 {
            room.decide(None, any(), t, &limits, id);
        }
        // Everyone in line went away; after two quiet refreshes a newcomer gets the free place.
        let later = t + 61_000 + PRUNE_EVERY_MS;
        let late = room.decide(None, any(), later, &limits, id);
        assert!(matches!(late, Decision::Wait { .. }));
        let much_later = later + 21_000;
        let ticket = cookie(&late);
        assert!(matches!(
            room.decide(ticket, any(), much_later, &limits, id),
            Decision::Enter { .. }
        ));
    }

    #[test]
    fn visitors_inside_do_not_keep_abandoned_tickets_in_line() {
        let room = fresh();
        let limits = settings(2);
        let mut ids = 0;
        let mut id = || {
            ids += 1;
            ids
        };
        let t = 9_000_000;
        let mut staying = cookie(&room.decide(None, any(), t, &limits, &mut id));
        room.decide(None, any(), t, &limits, &mut id);
        for _ in 0..5 {
            room.decide(None, any(), t, &limits, &mut id);
        }
        let waiting = cookie(&room.decide(None, any(), t, &limits, &mut id));
        // One visitor browses on, the other is gone, and only the last ticket still asks.
        let mut entered = false;
        for step in 1..40 {
            let now = t + step * 5_000;
            if let Some(renewed) = cookie(&room.decide(staying, any(), now, &limits, &mut id)) {
                staying = Some(renewed);
            }
            entered |= matches!(
                room.decide(waiting, any(), now, &limits, &mut id),
                Decision::Enter { .. }
            );
        }
        assert!(entered);
    }

    #[test]
    fn one_network_cannot_keep_everyone_else_out() {
        let room = fresh();
        let limits = settings(10);
        let mut ids = 0;
        let mut id = || {
            ids += 1;
            ids
        };
        let t = 1_000_000;
        let greedy = any();
        let mut tickets = Vec::new();
        for _ in 0..200 {
            if let Decision::Wait { cookie, .. } = room.decide(None, greedy, t, &limits, &mut id) {
                tickets.extend(cookie);
            }
        }
        let inside = room.counted.load(Ordering::Acquire);
        assert_eq!(
            inside, 5,
            "half of an empty room, for many visitors at one address"
        );
        for _ in 0..2 {
            let other = room.decide(None, any(), t, &limits, &mut id);
            assert!(matches!(other, Decision::Enter { .. }), "{other:?}");
        }

        // Its tickets neither take the rest nor hold up the visitors behind them.
        for ticket in &tickets {
            let held = room.decide(Some(*ticket), greedy, t + 1, &limits, &mut id);
            assert!(matches!(held, Decision::Wait { .. }), "{held:?}");
        }
        for _ in 0..3 {
            let other = room.decide(None, any(), t + 1, &limits, &mut id);
            assert!(matches!(other, Decision::Enter { .. }), "{other:?}");
        }
        assert!(matches!(
            room.decide(None, any(), t + 1, &limits, &mut id),
            Decision::Wait { .. }
        ));

        // Once its visitors gave up their places, a ticket whose turn it passed on lets one in.
        let later = t + 61_000 + PRUNE_EVERY_MS;
        assert!(matches!(
            room.decide(Some(tickets[0]), greedy, later, &limits, &mut id),
            Decision::Enter { .. }
        ));
    }

    #[test]
    fn a_client_holds_a_bounded_part_of_the_line() {
        let room = fresh();
        let limits = settings(1);
        let t = 1_000_000;
        room.decide(None, any(), t, &limits, || 1);
        let greedy = any();
        for _ in 0..500 {
            room.decide(None, greedy, t, &limits, || 2);
        }
        let last = room.decide(None, greedy, t, &limits, || 2);
        assert!(
            matches!(last, Decision::Wait { cookie: None, .. }),
            "{last:?}"
        );
        let other = room.decide(None, any(), t, &limits, || 3);
        assert!(
            matches!(
                other,
                Decision::Wait {
                    cookie: Some(_),
                    ahead: 32,
                    ..
                }
            ),
            "{other:?}"
        );
    }

    #[test]
    fn a_ticket_admits_once() {
        let room = fresh();
        let limits = settings(1);
        let mut ids = 0;
        let mut id = || {
            ids += 1;
            ids
        };
        let t = 1_000_000;
        room.decide(None, any(), t, &limits, &mut id);
        let waiting = room.decide(None, any(), t, &limits, &mut id);
        let ticket = cookie(&waiting);
        assert!(matches!(ticket, Some(Pass::Ticket { .. })));

        // The first visitor leaves; the ticket gets its place.
        let later = t + 66_000 + PRUNE_EVERY_MS;
        assert!(matches!(
            room.decide(ticket, any(), later, &limits, &mut id),
            Decision::Enter { cookie: Some(_) }
        ));

        // The same ticket again, by its holder or anyone they gave it to, waits at the back.
        let replay = room.decide(ticket, any(), later + 1, &limits, &mut id);
        assert!(
            matches!(replay, Decision::Wait { ticket: 2, .. }),
            "{replay:?}"
        );
    }

    #[test]
    fn passes_are_signed_per_domain() {
        let net = client_network("198.51.100.7".parse().expect("ip"));
        let signer = Signer::new("secret", "a.example.com", &net);
        let pass = Pass::Ticket {
            ticket: 12,
            expires: 99,
        };
        let written = signer.write(pass);
        assert_eq!(signer.read(&written), Some(pass));
        assert_eq!(
            Signer::new("secret", "b.example.com", &net).read(&written),
            None
        );
        assert_eq!(
            Signer::new("other", "a.example.com", &net).read(&written),
            None
        );
        let near = client_network("198.51.7.1".parse().expect("ip"));
        assert_eq!(
            Signer::new("secret", "a.example.com", &near).read(&written),
            Some(pass)
        );
        let away = client_network("203.0.113.7".parse().expect("ip"));
        assert_eq!(
            Signer::new("secret", "a.example.com", &away).read(&written),
            None
        );
        assert_eq!(signer.read(&written.replacen("12", "1", 1)), None);
        assert_eq!(signer.read("a.1.2"), None);
    }

    #[test]
    fn exempt_paths_skip_the_room() {
        let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
            "domain": "example.com",
            "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" },
            "waiting_room": { "enabled": true, "exempt_paths": ["/api/", "/health"] }
        }))
        .expect("domain");
        let applies =
            |domain: &DomainConfig, path: &str| applies(domain, &path.parse().expect("uri"));
        assert!(applies(&domain, "/"));
        assert!(!applies(&domain, "/api"));
        assert!(!applies(&domain, "/api/orders"));
        assert!(applies(&domain, "/apiary"));
        assert!(!applies(&domain, "/health"));
        assert!(applies(&domain, "/api/../checkout"));
        assert!(applies(&domain, "/api/%2e%2e/checkout"));
        assert!(applies(&domain, "/health/..;/checkout"));
        assert!(!applies(&domain, "/%61pi/orders"));
        domain.waiting_room.enabled = false;
        assert!(!applies(&domain, "/"));
    }

    #[test]
    fn settings_out_of_range_are_refused() {
        let mut room = settings(10);
        assert_eq!(validate_waiting_room(&room, "x"), Ok(()));
        room.refresh_secs = 1;
        assert!(validate_waiting_room(&room, "x").is_err());
        room = settings(0);
        assert!(validate_waiting_room(&room, "x").is_err());
        room = settings(5);
        room.exempt_paths = vec!["api".to_string()];
        assert!(validate_waiting_room(&room, "x").is_err());
    }
}
