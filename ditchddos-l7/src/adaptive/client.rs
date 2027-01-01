//! What each client did within the last minute, and how much of it a person would not do.

use crate::metrics::ClientTable;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use std::hash::BuildHasher as _;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

const MAX_ENTRIES: usize = 1 << 17;
const SWEEP_AT: usize = 1 << 14;
const SWEEP_INTERVAL_SECS: u64 = 5;
const WINDOW_SECS: u64 = 60;
/// How long a client stays suspect after the minute that made it so.
const SUSPECT_SECS: u64 = 120;
/// The most one request adds, so that a long poll or a download page does not use up a budget.
const MAX_CHARGE: Duration = Duration::from_secs(2);
pub(super) const REFUSE_FACTOR: u64 = 4;

/// Of [`Distinct`]'s 256 bits, how many stay clear once about 120 values were seen.
const VARIANTS_CLEAR: u32 = 160;
const VARIANT_POINTS: u64 = 60;
const ONE_PATH_REQUESTS: u32 = 60;
const ONE_PATH_POINTS: u64 = 40;
const AGENTS: u32 = 8;
const AGENTS_PER_STACK: u32 = 4;
const AGENT_POINTS: u64 = 60;
const BARE_PAGES: u32 = 30;
const BARE_PAGE_POINTS: u64 = 40;
const REFUSED: u32 = 30;
const REFUSED_POINTS: u64 = 40;

/// Seeded at random, so nobody can pick values that share a bit.
pub(crate) fn hash(value: &[u8]) -> u64 {
    static SEED: LazyLock<foldhash::quality::RandomState> = LazyLock::new(Default::default);
    SEED.hash_one(value)
}

/// Counts distinct values up to several times its number of bits, by how many bits stay clear.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Distinct([u64; 4]);

impl Distinct {
    pub(crate) fn add(&mut self, hash: u64) {
        self.0[(hash >> 6) as usize % 4] |= 1 << (hash % 64);
    }

    pub(crate) fn clear_bits(&self) -> u32 {
        self.0.iter().map(|word| word.count_zeros()).sum()
    }
}

/// One request as the score sees it, hashed before the client's entry is locked.
pub(crate) struct Trait {
    path: u64,
    query: u64,
    agent: u64,
    stack: Option<u64>,
    page: bool,
}

impl Trait {
    pub(crate) fn new(
        path: &str,
        query: Option<&str>,
        agent: &[u8],
        stack: Option<&str>,
        page: bool,
    ) -> Self {
        Self {
            path: hash(path.as_bytes()),
            query: hash(query.unwrap_or_default().as_bytes()),
            agent: hash(agent),
            stack: stack.map(|stack| hash(stack.as_bytes())),
            page,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Minute {
    started: u64,
    requests: u32,
    pages: u32,
    refused: u32,
    backend_ms: u64,
    /// The path asked for most (Boyer–Moore), with the lead it holds and the requests for it.
    path: u64,
    lead: u32,
    on_path: u32,
    queries: Distinct,
    agents: u64,
    stacks: u64,
    suspect_until: u64,
    costly_until: u64,
}

/// Why a client is held back, worst first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Suspicion {
    None,
    /// Its behaviour adds up to a program's.
    Behaviour,
    /// It used up its share of the backend's time.
    Cost,
    /// It used that share several times over.
    Excess,
}

impl Minute {
    fn roll(&mut self, now: u64) {
        if now.saturating_sub(self.started) >= WINDOW_SECS {
            *self = Self {
                started: now,
                suspect_until: self.suspect_until,
                costly_until: self.costly_until,
                ..Self::default()
            };
        }
    }

    fn record(&mut self, request: &Trait) {
        self.requests = self.requests.saturating_add(1);
        self.pages = self.pages.saturating_add(u32::from(request.page));
        self.agents |= 1 << (request.agent % 64);
        if let Some(stack) = request.stack {
            self.stacks |= 1 << (stack % 64);
        }
        if self.path == request.path && self.requests > 1 {
            self.lead = self.lead.saturating_add(1);
        } else if self.lead == 0 {
            self.path = request.path;
            self.lead = 1;
            self.on_path = 0;
            self.queries = Distinct::default();
        } else {
            self.lead -= 1;
            return;
        }
        self.on_path = self.on_path.saturating_add(1);
        self.queries.add(request.query);
    }

    /// No single habit reaches the default limit of 100: people reload one page, and an office
    /// shares one address. It takes two that do not go together in a person.
    fn score(&self) -> u64 {
        let share = |part: u32, percent: u64| {
            u64::from(part) * 100 >= u64::from(self.requests.max(1)) * percent
        };
        let resources = self.requests.saturating_sub(self.pages);
        let agents = self.agents.count_ones();
        [
            (self.queries.clear_bits() <= VARIANTS_CLEAR, VARIANT_POINTS),
            (
                self.on_path >= ONE_PATH_REQUESTS && share(self.on_path, 95),
                ONE_PATH_POINTS,
            ),
            (
                agents >= AGENTS && agents >= AGENTS_PER_STACK * self.stacks.count_ones().max(1),
                AGENT_POINTS,
            ),
            (
                self.pages >= BARE_PAGES && resources * 10 < self.pages,
                BARE_PAGE_POINTS,
            ),
            (
                self.refused >= REFUSED && share(self.refused, 70),
                REFUSED_POINTS,
            ),
        ]
        .into_iter()
        .filter(|(met, _)| *met)
        .map(|(_, points)| points)
        .sum()
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct ClientLimits {
    pub score: u64,
    pub backend_secs: u64,
}

type Key = (u32, IpAddr);

/// By domain (a number for its name) and client. A full table leaves new clients out, so a flood
/// of addresses cannot clear the record of those already in it.
#[derive(Debug, Default)]
pub(crate) struct ClientTracker {
    minutes: DashMap<Key, Minute, foldhash::fast::RandomState>,
    len: AtomicUsize,
    last_sweep: crate::waf::SweepClock,
}

impl ClientTracker {
    /// Adds the request and says what the client's last minutes amount to.
    pub(crate) fn note(
        self: &Arc<Self>,
        domain: u32,
        client: IpAddr,
        request: &Trait,
        limits: ClientLimits,
        now: u64,
    ) -> Suspicion {
        if self.len.load(Ordering::Relaxed) >= SWEEP_AT
            && self.last_sweep.claim(now, SWEEP_INTERVAL_SECS)
        {
            crate::waf::off_request(self, move |tracker| tracker.sweep(now));
        }
        let mut minute = match self.minutes.entry((domain, client)) {
            Entry::Occupied(entry) => entry.into_ref(),
            Entry::Vacant(entry) => {
                if self.len.load(Ordering::Relaxed) >= MAX_ENTRIES {
                    crate::metrics::metrics().client_table_full(ClientTable::Behaviour);
                    return Suspicion::None;
                }
                self.len.fetch_add(1, Ordering::Relaxed);
                entry.insert(Minute {
                    started: now,
                    ..Minute::default()
                })
            }
        };
        minute.roll(now);
        minute.record(request);
        if limits.score > 0 && minute.score() >= limits.score {
            minute.suspect_until = now + SUSPECT_SECS;
        }
        let budget_ms = limits.backend_secs * 1000;
        if budget_ms > 0 && minute.backend_ms >= budget_ms {
            minute.costly_until = now + SUSPECT_SECS;
        }
        if budget_ms > 0 && minute.backend_ms >= budget_ms * REFUSE_FACTOR {
            Suspicion::Excess
        } else if budget_ms > 0 && minute.costly_until > now {
            Suspicion::Cost
        } else if limits.score > 0 && minute.suspect_until > now {
            Suspicion::Behaviour
        } else {
            Suspicion::None
        }
    }

    pub(crate) fn charge(&self, domain: u32, client: IpAddr, took: Duration) {
        if let Some(mut minute) = self.minutes.get_mut(&(domain, client)) {
            let ms = u64::try_from(took.min(MAX_CHARGE).as_millis()).unwrap_or(u64::MAX);
            minute.backend_ms = minute.backend_ms.saturating_add(ms);
        }
    }

    pub(crate) fn note_refused(&self, domain: u32, client: IpAddr) {
        if let Some(mut minute) = self.minutes.get_mut(&(domain, client)) {
            minute.refused = minute.refused.saturating_add(1);
        }
    }

    fn sweep(&self, now: u64) {
        let mut removed = 0;
        self.minutes.retain(|_, minute| {
            let keep = now.saturating_sub(minute.started) < WINDOW_SECS
                || minute.suspect_until > now
                || minute.costly_until > now;
            removed += usize::from(!keep);
            keep
        });
        self.len.fetch_sub(removed, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: ClientLimits = ClientLimits {
        score: 100,
        backend_secs: 30,
    };

    fn ip() -> IpAddr {
        "203.0.113.7".parse().expect("ip")
    }

    fn tracker() -> Arc<ClientTracker> {
        Arc::default()
    }

    fn asked(path: &str, query: &str, agent: &str, page: bool) -> Trait {
        Trait::new(path, Some(query), agent.as_bytes(), Some("stack"), page)
    }

    fn worst(requests: impl Iterator<Item = (u64, Trait)>) -> Suspicion {
        let tracker = tracker();
        requests
            .map(|(now, request)| tracker.note(1, ip(), &request, LIMITS, now))
            .max()
            .expect("requests")
    }

    #[test]
    fn random_queries_on_one_page_are_a_program() {
        let flood = (0..300).map(|n| (1000 + n / 10, asked("/search", &n.to_string(), "a", true)));
        assert_eq!(worst(flood), Suspicion::Behaviour);
    }

    #[test]
    fn one_connection_with_many_names_and_no_images_is_a_program() {
        let flood = (0..50).map(|n| {
            (
                1000 + n,
                asked(&format!("/{n}"), "", &format!("Agent {}", n % 20), true),
            )
        });
        assert_eq!(worst(flood), Suspicion::Behaviour);
    }

    #[test]
    fn what_people_and_apps_do_is_left_alone() {
        let browsing = (0..300).map(|n| {
            let path = if n % 15 == 0 { "/article" } else { "/asset" };
            (
                1000 + n / 5,
                asked(&format!("{path}/{n}"), "", "a", n % 15 == 0),
            )
        });
        assert_eq!(worst(browsing), Suspicion::None);

        let polling = (0..600).map(|n| (1000 + n / 5, asked("/status", "", "a", false)));
        assert_eq!(worst(polling), Suspicion::None, "one path, one query");

        let sync = (0..60).map(|n| (1000 + n, asked("/sync", &n.to_string(), "a", false)));
        assert_eq!(worst(sync), Suspicion::None, "a new query each second");

        let typing = (0..80).map(|n| (1000 + n / 4, asked("/suggest", &n.to_string(), "a", false)));
        assert_eq!(worst(typing), Suspicion::None);

        let office = (0..500).map(|n| {
            let mut request = asked(&format!("/{n}"), "", &format!("Agent {}", n % 40), false);
            request.stack = Some(n % 12);
            (1000 + n / 10, request)
        });
        assert_eq!(worst(office), Suspicion::None, "many people, many browsers");
    }

    #[test]
    fn backend_time_is_a_budget_and_long_polls_do_not_use_it_up() {
        let tracker = tracker();
        let page = asked("/report", "", "a", true);
        let note = |now| tracker.note(1, ip(), &page, LIMITS, now);
        assert_eq!(note(1000), Suspicion::None);
        for _ in 0..2 {
            tracker.charge(1, ip(), Duration::from_mins(1));
        }
        assert_eq!(note(1030), Suspicion::None);
        for _ in 0..13 {
            tracker.charge(1, ip(), Duration::from_secs(3));
        }
        assert_eq!(note(1031), Suspicion::Cost);
        for _ in 0..45 {
            tracker.charge(1, ip(), Duration::from_secs(3));
        }
        assert_eq!(note(1032), Suspicion::Excess);
        assert_eq!(note(1070), Suspicion::Cost, "a new minute, still suspect");
        assert_eq!(note(1032 + SUSPECT_SECS), Suspicion::None);
        assert_eq!(
            tracker.note(2, ip(), &page, LIMITS, 1032),
            Suspicion::None,
            "another domain"
        );
    }

    #[test]
    fn a_limit_of_zero_is_off() {
        let tracker = tracker();
        let off = ClientLimits {
            score: 0,
            backend_secs: 0,
        };
        for n in 0..500 {
            let request = asked("/search", &n.to_string(), "a", true);
            tracker.charge(1, ip(), MAX_CHARGE);
            assert_eq!(tracker.note(1, ip(), &request, off, 1000), Suspicion::None);
        }
    }

    #[test]
    fn refusals_add_to_the_score() {
        let tracker = tracker();
        let mut last = Suspicion::None;
        for n in 0..80 {
            let request = asked("/xmlrpc", "", "a", false);
            last = tracker.note(1, ip(), &request, LIMITS, 1000 + n / 4);
            tracker.note_refused(1, ip());
        }
        assert_eq!(last, Suspicion::None, "eighty points");
        let strict = ClientLimits {
            score: 80,
            ..LIMITS
        };
        let request = asked("/xmlrpc", "", "a", false);
        assert_eq!(
            tracker.note(1, ip(), &request, strict, 1021),
            Suspicion::Behaviour
        );
    }

    #[test]
    fn forgotten_clients_leave_the_table() {
        let tracker = tracker();
        tracker.note(1, ip(), &asked("/", "", "a", true), LIMITS, 1000);
        tracker.sweep(1059);
        assert_eq!(tracker.len.load(Ordering::Relaxed), 1);
        tracker.sweep(1060);
        assert_eq!(tracker.len.load(Ordering::Relaxed), 0);
        assert!(tracker.minutes.is_empty());
    }
}
