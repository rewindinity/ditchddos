//! Bans one node of a cluster passes on to the others.
//!
//! Only what the WAF decided about a completed connection is passed on. XDP bans floods whose
//! source may be forged, and a forged source banned everywhere would be a weapon.

use super::shared_settings;
use crate::bans::{BanTarget, ProtectedNetworks, local_addresses};
use crate::config::{ConfigEngine, DefenseMode};
use crate::waf::{BanPreset, BanRequest, BanSink};
use crate::xdp::{BanBackend, XdpMaps};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use tracing::{info, warn};

/// Bans waiting for the panel to fetch them.
const OUTBOX: usize = 4096;
pub const MAX_BATCH: usize = 1000;
/// After an operator lifts a ban, copies of it still on their way are refused for this long.
const UNBANNED_SECS: u64 = 600;
const REMEMBERED: usize = 4096;
/// Shorter ones are over before they get anywhere.
const MIN_BAN_SECS: u64 = 30;
const MAX_RULE_CHARS: usize = 120;
const PROTECTED_REFRESH: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedBan {
    pub ip: IpAddr,
    pub expires_at: u64,
    pub rule: String,
    /// Where it was decided.
    pub node: String,
}

/// What `GET /cluster/v1/shared-bans` returns: everything after the cursor asked with.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    /// Changes when the node restarts, and the numbers start over.
    pub epoch: u64,
    pub next: u64,
    pub bans: Vec<SharedBan>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Accepted {
    pub accepted: usize,
    pub refused: usize,
    /// Those of a node that had less than its share, which other nodes had used before it: worth
    /// sending again, as the next minute keeps the share free.
    pub postponed: Vec<IpAddr>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SharedBansStatus {
    pub mode: DefenseMode,
    /// Since the node started.
    pub offered: u64,
    pub accepted: u64,
    pub refused_protected: u64,
    pub refused_over_limit: u64,
    /// The newest first.
    pub recent: Vec<SharedBan>,
}

/// How long a node that shared a ban has its share of `max_per_minute` kept free.
const SENDER_SECS: u64 = 600;
const MAX_SENDERS: usize = 256;

#[derive(Default)]
struct Sender {
    seen: u64,
    this_minute: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Room {
    Free,
    /// The node had its share, and nothing is left over.
    Used,
    /// Others took the node's share before it was known to share bans.
    Later,
}

/// Divides `max_per_minute` among the nodes that share bans, so that one that went wrong does not
/// shut the others out. Up to half stays free for nodes below their share; the rest goes to whoever
/// needs it, since an attack often hits one node alone.
#[derive(Default)]
struct Budget {
    minute: u64,
    senders: HashMap<String, Sender>,
}

impl Budget {
    fn take(&mut self, node: &str, limit: u32, now: u64) -> Room {
        if self.minute != now / 60 {
            self.minute = now / 60;
            self.senders
                .retain(|_, sender| sender.seen.saturating_add(SENDER_SECS) > now);
            for sender in self.senders.values_mut() {
                sender.this_minute = 0;
            }
        }
        // The panel names the nodes; more of them than this share one place.
        let known = self.senders.len() < MAX_SENDERS || self.senders.contains_key(node);
        let node = if known { node } else { "" };
        if !self.senders.contains_key(node) {
            self.senders.insert(node.to_owned(), Sender::default());
        }
        let share = (limit / u32::try_from(self.senders.len()).unwrap_or(u32::MAX)).max(1);
        let (mut used, mut kept_free) = (0u32, 0u32);
        for (name, sender) in &self.senders {
            used = used.saturating_add(sender.this_minute);
            if name != node {
                kept_free = kept_free.saturating_add(share.saturating_sub(sender.this_minute));
            }
        }
        let sender = self.senders.get_mut(node).expect("inserted above");
        sender.seen = now;
        let room = if sender.this_minute < share {
            if used < limit {
                Room::Free
            } else {
                Room::Later
            }
        } else if used.saturating_add(kept_free.min(limit / 2)) < limit {
            Room::Free
        } else {
            Room::Used
        };
        if room == Room::Free {
            sender.this_minute += 1;
        }
        room
    }
}

struct Protected {
    at: Instant,
    config: usize,
    networks: Arc<ProtectedNetworks>,
}

#[derive(Default)]
struct State {
    outbox: VecDeque<(u64, SharedBan)>,
    sequence: u64,
    offered_until: HashMap<IpAddr, u64>,
    unbanned: HashMap<IpAddr, u64>,
    budget: Budget,
    warned_minute: u64,
    status: SharedBansStatus,
    recent: VecDeque<SharedBan>,
}

struct Inner {
    engine: ConfigEngine,
    epoch: u64,
    state: Mutex<State>,
    protected: Mutex<Option<Protected>>,
}

#[derive(Clone)]
pub struct SharedBans {
    inner: Arc<Inner>,
}

impl SharedBans {
    #[must_use]
    pub fn new(engine: ConfigEngine) -> Self {
        let mut epoch = [0u8; 6];
        let _ = ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut epoch);
        Self {
            inner: Arc::new(Inner {
                engine,
                // JSON numbers are exact up to 53 bits everywhere.
                epoch: epoch
                    .iter()
                    .fold(0, |sum, byte| sum << 8 | u64::from(*byte)),
                state: Mutex::default(),
                protected: Mutex::default(),
            }),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn status(&self) -> SharedBansStatus {
        let state = self.state();
        SharedBansStatus {
            mode: shared_settings(&self.inner.engine).mode,
            recent: state.recent.iter().rev().cloned().collect(),
            ..state.status.clone()
        }
    }

    /// Runs on the request path.
    fn offer(&self, request: BanRequest, rule: &str, now: u64) {
        let settings = shared_settings(&self.inner.engine);
        let secs = request.duration.as_secs();
        if settings.mode == DefenseMode::Off
            || request.preset == BanPreset::Manual
            || (request.preset == BanPreset::RateLimit && !settings.include_rate_limits)
            || (secs > 0 && secs < MIN_BAN_SECS)
        {
            return;
        }
        // Zero is a permanent ban here; elsewhere it lasts as long as the settings let it.
        let expires_at = now
            + if secs == 0 {
                settings.max_ban_secs
            } else {
                secs.min(settings.max_ban_secs)
            };
        let ip = request.ip.to_canonical();
        let mut state = self.state();
        // One burst of requests bans the same client many times over.
        if state
            .offered_until
            .get(&ip)
            .is_some_and(|until| until + MIN_BAN_SECS >= expires_at)
        {
            return;
        }
        if state.offered_until.len() >= REMEMBERED {
            state.offered_until.retain(|_, until| *until > now);
            if state.offered_until.len() >= REMEMBERED {
                state.offered_until.clear();
            }
        }
        state.offered_until.insert(ip, expires_at);
        state.sequence += 1;
        state.status.offered += 1;
        if state.outbox.len() >= OUTBOX {
            state.outbox.pop_front();
        }
        let ban = SharedBan {
            ip,
            expires_at,
            rule: rule.chars().take(MAX_RULE_CHARS).collect(),
            node: self.inner.engine.load().node_id.clone(),
        };
        let sequence = state.sequence;
        state.outbox.push_back((sequence, ban));
    }

    /// What was offered after `after`, which belongs to `epoch`.
    #[must_use]
    pub fn outgoing(&self, epoch: u64, after: u64, now: u64) -> Outgoing {
        let after = if epoch == self.inner.epoch { after } else { 0 };
        let state = self.state();
        let batch: Vec<&(u64, SharedBan)> = state
            .outbox
            .iter()
            .filter(|(sequence, _)| *sequence > after)
            .take(MAX_BATCH)
            .collect();
        Outgoing {
            epoch: self.inner.epoch,
            next: batch
                .last()
                .map_or(after.min(state.sequence), |last| last.0),
            bans: batch
                .into_iter()
                .filter(|(_, ban)| ban.expires_at > now)
                .map(|(_, ban)| ban.clone())
                .collect(),
        }
    }

    /// An operator let this address back in, here or anywhere in the cluster.
    pub fn unbanned(&self, ip: IpAddr, now: u64) {
        let ip = ip.to_canonical();
        let mut state = self.state();
        if state.unbanned.len() >= REMEMBERED {
            state.unbanned.retain(|_, until| *until > now);
        }
        if state.unbanned.len() < REMEMBERED {
            state.unbanned.insert(ip, now + UNBANNED_SECS);
        }
        state.outbox.retain(|(_, ban)| ban.ip != ip);
        state.offered_until.remove(&ip);
    }

    fn protected(&self, maps: Option<&XdpMaps>) -> Arc<ProtectedNetworks> {
        let config = self.inner.engine.snapshot();
        let identity = Arc::as_ptr(&config) as usize;
        let mut cached = self
            .inner
            .protected
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(cached) = cached.as_ref()
            && cached.config == identity
            && cached.at.elapsed() < PROTECTED_REFRESH
        {
            return Arc::clone(&cached.networks);
        }
        let networks = Arc::new(ProtectedNetworks::gather(
            &config,
            maps,
            &local_addresses(),
            None,
        ));
        *cached = Some(Protected {
            at: Instant::now(),
            config: identity,
            networks: Arc::clone(&networks),
        });
        networks
    }

    /// Takes bans from the rest of the cluster. They go straight to `backend`, past the sink that
    /// offers bans, so none travels any further. Blocking.
    pub fn accept(&self, bans: &[SharedBan], backend: &BanBackend, now: u64) -> Accepted {
        let config = self.inner.engine.snapshot();
        let settings = &config.defense.shared_bans;
        let mut outcome = Accepted::default();
        if settings.mode == DefenseMode::Off {
            outcome.refused = bans.len();
            return outcome;
        }
        let maps = match backend {
            BanBackend::Xdp(maps) => Some(Arc::clone(maps)),
            BanBackend::Memory(_) => None,
        };
        let protected = self.protected(maps.as_deref());
        for ban in bans.iter().take(MAX_BATCH) {
            let ip = ban.ip.to_canonical();
            if ban.node == config.node_id
                || ban.expires_at <= now
                || (ban.rule.is_empty() && ban.node.is_empty())
            {
                continue;
            }
            let mut state = self.state();
            if state.unbanned.get(&ip).is_some_and(|until| *until > now)
                || protected.conflict(BanTarget::Address(ip)).is_some()
            {
                state.status.refused_protected += 1;
                outcome.refused += 1;
                continue;
            }
            let node: String = ban.node.chars().take(MAX_RULE_CHARS).collect();
            let room = state.budget.take(&node, settings.max_per_minute, now);
            if room == Room::Later {
                outcome.postponed.push(ban.ip);
                continue;
            }
            if room == Room::Used {
                state.status.refused_over_limit += 1;
                outcome.refused += 1;
                let minute = now / 60;
                if state.warned_minute != minute {
                    state.warned_minute = minute;
                    warn!(
                        limit = settings.max_per_minute,
                        "The cluster shares more bans than defense.shared_bans.max_per_minute"
                    );
                }
                continue;
            }
            state.status.accepted += 1;
            outcome.accepted += 1;
            if state.recent.len() >= 20 {
                state.recent.pop_front();
            }
            // The sender may be a node that somebody else took over.
            let rule: String = ban.rule.chars().take(MAX_RULE_CHARS).collect();
            state.recent.push_back(SharedBan {
                rule: rule.clone(),
                node,
                ..ban.clone()
            });
            drop(state);
            if settings.mode == DefenseMode::Enforce {
                let secs = (ban.expires_at - now).min(settings.max_ban_secs);
                backend.ban_for_rule(
                    BanRequest {
                        ip,
                        preset: BanPreset::DitchDdos,
                        duration: Duration::from_secs(secs),
                    },
                    &format!("shared:{rule}"),
                );
            }
        }
        if outcome.accepted > 0 {
            info!(
                accepted = outcome.accepted,
                refused = outcome.refused,
                enforced = settings.mode == DefenseMode::Enforce,
                "Took bans from the cluster"
            );
        }
        outcome
    }
}

/// Offers each ban to the cluster on its way to the backend, with the length it ends up with.
pub struct SharingSink {
    inner: Arc<dyn BanSink>,
    shared: SharedBans,
}

impl SharingSink {
    #[must_use]
    pub fn new(inner: Arc<dyn BanSink>, shared: SharedBans) -> Self {
        Self { inner, shared }
    }
}

impl BanSink for SharingSink {
    fn ban(&self, request: BanRequest) {
        self.shared.offer(request, "", crate::challenge::unix_now());
        self.inner.ban(request);
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        self.shared
            .offer(request, rule, crate::challenge::unix_now());
        self.inner.ban_for_rule(request, rule);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::DitchConfig;
    use crate::waf::BanLookup;

    async fn node(name: &str, change: impl FnOnce(&mut DitchConfig)) -> (SharedBans, BanBackend) {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let engine = ConfigEngine::load_or_init(tmp.path().join("config.json"))
            .await
            .expect("engine");
        let mut config = (*engine.snapshot()).clone();
        config.node_id = name.into();
        config.defense.shared_bans.mode = DefenseMode::Enforce;
        change(&mut config);
        engine.save_local(config).expect("save");
        (
            SharedBans::new(engine),
            BanBackend::Memory(crate::xdp::BanTable::default()),
        )
    }

    fn request(ip: &str, preset: BanPreset, secs: u64) -> BanRequest {
        BanRequest {
            ip: ip.parse().expect("ip"),
            preset,
            duration: Duration::from_secs(secs),
        }
    }

    fn banned(backend: &BanBackend, ip: &str) -> bool {
        backend.live_ban(ip.parse().expect("ip")).is_some()
    }

    #[tokio::test]
    async fn a_ban_reaches_the_other_node_once_and_goes_no_further() {
        let now = crate::challenge::unix_now();
        let (one, bans_one) = node("one", |_| {}).await;
        let (two, bans_two) = node("two", |_| {}).await;
        let sink = SharingSink::new(Arc::new(bans_one.clone()), one.clone());
        for _ in 0..5 {
            sink.ban_for_rule(request("192.0.2.7", BanPreset::DitchDdos, 600), "sqli");
        }
        sink.ban_for_rule(request("192.0.2.8", BanPreset::RateLimit, 600), "rate");
        sink.ban_for_rule(request("192.0.2.9", BanPreset::Manual, 600), "manual");
        assert!(banned(&bans_one, "192.0.2.8"), "still banned here");

        let sent = one.outgoing(0, 0, now);
        assert_eq!(sent.bans.len(), 1, "{sent:?}");
        assert_eq!(
            (sent.bans[0].node.as_str(), sent.bans[0].rule.as_str()),
            ("one", "sqli")
        );
        assert!(one.outgoing(sent.epoch, sent.next, now).bans.is_empty());
        assert_eq!(
            one.outgoing(sent.epoch + 1, 99, now).bans.len(),
            1,
            "a restart"
        );

        assert_eq!(two.accept(&sent.bans, &bans_two, now).accepted, 1);
        assert!(banned(&bans_two, "192.0.2.7"));
        assert!(two.outgoing(0, 0, now).bans.is_empty());
        assert_eq!(one.accept(&sent.bans, &bans_one, now), Accepted::default());
    }

    #[tokio::test]
    async fn a_node_keeps_its_own_limits_on_what_it_takes() {
        let now = 6000;
        let (shared, backend) = node("two", |config| {
            config.defense.shared_bans.max_per_minute = 3;
            config.listeners.trusted_proxies = vec!["198.51.100.0/24".into()];
        })
        .await;
        let ban = |ip: &str| SharedBan {
            ip: ip.parse().expect("ip"),
            expires_at: now + 600,
            rule: "scan".into(),
            node: "one".into(),
        };
        let outcome = shared.accept(&[ban("198.51.100.9"), ban("127.0.0.1")], &backend, now);
        assert_eq!((outcome.accepted, outcome.refused), (0, 2));

        shared.unbanned("192.0.2.1".parse().expect("ip"), now);
        assert_eq!(shared.accept(&[ban("192.0.2.1")], &backend, now).refused, 1);

        let many: Vec<SharedBan> = (10..20).map(|n| ban(&format!("192.0.2.{n}"))).collect();
        assert_eq!(shared.accept(&many, &backend, now).accepted, 3);
        assert_eq!(shared.accept(&many[5..], &backend, now + 60).accepted, 3);
        let expired = SharedBan {
            expires_at: now,
            ..ban("192.0.2.99")
        };
        assert_eq!(shared.accept(&[expired], &backend, now + 120).accepted, 0);
        assert_eq!(shared.status().refused_over_limit, 7 + 2);
    }

    #[tokio::test]
    async fn a_node_that_went_wrong_leaves_the_others_their_share() {
        let now = 6000;
        let (shared, backend) = node("receiver", |config| {
            config.defense.shared_bans.max_per_minute = 100;
        })
        .await;
        let bans = |node: &str, space: u8, count: u8| -> Vec<SharedBan> {
            (0..count)
                .map(|n| SharedBan {
                    ip: IpAddr::from([192, 0, space, n]),
                    expires_at: now + 36_000,
                    rule: "scan".into(),
                    node: node.into(),
                })
                .collect()
        };
        let took = |node: &str, space, count, at| {
            let outcome = shared.accept(&bans(node, space, count), &backend, at);
            (outcome.accepted, outcome.refused, outcome.postponed.len())
        };
        assert_eq!(took("loud", 1, 200, now), (100, 100, 0), "all of it, alone");
        assert_eq!(
            took("quiet", 2, 10, now + 5),
            (0, 0, 10),
            "to be sent again"
        );
        assert_eq!(took("loud", 3, 200, now + 60), (50, 150, 0));
        assert_eq!(took("quiet", 2, 10, now + 65), (10, 0, 0));
        assert_eq!(took("quiet", 4, 100, now + 70), (40, 60, 0), "its half");
        assert_eq!(
            took("loud", 5, 200, now + 60 + SENDER_SECS + 60),
            (100, 100, 0),
            "alone again"
        );

        let later = now + 6000;
        for n in 10..19 {
            assert_eq!(took(&format!("quiet-{n}"), n, 1, later), (1, 0, 0));
        }
        assert_eq!(took("loud", 6, 200, later + 60), (50, 150, 0), "half");
        assert_eq!(took("quiet-10", 10, 10, later + 65), (10, 0, 0));
    }

    #[tokio::test]
    async fn observing_bans_nobody_and_off_shares_nothing() {
        let now = crate::challenge::unix_now();
        let (shared, backend) = node("two", |config| {
            config.defense.shared_bans.mode = DefenseMode::Observe
        })
        .await;
        let ban = SharedBan {
            ip: "192.0.2.7".parse().expect("ip"),
            expires_at: now + 600,
            rule: "scan".into(),
            node: "one".into(),
        };
        assert_eq!(
            shared
                .accept(std::slice::from_ref(&ban), &backend, now)
                .accepted,
            1
        );
        assert!(!banned(&backend, "192.0.2.7"));
        let (shared, backend) = node("two", |config| {
            config.defense.shared_bans.mode = DefenseMode::Off
        })
        .await;
        SharingSink::new(Arc::new(backend.clone()), shared.clone())
            .ban_for_rule(request("192.0.2.7", BanPreset::DitchDdos, 600), "scan");
        assert!(shared.outgoing(0, 0, now).bans.is_empty());
        assert_eq!(shared.accept(&[ban], &backend, now).refused, 1);
    }
}
