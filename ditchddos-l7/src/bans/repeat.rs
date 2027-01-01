//! Longer bans for clients that come back: each further ban within the memory of the last one
//! lasts several times longer.

use crate::config::{ConfigEngine, RepeatBansConfig};
use crate::waf::{BanPreset, BanRequest, BanSink, SweepClock, off_request};
use dashmap::DashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_ENTRIES: usize = 1 << 17;
const SWEEP_INTERVAL_SECS: u64 = 5;

#[derive(Debug, Clone, Copy)]
struct Offender {
    bans: u32,
    until: u64,
}

#[derive(Debug, Default)]
struct Offenders {
    seen: DashMap<IpAddr, Offender, foldhash::fast::RandomState>,
    last_sweep: SweepClock,
}

impl Offenders {
    /// How long a ban of `secs` should last. Requests already on their way when a ban starts ask
    /// for it again, so while one lasts it stays the same offence.
    fn extend(
        self: &Arc<Self>,
        client: IpAddr,
        secs: u64,
        settings: &RepeatBansConfig,
        now: u64,
    ) -> u64 {
        if self.seen.len() >= MAX_ENTRIES && !self.seen.contains_key(&client) {
            if self.last_sweep.claim(now, SWEEP_INTERVAL_SECS) {
                let memory = settings.memory_secs;
                off_request(self, move |offenders| {
                    offenders
                        .seen
                        .retain(|_, offender| offender.until.saturating_add(memory) > now);
                });
            }
            return secs;
        }
        let mut offender = self
            .seen
            .entry(client)
            .or_insert(Offender { bans: 0, until: 0 });
        if offender.bans == 0 || now >= offender.until.saturating_add(settings.memory_secs) {
            offender.bans = 1;
        } else if now >= offender.until {
            offender.bans = offender.bans.saturating_add(1);
        }
        let grown = secs
            .saturating_mul(settings.factor.saturating_pow(offender.bans - 1))
            .min(settings.max_ban_secs.max(secs));
        offender.until = offender.until.max(now.saturating_add(grown));
        grown
    }
}

pub struct RepeatBanSink {
    inner: Arc<dyn BanSink>,
    engine: ConfigEngine,
    offenders: Arc<Offenders>,
}

impl RepeatBanSink {
    #[must_use]
    pub fn new(inner: Arc<dyn BanSink>, engine: ConfigEngine) -> Self {
        Self {
            inner,
            engine,
            offenders: Arc::default(),
        }
    }

    fn lengthen(&self, mut request: BanRequest) -> BanRequest {
        let settings = self.engine.load().repeat_bans;
        if settings.enabled && request.preset != BanPreset::Manual && !request.duration.is_zero() {
            request.duration = Duration::from_secs(self.offenders.extend(
                crate::waf::rate_bucket(request.ip),
                request.duration.as_secs(),
                &settings,
                crate::challenge::unix_now(),
            ));
        }
        request
    }
}

impl BanSink for RepeatBanSink {
    fn ban(&self, request: BanRequest) {
        self.inner.ban(self.lengthen(request));
    }

    fn ban_for_rule(&self, request: BanRequest, rule: &str) {
        self.inner.ban_for_rule(self.lengthen(request), rule);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTINGS: RepeatBansConfig = RepeatBansConfig {
        enabled: true,
        factor: 4,
        memory_secs: 1000,
        max_ban_secs: 5000,
    };

    fn ip(raw: &str) -> IpAddr {
        raw.parse().expect("ip")
    }

    #[test]
    fn each_return_multiplies_the_ban_up_to_the_cap() {
        let offenders = Arc::new(Offenders::default());
        let ban = |now| offenders.extend(ip("203.0.113.7"), 100, &SETTINGS, now);

        assert_eq!(ban(0), 100);
        assert_eq!(ban(1), 100, "the same burst of requests");
        assert_eq!(ban(150), 400);
        assert_eq!(ban(600), 1600);
        assert_eq!(ban(2300), 5000);
        assert_eq!(ban(7400), 5000);
        assert_eq!(
            offenders.extend(ip("203.0.113.8"), 100, &SETTINGS, 7400),
            100
        );
        assert_eq!(ban(7400 + 5000 + 1000), 100, "forgotten");
    }

    #[test]
    fn a_rule_that_asks_for_more_than_the_cap_gets_it() {
        let offenders = Arc::new(Offenders::default());
        let ban = |now| offenders.extend(ip("203.0.113.7"), 9000, &SETTINGS, now);
        assert_eq!(ban(0), 9000);
        assert_eq!(ban(9500), 9000);
    }
}
