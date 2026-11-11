use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hitter {
    pub key: String,
    pub count: u64,
}

/// Space-Saving: a new key takes over the smallest counter once all slots are taken, so memory
/// stays at `capacity` keys however many distinct values a flood sends, and every key whose true
/// count is above `total / capacity` is kept.
#[derive(Debug, Clone)]
pub(crate) struct TopK {
    capacity: usize,
    counts: HashMap<String, u64>,
}

impl TopK {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            counts: HashMap::with_capacity(capacity.max(1)),
        }
    }

    pub(crate) fn add(&mut self, key: &str, weight: u64) {
        if let Some(count) = self.counts.get_mut(key) {
            *count = count.saturating_add(weight);
            return;
        }
        if self.counts.len() < self.capacity {
            self.counts.insert(key.to_owned(), weight);
            return;
        }
        let Some((smallest, floor)) = self
            .counts
            .iter()
            .min_by_key(|(_, count)| **count)
            .map(|(key, count)| (key.clone(), *count))
        else {
            return;
        };
        self.counts.remove(&smallest);
        self.counts
            .insert(key.to_owned(), floor.saturating_add(weight));
    }

    pub(crate) fn top(&self, limit: usize) -> Vec<Hitter> {
        let mut entries: Vec<Hitter> = self
            .counts
            .iter()
            .map(|(key, count)| Hitter {
                key: key.clone(),
                count: *count,
            })
            .collect();
        entries.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.key.cmp(&right.key))
        });
        entries.truncate(limit);
        entries
    }

    pub(crate) fn clear(&mut self) {
        self.counts.clear();
    }
}

/// How an offending client was dealt with by the end, strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mitigation {
    BannedXdp,
    BannedL7,
    Blocked,
    Challenged,
    Passed,
}

/// One client of an attack. `requests` may overcount by what the sketch evicted before it,
/// while the per-action counts hold only what was seen of this client itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClientTally {
    pub ip: String,
    pub requests: u64,
    pub passed: u64,
    pub blocked: u64,
    pub challenged: u64,
    /// L3 only: packets XDP dropped for this address's ban.
    pub dropped_packets: u64,
    pub country: Option<String>,
    pub asn: Option<String>,
    /// The network's name, where ipinfo.io named it.
    pub as_name: Option<String>,
    pub state: Option<Mitigation>,
}

impl ClientTally {
    /// Merges the same client as another node saw it.
    pub(crate) fn absorb(&mut self, other: &Self) {
        self.requests = self.requests.saturating_add(other.requests);
        self.passed = self.passed.saturating_add(other.passed);
        self.blocked = self.blocked.saturating_add(other.blocked);
        self.challenged = self.challenged.saturating_add(other.challenged);
        self.dropped_packets = self.dropped_packets.saturating_add(other.dropped_packets);
        if self.country.is_none() {
            self.country.clone_from(&other.country);
        }
        if self.asn.is_none() {
            self.asn.clone_from(&other.asn);
        }
        if self.as_name.is_none() {
            self.as_name.clone_from(&other.as_name);
        }
        self.state = match (self.state, other.state) {
            (Some(mine), Some(theirs)) => Some(mine.min(theirs)),
            (mine, theirs) => mine.or(theirs),
        };
    }

    /// What the requests themselves met, for a client no ban holds.
    #[must_use]
    pub fn dominant_action(&self) -> Mitigation {
        if self.blocked >= self.challenged && self.blocked >= self.passed && self.blocked > 0 {
            Mitigation::Blocked
        } else if self.challenged >= self.passed && self.challenged > 0 {
            Mitigation::Challenged
        } else {
            Mitigation::Passed
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Met {
    Passed,
    Blocked,
    Challenged,
}

/// Space-Saving over clients, keeping what each one met.
#[derive(Debug, Clone)]
pub(crate) struct ClientSketch {
    capacity: usize,
    clients: HashMap<std::net::IpAddr, ClientTally>,
}

impl ClientSketch {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            clients: HashMap::with_capacity(capacity.max(1)),
        }
    }

    pub(crate) fn add(
        &mut self,
        ip: std::net::IpAddr,
        weight: u64,
        met: Met,
        locate: impl FnOnce() -> (Option<String>, Option<String>),
    ) {
        let floor = if self.clients.contains_key(&ip) || self.clients.len() < self.capacity {
            0
        } else {
            let Some((smallest, floor)) = self
                .clients
                .iter()
                .min_by_key(|(_, tally)| tally.requests)
                .map(|(ip, tally)| (*ip, tally.requests))
            else {
                return;
            };
            self.clients.remove(&smallest);
            floor
        };
        let tally = self.clients.entry(ip).or_insert_with(|| {
            let (country, asn) = locate();
            ClientTally {
                ip: ip.to_string(),
                requests: floor,
                country,
                asn,
                ..ClientTally::default()
            }
        });
        tally.requests = tally.requests.saturating_add(weight);
        let slot = match met {
            Met::Passed => &mut tally.passed,
            Met::Blocked => &mut tally.blocked,
            Met::Challenged => &mut tally.challenged,
        };
        *slot = slot.saturating_add(weight);
    }

    pub(crate) fn top(&self, limit: usize) -> Vec<ClientTally> {
        let mut clients: Vec<ClientTally> = self.clients.values().cloned().collect();
        clients.sort_by(|left, right| {
            right
                .requests
                .cmp(&left.requests)
                .then_with(|| left.ip.cmp(&right.ip))
        });
        clients.truncate(limit);
        clients
    }

    pub(crate) fn clear(&mut self) {
        self.clients.clear();
    }
}

/// Sums lists from several nodes, which may each have kept different keys.
pub(crate) fn merge(lists: &[&[Hitter]], limit: usize) -> Vec<Hitter> {
    let mut sums: HashMap<&str, u64> = HashMap::new();
    for list in lists {
        for hitter in *list {
            let sum = sums.entry(hitter.key.as_str()).or_default();
            *sum = sum.saturating_add(hitter.count);
        }
    }
    let mut merged: Vec<Hitter> = sums
        .into_iter()
        .map(|(key, count)| Hitter {
            key: key.to_owned(),
            count,
        })
        .collect();
    merged.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.key.cmp(&right.key))
    });
    merged.truncate(limit);
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_client_keeps_what_it_met_and_the_heavy_ones_survive() {
        let mut sketch = ClientSketch::new(4);
        let heavy: std::net::IpAddr = "203.0.113.7".parse().expect("ip");
        let none = || (Some("PL".to_string()), None);
        for round in 0..1000u32 {
            let met = if round % 4 == 0 {
                Met::Challenged
            } else {
                Met::Blocked
            };
            sketch.add(heavy, 1, met, none);
            let passing: std::net::IpAddr =
                format!("198.51.100.{}", round % 200).parse().expect("ip");
            sketch.add(passing, 1, Met::Passed, || (None, None));
        }

        let top = sketch.top(2);
        assert_eq!(top[0].ip, "203.0.113.7");
        assert_eq!(
            (top[0].blocked, top[0].challenged, top[0].passed),
            (750, 250, 0)
        );
        assert_eq!(top[0].country.as_deref(), Some("PL"));
        assert_eq!(top[0].dominant_action(), Mitigation::Blocked);

        let mut merged = top[0].clone();
        merged.absorb(&ClientTally {
            requests: 5,
            state: Some(Mitigation::BannedXdp),
            asn: Some("AS64500".into()),
            ..ClientTally::default()
        });
        assert_eq!(merged.requests, 1005);
        assert_eq!(merged.state, Some(Mitigation::BannedXdp));
        assert_eq!(merged.asn.as_deref(), Some("AS64500"));
    }

    #[test]
    fn heavy_keys_survive_a_flood_of_distinct_ones() {
        let mut top = TopK::new(8);
        for round in 0..10_000u32 {
            top.add("203.0.113.7", 1);
            if round % 2 == 0 {
                top.add("198.51.100.1", 1);
            }
            top.add(&format!("random-{round}"), 1);
        }

        let listed = top.top(2);
        assert_eq!(listed[0].key, "203.0.113.7");
        assert_eq!(listed[1].key, "198.51.100.1");
        assert!(top.counts.len() <= 8);
    }

    #[test]
    fn counts_are_exact_while_there_is_room() {
        let mut top = TopK::new(4);
        top.add("a", 3);
        top.add("b", 1);
        top.add("a", 2);

        assert_eq!(
            top.top(5),
            [
                Hitter {
                    key: "a".to_string(),
                    count: 5
                },
                Hitter {
                    key: "b".to_string(),
                    count: 1
                },
            ]
        );
    }

    #[test]
    fn lists_from_several_nodes_are_summed() {
        let first = [
            Hitter {
                key: "PL".to_string(),
                count: 10,
            },
            Hitter {
                key: "DE".to_string(),
                count: 4,
            },
        ];
        let second = [Hitter {
            key: "DE".to_string(),
            count: 9,
        }];

        let merged = merge(&[&first, &second], 1);

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].key, "DE");
        assert_eq!(merged[0].count, 13);
    }
}
