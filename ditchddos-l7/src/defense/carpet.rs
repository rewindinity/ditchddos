//! What arrives for each address and network here, and floods spread so thinly over a network that
//! none of its addresses stands out.

use crate::config::CarpetConfig;
use ip_network::IpNetwork;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;

/// As the attack detector learns a domain's usual requests.
const BASELINE_SECS: f64 = 600.0;
const WARMUP_SECS: f64 = 60.0;
const TOP_TARGETS: usize = 10;
const FLOODS_LISTED: usize = 32;
const NETWORKS_KEPT: usize = 65_536;

/// `DST_CLASS_*` of `ditchddos_maps.h`, by index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficClass {
    TcpSyn,
    Tcp,
    Udp,
    /// UDP from a port that reflectors answer on.
    UdpReflected,
    Icmp,
    Fragment,
    Other,
}

impl TrafficClass {
    pub const ALL: [Self; 7] = [
        Self::TcpSyn,
        Self::Tcp,
        Self::Udp,
        Self::UdpReflected,
        Self::Icmp,
        Self::Fragment,
        Self::Other,
    ];
}

/// One destination's counters since XDP first saw it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DestinationTotals {
    pub packets: u64,
    pub bytes: u64,
    pub class_bytes: [u64; TrafficClass::ALL.len()],
    /// The source port of the last reflected packet, 0 for none.
    pub amp_port: u16,
}

impl DestinationTotals {
    /// A destination that was evicted and came back counts from zero again.
    fn since(&self, earlier: &Self) -> Self {
        if self.packets < earlier.packets || self.bytes < earlier.bytes {
            return *self;
        }
        let mut delta = *self;
        delta.packets -= earlier.packets;
        delta.bytes -= earlier.bytes;
        for (now, before) in delta.class_bytes.iter_mut().zip(&earlier.class_bytes) {
            *now = now.saturating_sub(*before);
        }
        delta
    }

    /// All but `amp_port`, of which there is one for each.
    fn add(&mut self, other: &Self) {
        self.packets += other.packets;
        self.bytes += other.bytes;
        for (sum, more) in self.class_bytes.iter_mut().zip(&other.class_bytes) {
            *sum += more;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassLoad {
    pub class: TrafficClass,
    pub bps: u64,
}

/// What one address or network receives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetLoad {
    pub network: IpNetwork,
    pub bps: u64,
    pub pps: u64,
    /// The heaviest first.
    pub classes: Vec<ClassLoad>,
    #[serde(default)]
    pub amp_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flood {
    #[serde(flatten)]
    pub load: TargetLoad,
    /// How many addresses share the load, evenly counted.
    pub addresses: u32,
    pub since: u64,
    pub peak_bps: u64,
    pub peak_pps: u64,
}

#[derive(Debug, Clone, Default)]
pub struct TrafficReport {
    /// Bytes and packets that arrived since the last call.
    pub arrived: (u64, u64),
    pub top: Vec<TargetLoad>,
    pub floods: Vec<Flood>,
}

#[derive(Default)]
struct Track {
    baseline_bps: f64,
    baseline_pps: f64,
    samples: u64,
    hot: u32,
    calm: u32,
    open_since: Option<u64>,
    first_hot: u64,
    peak: (u64, u64),
    seen_at: u64,
}

#[derive(Default)]
pub struct CarpetDetector {
    last: Option<HashMap<IpAddr, DestinationTotals>>,
    networks: HashMap<IpNetwork, Track>,
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn per_second(amount: u64, elapsed: f64) -> u64 {
    (amount as f64 / elapsed).round() as u64
}

fn load(network: IpNetwork, delta: &DestinationTotals, elapsed: f64) -> TargetLoad {
    let mut classes: Vec<ClassLoad> = TrafficClass::ALL
        .into_iter()
        .zip(delta.class_bytes)
        .filter(|(_, bytes)| *bytes > 0)
        .map(|(class, bytes)| ClassLoad {
            class,
            bps: per_second(bytes.saturating_mul(8), elapsed),
        })
        .collect();
    classes.sort_by_key(|class| std::cmp::Reverse(class.bps));
    TargetLoad {
        network,
        bps: per_second(delta.bytes.saturating_mul(8), elapsed),
        pps: per_second(delta.packets, elapsed),
        amp_port: (delta.class_bytes[3] > 0 && delta.amp_port != 0).then_some(delta.amp_port),
        classes,
    }
}

/// The network of `prefix` bits around an address.
fn network_of(ip: IpAddr, v4: u8, v6: u8) -> Option<IpNetwork> {
    let bits = if ip.is_ipv4() { v4 } else { v6 };
    IpNetwork::new_truncate(ip, bits).ok()
}

impl CarpetDetector {
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// `own` limits what is looked at once the operator has said which networks are theirs: a
    /// router also sees what its own network sends out.
    #[allow(clippy::cast_precision_loss)]
    pub fn tick(
        &mut self,
        seen: HashMap<IpAddr, DestinationTotals>,
        config: &CarpetConfig,
        own: &[IpNetwork],
        (start_after, end_after): (u32, u32),
        elapsed: f64,
        now: u64,
    ) -> TrafficReport {
        let elapsed = elapsed.max(0.001);
        let Some(last) = self.last.replace(HashMap::new()) else {
            self.last = Some(seen);
            return TrafficReport::default();
        };

        struct Sum {
            total: DestinationTotals,
            squares: f64,
            heaviest: u64,
            most_reflected: u64,
        }
        let mut arrived = (0u64, 0u64);
        let mut top: Vec<(IpAddr, DestinationTotals)> = Vec::new();
        let mut sums: HashMap<IpNetwork, Sum> = HashMap::new();
        for (ip, totals) in &seen {
            let delta = last.get(ip).map_or(*totals, |before| totals.since(before));
            if delta.packets == 0 {
                continue;
            }
            arrived.0 += delta.bytes;
            arrived.1 += delta.packets;
            if ip.is_multicast() || !(own.is_empty() || own.iter().any(|net| net.contains(*ip))) {
                continue;
            }
            top.push((*ip, delta));
            if let Some(network) = network_of(*ip, config.v4_prefix, config.v6_prefix) {
                let sum = sums.entry(network).or_insert(Sum {
                    total: DestinationTotals::default(),
                    squares: 0.0,
                    heaviest: 0,
                    most_reflected: 0,
                });
                sum.total.add(&delta);
                // Not the port of one address's DNS replies, next to a flood on all of them.
                let reflected = delta.class_bytes[TrafficClass::UdpReflected as usize];
                if delta.amp_port != 0 && reflected > sum.most_reflected {
                    sum.most_reflected = reflected;
                    sum.total.amp_port = delta.amp_port;
                }
                sum.squares += (delta.bytes as f64).powi(2);
                sum.heaviest = sum.heaviest.max(delta.bytes);
            }
        }
        self.last = Some(seen);
        top.sort_by_key(|(_, delta)| std::cmp::Reverse(delta.bytes));
        top.truncate(TOP_TARGETS);

        let mut report = TrafficReport {
            arrived,
            top: top
                .iter()
                .map(|(ip, delta)| load(IpNetwork::from(*ip), delta, elapsed))
                .collect(),
            floods: Vec::new(),
        };
        if !config.enabled {
            self.networks.clear();
            return report;
        }

        for network in sums.keys() {
            if self.networks.len() < NETWORKS_KEPT || self.networks.contains_key(network) {
                self.networks.entry(*network).or_default().seen_at = now;
            }
        }
        self.networks.retain(|_, track| {
            track.open_since.is_some() || now.saturating_sub(track.seen_at) < BASELINE_SECS as u64
        });
        for (network, track) in &mut self.networks {
            let sum = sums.get(network);
            let load = load(
                *network,
                &sum.map(|sum| sum.total).unwrap_or_default(),
                elapsed,
            );
            // One address with everything counts 1, a hundred with the same each count 100.
            let addresses = sum.map_or(0.0, |sum| {
                (sum.total.bytes as f64).powi(2) / sum.squares.max(1.0)
            });
            let spread = sum.is_some_and(|sum| {
                addresses >= f64::from(config.min_addresses)
                    && sum.heaviest as f64 * 100.0
                        <= sum.total.bytes as f64 * f64::from(config.max_address_percent)
            });
            if let Some(flood) = track.step(
                config,
                load,
                (addresses, spread),
                (start_after, end_after),
                now,
            ) {
                report.floods.push(flood);
            }
        }
        report
            .floods
            .sort_by_key(|flood| std::cmp::Reverse(flood.load.bps));
        report.floods.truncate(FLOODS_LISTED);
        report
    }
}

impl Track {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    fn step(
        &mut self,
        config: &CarpetConfig,
        load: TargetLoad,
        (addresses, spread): (f64, bool),
        (start_after, end_after): (u32, u32),
        now: u64,
    ) -> Option<Flood> {
        let (bps, pps) = (load.bps as f64, load.pps as f64);
        let multiplier = f64::from(config.baseline_multiplier);
        let bar_bps = (config.min_mbps as f64 * 1e6).max(self.baseline_bps * multiplier);
        let bar_pps = (config.min_pps as f64).max(self.baseline_pps * multiplier);
        let pressure = (bps / bar_bps).max(pps / bar_pps);

        if self.open_since.is_none() {
            if pressure >= 1.0 && spread {
                if self.hot == 0 {
                    self.first_hot = now;
                }
                self.hot += 1;
                if self.hot >= start_after.max(1) {
                    self.open_since = Some(self.first_hot);
                    self.calm = 0;
                    self.peak = (0, 0);
                }
            } else {
                self.hot = self.hot.saturating_sub(1);
                if pressure < 1.0 {
                    self.samples += 1;
                    let weight = (1.0 / (self.samples as f64 + WARMUP_SECS))
                        .max(1.0 - (-1.0 / BASELINE_SECS).exp());
                    self.baseline_bps += weight * (bps - self.baseline_bps);
                    self.baseline_pps += weight * (pps - self.baseline_pps);
                }
            }
        } else if pressure < 0.5 {
            self.calm += 1;
            if self.calm >= end_after.max(1) {
                self.open_since = None;
                self.hot = 0;
            }
        } else {
            self.calm = 0;
        }

        let since = self.open_since?;
        self.peak = (self.peak.0.max(load.bps), self.peak.1.max(load.pps));
        Some(Flood {
            load,
            addresses: addresses.round() as u32,
            since,
            peak_bps: self.peak.0,
            peak_pps: self.peak.1,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Lab {
        detector: CarpetDetector,
        totals: HashMap<IpAddr, DestinationTotals>,
        config: CarpetConfig,
        now: u64,
    }

    impl Lab {
        fn new() -> Self {
            Self {
                detector: CarpetDetector::default(),
                totals: HashMap::new(),
                config: CarpetConfig {
                    enabled: true,
                    ..CarpetConfig::default()
                },
                now: 1000,
            }
        }

        /// `mbps` of reflected DNS for each address in a second.
        fn second(&mut self, traffic: &[(String, u64)]) -> TrafficReport {
            for (ip, mbps) in traffic {
                let bytes = mbps * 125_000;
                let entry = self.totals.entry(ip.parse().expect("ip")).or_default();
                entry.bytes += bytes;
                entry.packets += bytes / 1000;
                entry.class_bytes[3] += bytes;
                entry.amp_port = 53;
            }
            self.now += 1;
            self.detector.tick(
                self.totals.clone(),
                &self.config,
                &[],
                (3, 5),
                1.0,
                self.now,
            )
        }
    }

    fn spread(prefix: &str, count: u32, mbps: u64) -> Vec<(String, u64)> {
        (1..=count)
            .map(|n| (format!("{prefix}{n}"), mbps))
            .collect()
    }

    #[test]
    fn a_flood_over_a_network_is_seen_where_no_address_stands_out() {
        for (prefix, network) in [
            ("198.51.100.", "198.51.100.0/24"),
            ("2001:db8:10::", "2001:db8:10::/48"),
        ] {
            let mut lab = Lab::new();
            lab.second(&[]);
            for _ in 0..2 {
                assert!(lab.second(&spread(prefix, 100, 5)).floods.is_empty());
            }
            let report = lab.second(&spread(prefix, 100, 5));
            assert_eq!(report.floods.len(), 1);
            let flood = &report.floods[0];
            assert_eq!(flood.load.network.to_string(), network);
            assert_eq!((flood.load.bps, flood.addresses), (500_000_000, 100));
            assert_eq!(flood.load.amp_port, Some(53));
            assert_eq!(flood.load.classes[0].class, TrafficClass::UdpReflected);
            assert_eq!(flood.since, 1002, "when it began, not when it was believed");
            for _ in 0..4 {
                assert_eq!(lab.second(&[]).floods.len(), 1);
            }
            assert!(lab.second(&[]).floods.is_empty(), "calm for long enough");
        }
    }

    #[test]
    fn a_stray_dns_reply_does_not_name_the_port_of_a_flood() {
        let config = CarpetConfig {
            enabled: true,
            ..CarpetConfig::default()
        };
        let reflected = |bytes: u64, amp_port| DestinationTotals {
            packets: bytes / 500,
            bytes,
            class_bytes: [0, 0, 0, bytes, 0, 0, 0],
            amp_port,
        };
        // The addresses come in a different order each time.
        for _ in 0..20 {
            let seen: HashMap<IpAddr, DestinationTotals> = (1..=100)
                .map(|n| {
                    let totals = if n <= 20 {
                        reflected(5_000_000, 123)
                    } else {
                        reflected(500, 53)
                    };
                    (IpAddr::from([198, 51, 100, n]), totals)
                })
                .collect();
            let mut detector = CarpetDetector::default();
            detector.tick(HashMap::new(), &config, &[], (1, 1), 1.0, 1);
            let report = detector.tick(seen, &config, &[], (1, 1), 1.0, 2);
            assert_eq!(report.floods[0].load.amp_port, Some(123));
        }
    }

    #[test]
    fn an_attack_on_one_address_is_none_on_its_network() {
        let mut lab = Lab::new();
        lab.second(&[]);
        let mut traffic = spread("198.51.100.", 50, 1);
        traffic[0].1 = 900;
        for _ in 0..20 {
            let report = lab.second(&traffic);
            assert!(report.floods.is_empty());
            assert_eq!(report.top[0].network.to_string(), "198.51.100.1/32");
            assert_eq!(report.top[0].bps, 900_000_000);
        }
    }

    #[test]
    fn a_busy_network_needs_more_than_its_usual_traffic() {
        let mut lab = Lab::new();
        lab.config.min_mbps = 400;
        lab.config.min_pps = 10_000_000;
        lab.second(&[]);
        for _ in 0..900 {
            assert!(lab.second(&spread("198.51.100.", 100, 3)).floods.is_empty());
        }
        for _ in 0..10 {
            assert!(
                lab.second(&spread("198.51.100.", 100, 9)).floods.is_empty(),
                "three times the usual"
            );
        }
        for _ in 0..3 {
            lab.second(&spread("198.51.100.", 100, 20));
        }
        assert_eq!(lab.second(&spread("198.51.100.", 100, 20)).floods.len(), 1);
    }

    #[test]
    fn only_the_operators_networks_count_once_they_are_named() {
        let mut detector = CarpetDetector::default();
        let config = CarpetConfig {
            enabled: true,
            ..CarpetConfig::default()
        };
        let own = ["198.51.100.0/24".parse().expect("network")];
        let one = DestinationTotals {
            packets: 1000,
            bytes: 1_000_000,
            ..DestinationTotals::default()
        };
        let seen = HashMap::from([
            ("198.51.100.9".parse().expect("ip"), one),
            ("203.0.113.9".parse().expect("ip"), one),
        ]);
        detector.tick(HashMap::new(), &config, &own, (1, 1), 1.0, 1);
        let report = detector.tick(seen, &config, &own, (1, 1), 1.0, 2);
        assert_eq!(report.top.len(), 1);
        assert_eq!(report.arrived, (2_000_000, 2000), "the link carried both");
    }
}
