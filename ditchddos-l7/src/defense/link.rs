//! How full this node's link is, from the counters every driver keeps in `/sys/class/net`.

use crate::config::LinkConfig;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::{Path, PathBuf};

/// Preamble, checksum and the gap between frames, which take their share of the link but are in no
/// byte counter. A flood of the smallest packets fills a link that the bytes alone show half empty.
const WIRE_OVERHEAD_BYTES: u64 = 24;
const HISTORY_SECS: usize = 120;
/// Of the alarm level, so that a load right at it does not switch back and forth.
const CLEAR_SHARE: f64 = 0.9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkState {
    #[default]
    Ok,
    Alarm,
    Saturated,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LinkStatus {
    pub interface: String,
    /// `None` when neither the configuration nor the driver says.
    pub capacity_mbps: Option<u64>,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_pps: u64,
    pub tx_pps: u64,
    /// Packets the network card or driver had no room for. XDP's own drops are not among them.
    pub rx_lost_pps: u64,
    /// Of the capacity, incoming, whichever of bits and packets is closer to its limit.
    pub percent: Option<u8>,
    pub state: LinkState,
    /// Unix seconds of the last change of `state`.
    pub since: u64,
    pub peak_rx_bps: u64,
    /// The last two minutes of `rx_bps`, oldest first.
    pub history: VecDeque<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Counters {
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
    rx_lost: u64,
}

impl Counters {
    fn read(interface: &Path) -> Option<Self> {
        let value = |name: &str| {
            std::fs::read_to_string(interface.join("statistics").join(name))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        };
        Some(Self {
            rx_bytes: value("rx_bytes")?,
            tx_bytes: value("tx_bytes")?,
            rx_packets: value("rx_packets")?,
            tx_packets: value("tx_packets")?,
            // `rx_dropped` also counts what the kernel had no use for, such as unknown protocols.
            rx_lost: value("rx_missed_errors").unwrap_or(0) + value("rx_fifo_errors").unwrap_or(0),
        })
    }

    /// `None` after a counter went back, as it does when a driver resets.
    fn since(self, earlier: Self) -> Option<Self> {
        Some(Self {
            rx_bytes: self.rx_bytes.checked_sub(earlier.rx_bytes)?,
            tx_bytes: self.tx_bytes.checked_sub(earlier.tx_bytes)?,
            rx_packets: self.rx_packets.checked_sub(earlier.rx_packets)?,
            tx_packets: self.tx_packets.checked_sub(earlier.tx_packets)?,
            rx_lost: self.rx_lost.checked_sub(earlier.rx_lost)?,
        })
    }
}

#[derive(Default)]
struct Track {
    last: Option<Counters>,
    over_alarm: u32,
    over_saturated: u32,
    relieved: u32,
    calm: u32,
    status: LinkStatus,
}

impl LinkStatus {
    /// Whether the last second was at `percent` of the capacity or close to it. `state` holds on
    /// for a while after the load is gone.
    #[must_use]
    pub(super) fn is_at(&self, percent: u8) -> bool {
        self.percent
            .is_some_and(|now| f64::from(now) >= f64::from(percent) * CLEAR_SHARE)
    }
}

pub struct LinkMonitor {
    root: PathBuf,
    tracks: BTreeMap<String, Track>,
}

impl Default for LinkMonitor {
    fn default() -> Self {
        Self::at(PathBuf::from("/sys/class/net"))
    }
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_sign_loss
)]
fn rate(amount: u64, elapsed: f64) -> u64 {
    (amount as f64 / elapsed).round() as u64
}

impl LinkMonitor {
    #[must_use]
    pub fn at(root: PathBuf) -> Self {
        Self {
            root,
            tracks: BTreeMap::new(),
        }
    }

    /// Physical and virtual machine cards have a device behind them; bridges, tunnels and
    /// containers' ends do not. In a container, where nothing has one, the default route names the
    /// link.
    fn chosen(&self, config: &LinkConfig) -> Vec<String> {
        if !config.interfaces.is_empty() {
            return config.interfaces.clone();
        }
        let mut found: Vec<String> = std::fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|entry| entry.path().join("device").exists())
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        if found.is_empty() {
            found.extend(
                std::fs::read_to_string("/proc/net/route")
                    .unwrap_or_default()
                    .lines()
                    .skip(1)
                    .find_map(|line| {
                        let mut fields = line.split_whitespace();
                        let name = fields.next()?;
                        (fields.next()? == "00000000").then(|| name.to_owned())
                    }),
            );
        }
        found.sort();
        found
    }

    /// Reads every interface once. `elapsed` is since the last call. `xdp` is what XDP saw arrive
    /// in that time, as bytes and packets: some drivers leave what XDP drops out of their
    /// counters, which would show a link full of attack traffic as idle. Blocking.
    pub fn tick(
        &mut self,
        config: &LinkConfig,
        elapsed: f64,
        now: u64,
        xdp: Option<(u64, u64)>,
    ) -> Vec<LinkStatus> {
        if !config.enabled {
            self.tracks.clear();
            return Vec::new();
        }
        let elapsed = elapsed.max(0.001);
        let chosen = self.chosen(config);
        self.tracks.retain(|name, _| chosen.contains(name));
        // Only with one link is it clear which one XDP's total belongs to.
        let xdp = xdp.filter(|_| chosen.len() == 1);
        for name in chosen {
            let path = self.root.join(&name);
            let Some(read) = Counters::read(&path) else {
                self.tracks.remove(&name);
                continue;
            };
            let speed = std::fs::read_to_string(path.join("speed"))
                .ok()
                .and_then(|raw| raw.trim().parse::<i64>().ok())
                .and_then(|speed| u64::try_from(speed).ok())
                .filter(|speed| *speed > 0 && *speed < u64::from(u32::MAX));
            let track = self.tracks.entry(name.clone()).or_default();
            track.status.interface = name;
            track.status.capacity_mbps = config.capacity_mbps.or(speed);
            let Some(mut delta) = track.last.replace(read).and_then(|last| read.since(last)) else {
                continue;
            };
            if let Some((bytes, packets)) = xdp {
                delta.rx_bytes = delta.rx_bytes.max(bytes);
                delta.rx_packets = delta.rx_packets.max(packets);
            }
            track.record(&delta, config, elapsed, now);
        }
        self.tracks
            .values()
            .map(|track| track.status.clone())
            .collect()
    }
}

impl Track {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_precision_loss,
        clippy::cast_sign_loss
    )]
    fn record(&mut self, delta: &Counters, config: &LinkConfig, elapsed: f64, now: u64) {
        let wire = |bytes: u64, packets: u64| {
            rate(
                (bytes + packets * WIRE_OVERHEAD_BYTES).saturating_mul(8),
                elapsed,
            )
        };
        let status = &mut self.status;
        status.rx_bps = wire(delta.rx_bytes, delta.rx_packets);
        status.tx_bps = wire(delta.tx_bytes, delta.tx_packets);
        status.rx_pps = rate(delta.rx_packets, elapsed);
        status.tx_pps = rate(delta.tx_packets, elapsed);
        status.rx_lost_pps = rate(delta.rx_lost, elapsed);
        status.peak_rx_bps = status.peak_rx_bps.max(status.rx_bps);
        if status.history.len() >= HISTORY_SECS {
            status.history.pop_front();
        }
        status.history.push_back(status.rx_bps);

        let by_bits = status
            .capacity_mbps
            .map(|mbps| status.rx_bps as f64 / (mbps as f64 * 1e6));
        let by_packets = config
            .capacity_pps
            .map(|pps| status.rx_pps as f64 / pps as f64);
        let share = match (by_bits, by_packets) {
            (Some(bits), Some(packets)) => Some(bits.max(packets)),
            (bits, packets) => bits.or(packets),
        };
        status.percent = share.map(|share| (share * 100.0).round().min(255.0) as u8);
        let percent = share.unwrap_or(0.0) * 100.0;

        let count = |over: bool, seconds: &mut u32| {
            *seconds = if over { seconds.saturating_add(1) } else { 0 };
        };
        count(
            percent >= f64::from(config.alarm_percent),
            &mut self.over_alarm,
        );
        count(
            percent >= f64::from(config.saturated_percent),
            &mut self.over_saturated,
        );
        count(
            percent < f64::from(config.saturated_percent) * CLEAR_SHARE,
            &mut self.relieved,
        );
        count(
            percent < f64::from(config.alarm_percent) * CLEAR_SHARE,
            &mut self.calm,
        );
        let next = if self.over_saturated >= config.alarm_after_secs {
            LinkState::Saturated
        } else if self.calm >= config.clear_after_secs {
            LinkState::Ok
        } else if self.over_alarm >= config.alarm_after_secs {
            // A link that is merely busy again leaves `saturated` only once it had room for as
            // long as it took to raise it.
            if status.state == LinkState::Saturated && self.relieved < config.alarm_after_secs {
                LinkState::Saturated
            } else {
                LinkState::Alarm
            }
        } else if status.state == LinkState::Saturated && self.relieved >= config.clear_after_secs {
            // Between the levels that raise and clear the alarm, but far from full.
            LinkState::Alarm
        } else {
            status.state
        };
        if next != status.state {
            status.state = next;
            status.since = now;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake {
        dir: tempfile::TempDir,
        bytes: u64,
        packets: u64,
    }

    impl Fake {
        fn new(speed: &str) -> Self {
            let dir = tempfile::tempdir().expect("dir");
            for path in ["eth0/statistics", "eth0/device", "br0/statistics"] {
                std::fs::create_dir_all(dir.path().join(path)).expect("dir");
            }
            std::fs::write(dir.path().join("eth0/speed"), speed).expect("speed");
            let mut fake = Self {
                dir,
                bytes: 0,
                packets: 0,
            };
            fake.add(0, 0);
            fake
        }

        fn add(&mut self, bytes: u64, packets: u64) {
            self.bytes += bytes;
            self.packets += packets;
            for (name, value) in [
                ("rx_bytes", self.bytes),
                ("rx_packets", self.packets),
                ("tx_bytes", 0),
                ("tx_packets", 0),
            ] {
                let path = self.dir.path().join("eth0/statistics").join(name);
                std::fs::write(path, format!("{value}\n")).expect("counter");
            }
        }

        fn monitor(&self) -> LinkMonitor {
            LinkMonitor::at(self.dir.path().to_path_buf())
        }
    }

    #[test]
    fn a_link_alarms_saturates_and_clears_with_patience() {
        let mut fake = Fake::new("1000\n");
        let mut monitor = fake.monitor();
        let config = LinkConfig {
            alarm_after_secs: 2,
            clear_after_secs: 3,
            ..LinkConfig::default()
        };
        let mut second = |mbps: u64, now: u64| {
            fake.add(mbps * 125_000, 0);
            let all = monitor.tick(&config, 1.0, now, None);
            assert_eq!(all.len(), 1, "a bridge is no link");
            all[0].clone()
        };
        second(0, 0);
        assert_eq!(second(800, 1).state, LinkState::Ok, "one second is a burst");
        let status = second(800, 2);
        assert_eq!((status.state, status.percent), (LinkState::Alarm, Some(80)));
        second(990, 3);
        assert_eq!(second(990, 4).state, LinkState::Saturated);
        assert_eq!(second(100, 5).state, LinkState::Saturated);
        second(100, 6);
        let status = second(100, 7);
        assert_eq!((status.state, status.since), (LinkState::Ok, 7));
        assert_eq!(status.peak_rx_bps, 990_000_000);
    }

    #[test]
    fn a_link_with_a_steady_load_below_the_alarm_does_not_stay_saturated() {
        let mut fake = Fake::new("1000\n");
        let mut monitor = fake.monitor();
        let config = LinkConfig {
            alarm_after_secs: 2,
            clear_after_secs: 3,
            ..LinkConfig::default()
        };
        let mut second = |mbps: u64, now: u64| {
            fake.add(mbps * 125_000, 0);
            monitor.tick(&config, 1.0, now, None)[0].clone()
        };
        second(0, 0);
        second(990, 1);
        assert_eq!(second(990, 2).state, LinkState::Saturated);
        let status = second(660, 3);
        assert_eq!(status.state, LinkState::Saturated);
        assert!(!status.is_at(config.saturated_percent));
        assert!(status.is_at(config.alarm_percent));
        second(660, 4);
        assert_eq!(second(660, 5).state, LinkState::Alarm);
    }

    #[test]
    fn small_packets_fill_a_link_by_their_overhead() {
        let mut fake = Fake::new("-1\n");
        let mut monitor = fake.monitor();
        let config = LinkConfig {
            capacity_mbps: Some(1000),
            ..LinkConfig::default()
        };
        monitor.tick(&config, 1.0, 0, None);
        fake.add(1_488_095 * 60, 1_488_095);
        let status = monitor.tick(&config, 1.0, 1, None);
        assert_eq!(status[0].percent, Some(100));
    }

    #[test]
    fn what_only_xdp_saw_counts_too() {
        let fake = Fake::new("100\n");
        let mut monitor = fake.monitor();
        let config = LinkConfig::default();
        monitor.tick(&config, 1.0, 0, None);
        let status = monitor.tick(&config, 1.0, 1, Some((12_500_000, 1)));
        assert_eq!(status[0].percent, Some(100));
        // Nothing says how fast the link is.
        std::fs::write(fake.dir.path().join("eth0/speed"), "-1").expect("speed");
        let status = monitor.tick(&config, 1.0, 2, Some((12_500_000, 1)));
        assert_eq!((status[0].percent, status[0].capacity_mbps), (None, None));
    }
}
