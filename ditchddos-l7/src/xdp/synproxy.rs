use super::XdpMaps;
use super::maps::{
    LIMIT_MAX_BURST, LIMIT_MAX_PPS, QuicCell, SYNPROXY_AUTO, SYNPROXY_OFF, SYNPROXY_ON,
    SYNPROXY_STAT_SYN, XdpError,
};
use crate::cli::OperatingMode;
use crate::config::{ConfigEngine, DitchConfig, SynProxyConfig, SynProxyMode, UnderAttackSynProxy};
use crate::under_attack::UnderAttack;
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const TICK: Duration = Duration::from_secs(1);
/// Also picks up a port that `ditchddos-xdp synproxy port` changed behind L7's back.
const PORT_RECHECK: Duration = Duration::from_secs(30);
/// Longer than the two 64-second steps a cookie stays valid, so a rotation strands none.
const KEY_ROTATION: Duration = Duration::from_secs(24 * 3600);
const NETSTAT: &str = "/proc/net/netstat";
const PRESSURE_COUNTERS: [&str; 2] = ["ListenOverflows", "TCPReqQFullDrop"];
const DEFAULT_HTTPS_PORT: u16 = 443;

/// The hysteresis of `auto`: on after `auto_after_secs` above the threshold or at once under
/// listen-queue pressure, off after `auto_off_after_secs` below half of it, held in between.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AutoSwitch {
    pub active: bool,
    above_for: u64,
    below_for: u64,
}

impl AutoSwitch {
    #[must_use]
    pub const fn new(active: bool) -> Self {
        Self {
            active,
            above_for: 0,
            below_for: 0,
        }
    }

    /// One second of observation. Returns whether the proxy should be active.
    pub fn step(&mut self, syns_per_sec: u64, pressure: bool, config: &SynProxyConfig) -> bool {
        if pressure || syns_per_sec > config.auto_above_pps {
            self.above_for += 1;
            self.below_for = 0;
        } else if syns_per_sec < config.auto_above_pps / 2 {
            self.below_for += 1;
            self.above_for = 0;
        } else {
            self.above_for = 0;
            self.below_for = 0;
        }

        if !self.active && (pressure || self.above_for >= config.auto_after_secs) {
            self.active = true;
        } else if self.active && self.below_for >= config.auto_off_after_secs {
            self.active = false;
        }
        self.active
    }
}

/// Sums the kernel counters that grow when a listener's queues overflow.
fn listen_pressure(netstat: &str) -> Option<u64> {
    let mut lines = netstat.lines().filter(|line| line.starts_with("TcpExt:"));
    let names = lines.next()?.split_whitespace();
    let values = lines.next()?.split_whitespace();
    let total = names
        .zip(values)
        .filter(|(name, _)| PRESSURE_COUNTERS.contains(name))
        .filter_map(|(_, value)| value.parse::<u64>().ok())
        .fold(0, u64::saturating_add);
    Some(total)
}

/// The TCP ports this node's listeners accept connections on from beyond loopback.
#[must_use]
pub fn listener_ports(config: &DitchConfig, mode: OperatingMode) -> Vec<u16> {
    let listeners = &config.listeners;
    let mut binds = Vec::new();
    if mode.runs_waf() {
        binds.extend([&listeners.http_bind, &listeners.https_bind]);
    }
    if mode.runs_panel() {
        binds.push(&listeners.panel_bind);
        if let Some(pull) = &config.cluster.pull_listener {
            binds.push(&pull.bind);
        }
    }
    binds.push(&config.cluster.api_bind);
    if config.metrics.enabled {
        binds.push(&config.metrics.bind);
    }
    let streams = mode
        .runs_waf()
        .then(|| crate::config::stream_ports(config, crate::config::StreamProtocol::Tcp));
    let ports: BTreeSet<u16> = binds
        .into_iter()
        .filter_map(|bind| bind.parse::<SocketAddr>().ok())
        .filter(|address| !address.ip().is_loopback() && address.port() != 0)
        .map(|address| address.port())
        .chain(streams.into_iter().flatten())
        .collect();
    ports.into_iter().collect()
}

fn quic_cell(config: &DitchConfig) -> QuicCell {
    let quic = &config.xdp.quic;
    let port = config
        .listeners
        .https_bind
        .parse::<SocketAddr>()
        .map_or(DEFAULT_HTTPS_PORT, |address| address.port());
    let mut ports = [0; 8];
    ports[0] = port;
    QuicCell {
        enabled: quic.enabled,
        ports,
        initial_pps: quic.initial_pps.min(LIMIT_MAX_PPS),
        initial_burst: quic.initial_burst.min(LIMIT_MAX_BURST),
        unknown_version_pps: quic.unknown_version_pps.min(LIMIT_MAX_PPS),
        unknown_version_burst: quic.unknown_version_burst.min(LIMIT_MAX_BURST),
        cid_pps: quic.cid_pps.min(LIMIT_MAX_PPS),
        cid_burst: quic.cid_burst.min(LIMIT_MAX_BURST),
    }
}

const fn mode_cell(mode: SynProxyMode) -> u32 {
    match mode {
        SynProxyMode::Off => SYNPROXY_OFF,
        SynProxyMode::On => SYNPROXY_ON,
        SynProxyMode::Auto => SYNPROXY_AUTO,
    }
}

/// Owns `xdp_synproxy_*` and `xdp_quic_config` while L7 runs. Only `ditchddos-xdp attach` writes
/// what it detected about the kernel: `handshake_ready`, `rcv_wscale` and `features`.
#[derive(Debug)]
pub struct SynProxyController {
    maps: Arc<XdpMaps>,
    engine: ConfigEngine,
    mode: OperatingMode,
    under_attack: UnderAttack,
}

struct Observed {
    switch: AutoSwitch,
    last_syns: Option<u64>,
    last_pressure: Option<u64>,
    last_tick: Instant,
    ports_checked: Option<(Instant, Vec<u16>)>,
    key_rotated: Option<Instant>,
}

impl SynProxyController {
    #[must_use]
    pub fn new(maps: Arc<XdpMaps>, engine: ConfigEngine, mode: OperatingMode) -> Self {
        Self {
            maps,
            engine,
            mode,
            under_attack: UnderAttack::in_memory(),
        }
    }

    /// While any domain on the node is under attack, `xdp.under_attack.synproxy` forces it on.
    #[must_use]
    pub fn with_under_attack(mut self, under_attack: UnderAttack) -> Self {
        self.under_attack = under_attack;
        self
    }

    pub fn start(self) -> Option<tokio::task::JoinHandle<()>> {
        if !self.maps.has_proxy_maps() {
            warn!(
                missing = ?self.maps.missing_proxy_maps(),
                "The loaded ditchddos-l3 predates the SYN proxy and QUIC validation; attach a current ditchddos-l3 to use them"
            );
            return None;
        }
        let controller = Arc::new(self);
        Some(crate::supervise::spawn_critical(
            "SYN proxy key rotation",
            async move {
                let rng = SystemRandom::new();
                let mut observed = Observed {
                    switch: AutoSwitch::new(
                        controller.maps.synproxy().is_ok_and(|cell| cell.active),
                    ),
                    last_syns: None,
                    last_pressure: None,
                    last_tick: Instant::now(),
                    ports_checked: None,
                    key_rotated: None,
                };
                let mut ticks = tokio::time::interval(TICK);
                ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                loop {
                    ticks.tick().await;
                    let tick_controller = Arc::clone(&controller);
                    let rng_copy = rng.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        let outcome = tick_controller.tick(&mut observed, &rng_copy);
                        (observed, outcome)
                    })
                    .await;
                    match result {
                        Ok((next, outcome)) => {
                            observed = next;
                            if let Err(err) = outcome {
                                warn!(%err, "Failed to update the SYN proxy");
                            }
                        }
                        Err(err) => {
                            warn!(%err, "The SYN proxy task failed");
                            return;
                        }
                    }
                }
            },
        ))
    }

    fn tick(&self, observed: &mut Observed, rng: &SystemRandom) -> Result<(), XdpError> {
        let config = self.engine.snapshot();
        let synproxy = &config.xdp.synproxy;
        let now = Instant::now();
        let elapsed = now
            .duration_since(observed.last_tick)
            .as_secs_f64()
            .max(0.001);
        observed.last_tick = now;

        let syns = self.maps.synproxy_counters()?[SYNPROXY_STAT_SYN];
        let rate = observed.last_syns.map_or(0, |last| {
            (syns.saturating_sub(last) as f64 / elapsed) as u64
        });
        observed.last_syns = Some(syns);
        let pressure_total = std::fs::read_to_string(NETSTAT)
            .ok()
            .and_then(|text| listen_pressure(&text));
        let pressure = matches!(
            (observed.last_pressure, pressure_total),
            (Some(last), Some(now)) if now > last
        );
        observed.last_pressure = pressure_total;

        let forced = config.xdp.under_attack.synproxy == UnderAttackSynProxy::On
            && self.under_attack.proves_connections();
        let mode = if forced {
            SynProxyMode::On
        } else {
            synproxy.mode
        };
        let active = match mode {
            SynProxyMode::Off => false,
            SynProxyMode::On => true,
            SynProxyMode::Auto => observed.switch.step(rate, pressure, synproxy),
        };
        if mode != SynProxyMode::Auto {
            observed.switch = AutoSwitch::new(active);
        }

        let before = self.maps.synproxy()?;
        self.maps.update_synproxy(|cell| {
            cell.mode = mode_cell(mode);
            cell.active = active;
            cell.validated_ttl_secs = synproxy.validated_ttl_secs;
            cell.synack_max_pps = synproxy.synack_max_pps.min(LIMIT_MAX_PPS);
            cell.synack_burst = synproxy.synack_burst.min(LIMIT_MAX_BURST);
            cell.validated_syn_pps = synproxy.validated_syn_pps.min(LIMIT_MAX_PPS);
            cell.validated_syn_burst = synproxy.validated_syn_burst.min(LIMIT_MAX_BURST);
        })?;
        if before.active != active {
            info!(
                active,
                ?mode,
                under_attack = forced,
                syns_per_sec = rate,
                listen_pressure = pressure,
                kernel_support = before.handshake_ready,
                "Switched the XDP SYN proxy"
            );
        }
        if active && !before.handshake_ready && before.active != active {
            warn!(
                "This kernel or attach cannot complete cookie handshakes in BPF, so the SYN proxy runs as budget_only"
            );
        }

        if observed
            .key_rotated
            .is_none_or(|at| now.duration_since(at) >= KEY_ROTATION)
        {
            self.rotate_key(rng)?;
            observed.key_rotated = Some(now);
        }

        let wanted = listener_ports(&config, self.mode);
        let recheck = observed
            .ports_checked
            .as_ref()
            .is_none_or(|(at, ports)| *ports != wanted || now.duration_since(*at) >= PORT_RECHECK);
        if recheck {
            let changed = self.maps.write_synproxy_ports(&wanted)?;
            if changed > 0 {
                info!(ports = ?wanted, "Set the ports the XDP SYN proxy protects");
            }
            observed.ports_checked = Some((now, wanted));
        }

        self.maps.write_quic(&quic_cell(&config))?;
        Ok(())
    }

    /// The new key goes into the idle slot first; cookies issued with the other stay valid.
    fn rotate_key(&self, rng: &SystemRandom) -> Result<(), XdpError> {
        let cell = self.maps.synproxy()?;
        let next = 1 - (cell.key_slot & 1);
        let mut bytes = [0u8; 16];
        rng.fill(&mut bytes).map_err(|_| {
            XdpError::Map(std::io::Error::other(
                "no system randomness for a cookie key",
            ))
        })?;
        let key = (
            u64::from_ne_bytes(bytes[..8].try_into().expect("8")),
            u64::from_ne_bytes(bytes[8..].try_into().expect("8")) | 1,
        );
        self.maps.write_synproxy_key(next, key)?;
        self.maps.update_synproxy(|cell| cell.key_slot = next)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> SynProxyConfig {
        SynProxyConfig {
            auto_above_pps: 1000,
            auto_after_secs: 3,
            auto_off_after_secs: 5,
            ..SynProxyConfig::default()
        }
    }

    #[test]
    fn auto_turns_on_only_after_a_sustained_flood() {
        let config = config();
        let mut switch = AutoSwitch::default();

        assert!(!switch.step(5000, false, &config));
        assert!(!switch.step(5000, false, &config));
        assert!(!switch.step(10, false, &config), "a dip restarts the count");
        assert!(!switch.step(5000, false, &config));
        assert!(!switch.step(5000, false, &config));
        assert!(switch.step(5000, false, &config));
    }

    #[test]
    fn listen_queue_pressure_turns_it_on_at_once() {
        let mut switch = AutoSwitch::default();

        assert!(switch.step(0, true, &config()));
    }

    #[test]
    fn auto_turns_off_after_a_quiet_spell_below_half() {
        let config = config();
        let mut switch = AutoSwitch::new(true);

        for _ in 0..10 {
            assert!(
                switch.step(700, false, &config),
                "between half and the threshold holds"
            );
        }
        for _ in 0..4 {
            assert!(switch.step(100, false, &config));
        }
        assert!(
            switch.step(0, true, &config),
            "pressure restarts the quiet spell"
        );
        for _ in 0..4 {
            assert!(switch.step(100, false, &config));
        }
        assert!(!switch.step(100, false, &config));
    }

    #[test]
    fn pressure_counters_come_from_tcp_ext() {
        let netstat = "TcpExt: SyncookiesSent ListenOverflows ListenDrops TCPReqQFullDrop\n\
                       TcpExt: 9 3 7 2\n\
                       IpExt: InNoRoutes\n\
                       IpExt: 1\n";

        assert_eq!(listen_pressure(netstat), Some(5));
        assert_eq!(listen_pressure("IpExt: a\nIpExt: 1\n"), None);
    }

    #[test]
    fn protected_ports_are_the_reachable_listeners() {
        let mut config = DitchConfig::default();
        config.listeners.http_bind = "0.0.0.0:8080".to_string();
        config.listeners.https_bind = "[::]:8443".to_string();
        config.listeners.panel_bind = "127.0.0.1:8998".to_string();
        config.cluster.api_bind = "10.0.0.1:9443".to_string();
        config.metrics.enabled = false;

        assert_eq!(
            listener_ports(&config, OperatingMode::All),
            [8080, 8443, 9443]
        );
        assert_eq!(listener_ports(&config, OperatingMode::PanelOnly), [9443]);
        config.listeners.panel_bind = "0.0.0.0:8998".to_string();
        assert_eq!(
            listener_ports(&config, OperatingMode::PanelOnly),
            [8998, 9443]
        );
    }

    #[test]
    fn quic_validation_follows_the_https_listener() {
        let mut config = DitchConfig::default();
        config.listeners.https_bind = "0.0.0.0:8443".to_string();
        config.xdp.quic.initial_pps = 7;

        let cell = quic_cell(&config);

        assert!(cell.enabled);
        assert_eq!(cell.ports, [8443, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(cell.initial_pps, 7);
    }
}
