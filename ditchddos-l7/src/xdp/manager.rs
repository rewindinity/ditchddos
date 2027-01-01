use super::maps::{
    CidrRule, CidrWriter, PRESET_ASN, PRESET_GEOBLOCK, PRESET_MALICIOUS, PRESET_MANUAL_BLOCK,
    PRESET_NONE, XdpError, XdpMaps,
};
use super::{SetKind, SetSync, SyncStatus, XdpGuardValues, XdpLimitValues};
use crate::bans::{
    BanTarget, ManualBans, firewall_exempt_networks, guard_exempt_networks, is_too_broad,
};
use crate::challenge::unix_now;
use crate::config::{ConfigEngine, DitchConfig, MonitorVerifyMode, XdpConfig};
use crate::ipset::{
    IpSetCategory, IpSetManager, IpSetSnapshot, asn_set_name, read_networks_with, strip_cidr_suffix,
};
use crate::under_attack::UnderAttack;
use crate::xdp::{CIDR_SET_MANAGED, CIDR_SET_TRUSTED};
use ip_network::IpNetwork;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Expires manual subnets, which the trie keeps forever, puts back manual bans the LRU map evicted
/// or a CLI `unban` lifted, and limits a CLI `limit` changed under a configuration that sets them.
const MANUAL_CHECK_INTERVAL: Duration = Duration::from_secs(30);
/// Well inside the lease, so that one late tick does not send the filter back to the trie.
const HINT_RENEW_INTERVAL: Duration = Duration::from_secs(2);
const EPHEMERAL_RANGE: &str = "/proc/sys/net/ipv4/ip_local_port_range";
const DEFAULT_EPHEMERAL_FLOOR: u64 = 32_768;

/// The literal trusted proxies and the resolvers, which no list or ban drops.
const UNBANNED_SET: &str = "proxies-and-resolvers";

type Entry = (IpNetwork, CidrRule);
/// An entry and the index of the list it came from. Kept small: a bad-network list puts millions
/// of these in memory at once.
type Sourced = (IpNetwork, CidrRule, u32);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub written: usize,
    pub removed: usize,
    /// Prefixes left to an entry the sync does not own, such as a whitelist.
    pub kept_foreign: usize,
    pub too_broad: usize,
    /// The trie ran out of room.
    pub not_loaded: usize,
    /// The set was built in the idle tries and switched in whole.
    pub replaced: bool,
}

/// Mirrors the sets `config.json` marks for XDP into the tries by comparing the live tries with what
/// the configuration asks for, so nothing is remembered between runs: a restart removes what was
/// deselected meanwhile, and a prefix held by two sets survives losing one of them. A disabled
/// preset's prefixes stay out entirely, because one trie returns only the longest match, and a
/// disabled entry would hide a shorter entry of an enabled preset.
///
/// Uptime monitor sets go in as `pass` entries while a domain verifies monitors by address, so that
/// geoblocking cannot drop a monitor before the L7 fast path answers it.
///
/// Manual bans this node enforces go in too: subnets as managed trie entries, addresses as flagged
/// ban map entries, of which only those the list no longer holds are removed.
#[derive(Debug)]
pub struct XdpManager {
    maps: Arc<XdpMaps>,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    manual: ManualBans,
    under_attack: UnderAttack,
    /// What `ditchddos-xdp` had set before an attack tightened it, while no configuration owns it.
    before_attack: Mutex<Option<CliLimits>>,
    synced: Mutex<Option<Wanted>>,
    /// The list generation whose removals were last applied to the ban map.
    stored_generation: Mutex<Option<u64>>,
}

#[derive(Debug, Clone)]
struct CliLimits {
    limits: XdpLimitValues,
    guard: Option<XdpGuardValues>,
    amp_ports: Vec<u16>,
}

/// What the `ban` step of `defense.escalation` makes of a ban limit; 0 stays off.
pub(super) const fn ban_sooner(after: u64) -> u64 {
    after.div_ceil(4)
}

/// Manual subnets, the networks that pass the firewall and those only no list or ban drops, then the
/// proxy sets named as trusted proxies.
type Wanted = (
    XdpConfig,
    bool,
    u64,
    Vec<IpNetwork>,
    (Vec<IpNetwork>, Vec<IpNetwork>),
    Vec<String>,
);

impl XdpManager {
    #[must_use]
    pub fn new(
        maps: Arc<XdpMaps>,
        engine: ConfigEngine,
        ip_sets: IpSetManager,
        manual: ManualBans,
    ) -> Self {
        Self {
            maps,
            engine,
            ip_sets,
            manual,
            under_attack: UnderAttack::in_memory(),
            before_attack: Mutex::new(None),
            synced: Mutex::new(None),
            stored_generation: Mutex::new(None),
        }
    }

    /// While any domain on the node is under attack, `xdp.under_attack.limits` tightens the limits.
    #[must_use]
    pub fn with_under_attack(mut self, under_attack: UnderAttack) -> Self {
        self.under_attack = under_attack;
        self
    }

    /// Returns at once: the first sync runs in the background, while the pinned maps keep what the
    /// last run wrote.
    pub async fn start(self) -> Result<(), XdpError> {
        let manager = Arc::new(self);
        let mut config_changes = manager.engine.subscribe();
        let mut set_changes = manager.ip_sets.subscribe();
        let mut manual_changes = manager.manual.subscribe();
        let mut attack_changes = manager.under_attack.subscribe();

        let vouching = Arc::clone(&manager);
        crate::supervise::spawn_critical("XDP CIDR hint renewal", async move {
            let mut ticks = tokio::time::interval(HINT_RENEW_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticks.tick().await;
                if let Err(err) = vouching.maps.renew_cidr_hint() {
                    warn!(%err, "Failed to renew the XDP CIDR hint");
                }
                let maps = Arc::clone(&vouching.maps);
                let vouched = tokio::task::spawn_blocking(move || maps.vouch_prefix_bans_only());
                if let Ok(Err(err)) = vouched.await {
                    warn!(%err, "Failed to check the XDP IPv6 bans for single addresses");
                }
            }
        });

        // The pinned maps keep filtering with what the last run wrote, so the listeners need not
        // wait for this: with millions of prefixes the trie walk alone takes tens of seconds.
        crate::supervise::spawn_critical("XDP set and ban sync", async move {
            info!("Syncing the XDP sets with this node's lists");
            let first = Arc::clone(&manager);
            match tokio::task::spawn_blocking(move || first.sync_and_log()).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => error!(%err, "Failed to sync the XDP sets"),
                Err(err) => error!(%err, "The XDP sync task failed"),
            }
            let mut ticks = tokio::time::interval(MANUAL_CHECK_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticks.tick().await;
            loop {
                let changed = tokio::select! {
                    changed = config_changes.changed() => changed,
                    changed = set_changes.changed() => changed,
                    changed = manual_changes.changed() => changed,
                    changed = attack_changes.changed() => changed,
                    _ = ticks.tick() => Ok(()),
                };
                if changed.is_err() {
                    return;
                }

                let manager = Arc::clone(&manager);
                let synced = tokio::task::spawn_blocking(move || manager.sync_and_log()).await;
                match synced {
                    Ok(Ok(())) => {}
                    Ok(Err(err)) => error!(%err, "Failed to sync the XDP sets"),
                    Err(err) => error!(%err, "The XDP sync task failed"),
                }
            }
        });
        Ok(())
    }

    fn sync_and_log(&self) -> Result<(), XdpError> {
        let started = Instant::now();
        self.maps
            .set_internal_interfaces(&self.engine.load().xdp.internal_interfaces);
        if let Err(err) = self.sync_limits() {
            error!(%err, "Failed to write the XDP limits");
        }
        let stored = self.sync_stored_bans()?;
        if stored.written > 0 || stored.removed > 0 {
            info!(?stored, "Synced the manual bans of this node");
        }
        if let Some(report) = self.sync()? {
            info!(
                ?report,
                elapsed_ms = started.elapsed().as_millis(),
                "Synced the XDP sets"
            );
            if report.not_loaded > 0 {
                error!(
                    not_loaded = report.not_loaded,
                    "The XDP CIDR map is full, so part of the selected sets is not being blocked"
                );
            }
        }
        Ok(())
    }

    /// Returns `None` when neither the XDP settings, the sets nor the live manual subnets changed.
    /// Runs blocking syscalls.
    pub fn sync(&self) -> Result<Option<SyncReport>, XdpError> {
        let mut synced = self.synced.lock().expect("sync lock");
        let config = self.engine.snapshot();
        let sets = self.ip_sets.snapshot();
        let monitors = monitors_pass_by_address(&config);
        let mut subnets: Vec<IpNetwork> = self
            .manual
            .active(&config.node_id, unix_now())
            .into_iter()
            .filter_map(|ban| match ban.target {
                BanTarget::Network(network) => Some(network),
                BanTarget::Address(_) => None,
            })
            .collect();
        subnets.sort_unstable();
        let trusted = firewall_exempt_networks(&config);
        let mut unbanned = guard_exempt_networks(&config, &crate::bans::system_resolvers());
        unbanned.retain(|network| trusted.binary_search(network).is_err());
        let wanted = (
            config.xdp.clone(),
            monitors,
            sets.generation(),
            subnets,
            (trusted, unbanned),
            trusted_proxy_sets(&config),
        );
        if synced.as_ref() == Some(&wanted) {
            return Ok(None);
        }

        // Off before the trie changes and on after it, so that a preset never acts on a partial
        // set: turning one off takes effect at once, however long its prefixes take to remove.
        self.maps.disable_presets(&config.xdp)?;
        let report = self.reconcile(
            &config.xdp,
            monitors,
            &sets,
            &wanted.3,
            (&wanted.4.0, &wanted.4.1, &wanted.5),
        );
        self.maps.apply_presets(&config.xdp)?;

        let report = report?;
        *synced = Some(wanted);
        Ok(Some(report))
    }

    /// Rewrites only what differs, so a CLI change is undone at the next check only where the
    /// configuration decides that field.
    pub fn sync_limits(&self) -> Result<(), XdpError> {
        let config = self.engine.load();
        let configured = config.xdp.effective_limits();
        let tighter = config
            .xdp
            .under_attack
            .limits
            .as_ref()
            .filter(|_| self.under_attack.tightens_limits());
        let sooner = self.under_attack.bans_sooner();
        let ban_prefix = config.ipv6.client_prefix;

        let mut held = self.before_attack.lock().expect("limits lock");
        if configured.is_some() {
            *held = None;
        } else if tighter.is_some() || sooner {
            if held.is_none() {
                *held = Some(CliLimits {
                    limits: XdpLimitValues {
                        v6_ban_prefix: u64::from(ban_prefix),
                        ..self.maps.limits()?
                    },
                    guard: self.maps.guard()?,
                    amp_ports: self.maps.amp_ports()?,
                });
            }
        } else if let Some(before) = held.as_ref() {
            self.write_cli_limits(before)?;
            *held = None;
            info!("Put back the XDP limits from before the attack");
        }

        if let (None, Some(before)) = (tighter, held.as_ref()) {
            let mut sooner = before.clone();
            if let Some(guard) = &mut sooner.guard {
                guard.ban_after = ban_sooner(guard.ban_after);
            }
            self.write_cli_limits(&sooner)?;
        }
        drop(held);

        let limits = match (configured, tighter) {
            (configured, Some(tighter)) => Some(tighter.apply(&configured.unwrap_or_default())),
            (configured, None) => configured,
        };
        let Some(mut limits) = limits else {
            // The CLI owns the other fields then, but only L7 knows the prefix its bans cover.
            let mut current = self.maps.limits()?;
            if current.v6_ban_prefix != u64::from(ban_prefix) {
                current.v6_ban_prefix = u64::from(ban_prefix);
                self.maps.write_limits(&current)?;
            }
            return Ok(());
        };
        if sooner {
            limits.auto_ban_after = ban_sooner(limits.auto_ban_after);
        }
        let values = XdpLimitValues::from_config(&limits, ephemeral_port_floor(), ban_prefix);
        let rewritten = self.maps.write_limits(&values)?;
        let guard = self
            .maps
            .write_guard(&XdpGuardValues::from_config(&limits))?;
        let ports = self.maps.write_amp_ports(&limits.amp_ports)?;
        if rewritten || guard || ports > 0 {
            info!(
                limits = rewritten,
                guard,
                amp_ports = ports,
                "Wrote the XDP limits from the configuration"
            );
        }
        Ok(())
    }

    fn write_cli_limits(&self, values: &CliLimits) -> Result<(), XdpError> {
        self.maps.write_limits(&values.limits)?;
        if let Some(guard) = &values.guard {
            self.maps.write_guard(guard)?;
        }
        self.maps.write_amp_ports(&values.amp_ports)?;
        Ok(())
    }

    /// Writes every manual address ban this node enforces, and removes the flagged ones the list
    /// dropped. The removal walks the whole map, so it runs only when the list changed.
    pub fn sync_stored_bans(&self) -> Result<SyncReport, XdpError> {
        let mut applied = self.stored_generation.lock().expect("stored lock");
        let generation = self.manual.generation();
        let config = self.engine.snapshot();
        let now = unix_now();
        let mut report = SyncReport::default();

        let mut wanted = HashSet::new();
        for ban in self.manual.active(&config.node_id, now) {
            if let BanTarget::Address(ip) = ban.target {
                wanted.insert(ip);
                report.written += usize::from(self.maps.put_stored_ban(ip, ban.expires_at, now)?);
            }
        }

        if *applied != Some(generation) {
            for ip in self.maps.stored_ban_addresses() {
                if !wanted.contains(&ip) {
                    report.removed += usize::from(self.maps.remove_ban(ip)?);
                }
            }
            *applied = Some(generation);
        }
        Ok(report)
    }

    fn reconcile(
        &self,
        config: &XdpConfig,
        monitors: bool,
        sets: &IpSetSnapshot,
        manual_subnets: &[IpNetwork],
        (trusted, unbanned, proxy_sets): (&[IpNetwork], &[IpNetwork], &[String]),
    ) -> Result<SyncReport, XdpError> {
        // Trusted first, so that no list or ban at the same prefix shuts the administrator out;
        // then an operator's block, so that it wins a prefix it shares with any list.
        let trusted_rule = CidrRule::trust(CIDR_SET_TRUSTED);
        let unbanned_rule = CidrRule::trust(managed_set_id(PRESET_NONE, UNBANNED_SET));
        let manual_rule = CidrRule::drop(
            PRESET_MANUAL_BLOCK,
            managed_set_id(PRESET_MANUAL_BLOCK, "manual"),
        );
        let mut reports = vec![
            SetSync::new("trusted", SetKind::Trusted, true),
            SetSync::new(UNBANNED_SET, SetKind::Trusted, true),
            SetSync::new("manual", SetKind::Manual, true),
        ];
        reports[0].prefixes = trusted.len();
        reports[1].prefixes = unbanned.len();
        reports[2].prefixes = manual_subnets.len();
        let (mut selected, idle) = selected_sets(config, monitors, sets);
        selected.splice(0..0, selected_proxy_sets(proxy_sets, sets));
        // Streamed straight into one buffer, and the live trie walked only after, so a
        // bad-network list is never held twice.
        let mut all: Vec<Sourced> = trusted
            .iter()
            .map(|network| (*network, trusted_rule, 0))
            .chain(unbanned.iter().map(|network| (*network, unbanned_rule, 1)))
            .chain(
                manual_subnets
                    .iter()
                    .map(|network| (*network, manual_rule, 2)),
            )
            .collect();
        let mut unreadable = Vec::new();
        for set in selected {
            let list = u32::try_from(reports.len()).unwrap_or(u32::MAX);
            let mut report = SetSync::new(&set.name, set.kind, true);
            let start = all.len();
            match read_networks_with(&set.path, |network| all.push((network, set.rule, list))) {
                Ok(count) => report.prefixes = count,
                // The same as a failed reload: a list that cannot be read must not lift its blocks.
                Err(err) => {
                    warn!(%err, set = set.name, "Keeping the loaded prefixes of an unreadable set");
                    all.truncate(start);
                    report.error = Some(err.to_string());
                    unreadable.push((set.rule, list));
                }
            }
            reports.push(report);
        }

        let mut writer = self.maps.cidr_writer()?;
        // Before the walk, so that a bit set by an insert outside this process is kept.
        let hint_before = self.maps.cidr_hint_snapshot();
        let mut actual = writer.entries()?;
        actual.sort_unstable_by_key(|(network, _)| *network);
        for (rule, list) in unreadable {
            let start = all.len();
            all.extend(
                actual
                    .iter()
                    .filter(|(_, held)| *held == rule)
                    .map(|(network, _)| (*network, rule, list)),
            );
            reports[list as usize].prefixes = all.len() - start;
        }

        let merged = merge_sorted(all, reports.len(), &[trusted_rule, unbanned_rule]);
        for (report, (too_broad, shadowed)) in reports
            .iter_mut()
            .zip(merged.too_broad.iter().zip(&merged.shadowed))
        {
            report.too_broad = *too_broad;
            report.shadowed = *shadowed;
        }
        let plan = plan_changes(&actual, &merged.desired);
        let replace = writer.can_replace()
            && worth_replacing(plan.write.len() + plan.remove.len(), merged.desired.len());
        // Not the sync's to drop, so they move to the new tries with it.
        let foreign: Vec<Entry> = if replace {
            actual
                .iter()
                .filter(|(_, rule)| !rule.is_managed())
                .copied()
                .collect()
        } else {
            Vec::new()
        };
        let unmanaged: Vec<IpNetwork> = actual
            .iter()
            .filter(|(_, rule)| !rule.is_managed())
            .map(|(network, _)| *network)
            .collect();
        self.maps.remember_l3_whitelist(
            actual
                .iter()
                .filter(|(_, rule)| rule.exempts() && !rule.is_managed())
                .map(|(network, _)| *network)
                .collect(),
        );
        drop(actual);
        for (_, _, list) in &merged.desired {
            reports[*list as usize].loaded += 1;
        }
        for list in &plan.kept_foreign {
            reports[*list as usize].kept_foreign += 1;
            reports[*list as usize].loaded -= 1;
        }
        let mut report = SyncReport {
            kept_foreign: plan.kept_foreign.len(),
            too_broad: merged.too_broad.iter().sum(),
            ..SyncReport::default()
        };
        if replace {
            self.replace(
                &mut writer,
                &merged.desired,
                &foreign,
                &plan,
                &mut report,
                &mut reports,
            )?;
        } else {
            self.apply(&writer, &merged.desired, plan, &mut report, &mut reports)?;
        }
        // Prefixes that left keep their bits until this, which costs only a trie lookup.
        if let Some(before) = hint_before
            && (report.removed > 0 || report.replaced || self.maps.cidr_hint_built() == Some(false))
            && let Err(err) = self.maps.rewrite_cidr_hint(
                &before,
                merged
                    .desired
                    .iter()
                    .map(|(network, _, _)| *network)
                    .chain(unmanaged),
            )
        {
            warn!(%err, "Failed to rewrite the XDP CIDR hint, so the filter keeps to the trie");
        }
        drop(writer);

        reports.extend(idle);
        self.maps.record_sync(SyncStatus {
            at: unix_now(),
            sets: reports,
            removed: report.removed,
        });
        Ok(report)
    }

    /// Writes come first, so that replacing a list never leaves a gap in it.
    fn apply(
        &self,
        writer: &CidrWriter<'_>,
        desired: &[Sourced],
        plan: Plan,
        report: &mut SyncReport,
        sets: &mut [SetSync],
    ) -> Result<(), XdpError> {
        let mut pending = Self::write_until_full(writer, desired, &plan.write, report, sets)?;
        for network in plan.remove {
            report.removed += usize::from(writer.remove(network)?);
        }
        pending = Self::write_until_full(writer, desired, pending, report, sets)?;
        Self::count_not_loaded(desired, pending, report, sets);
        Ok(())
    }

    /// Packets keep to the old set until the new one is whole, and the prefixes that left it cost
    /// no deletes.
    fn replace(
        &self,
        writer: &mut CidrWriter<'_>,
        desired: &[Sourced],
        foreign: &[Entry],
        plan: &Plan,
        report: &mut SyncReport,
        sets: &mut [SetSync],
    ) -> Result<(), XdpError> {
        writer.stage()?;
        for (network, rule) in foreign {
            writer.insert(*network, *rule)?;
        }
        let writes: Vec<u32> = desired
            .iter()
            .enumerate()
            .filter(|(_, (network, _, _))| {
                foreign
                    .binary_search_by_key(network, |(held, _)| *held)
                    .is_err()
            })
            .map(|(index, _)| u32::try_from(index).unwrap_or(u32::MAX))
            .collect();
        let mut rebuilt = SyncReport::default();
        let mut rebuilt_sets = sets.to_vec();
        let pending =
            Self::write_until_full(writer, desired, &writes, &mut rebuilt, &mut rebuilt_sets)?;
        Self::count_not_loaded(desired, pending, report, sets);
        writer.switch()?;
        // As after a sync in place, `written` names what is new, not all that the rebuild wrote.
        let loaded_below = pending.first().copied().unwrap_or(u32::MAX);
        for index in plan.write.iter().filter(|index| **index < loaded_below) {
            report.written += 1;
            sets[desired[*index as usize].2 as usize].written += 1;
        }
        report.removed = plan.remove.len();
        report.replaced = true;
        Ok(())
    }

    fn count_not_loaded(
        desired: &[Sourced],
        pending: &[u32],
        report: &mut SyncReport,
        sets: &mut [SetSync],
    ) {
        report.not_loaded = pending.len();
        for index in pending {
            let list = desired[*index as usize].2 as usize;
            sets[list].not_loaded += 1;
            sets[list].loaded -= 1;
        }
    }

    fn write_until_full<'a>(
        writer: &CidrWriter<'_>,
        desired: &[Sourced],
        writes: &'a [u32],
        report: &mut SyncReport,
        sets: &mut [SetSync],
    ) -> Result<&'a [u32], XdpError> {
        for (at, index) in writes.iter().enumerate() {
            let (network, rule, list) = desired[*index as usize];
            match writer.insert(network, rule) {
                Ok(()) => {
                    report.written += 1;
                    sets[list as usize].written += 1;
                }
                Err(XdpError::Map(err)) if err.raw_os_error() == Some(libc::ENOSPC) => {
                    return Ok(&writes[at..]);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(&[])
    }
}

impl SetSync {
    fn new(name: &str, kind: SetKind, preset_enabled: bool) -> Self {
        Self {
            name: name.to_owned(),
            kind,
            preset_enabled,
            missing: false,
            prefixes: 0,
            loaded: 0,
            written: 0,
            shadowed: 0,
            too_broad: 0,
            kept_foreign: 0,
            not_loaded: 0,
            error: None,
        }
    }
}

/// The floor of the range this host picks ephemeral ports from, as `ditchddos-xdp attach` reads it.
pub(super) fn ephemeral_port_floor() -> u64 {
    std::fs::read_to_string(EPHEMERAL_RANGE)
        .ok()
        .and_then(|range| range.split_whitespace().next()?.parse().ok())
        .filter(|floor| *floor > 0)
        .unwrap_or(DEFAULT_EPHEMERAL_FLOOR)
}

struct SelectedSet {
    name: String,
    path: PathBuf,
    rule: CidrRule,
    kind: SetKind,
}

/// Stable across restarts and across other sets coming and going, which spares rewriting a list when
/// only its neighbours changed. A collision costs nothing but attribution.
fn managed_set_id(preset: u8, name: &str) -> u16 {
    let hash = name
        .bytes()
        .fold(0x811c_9dc5_u32 ^ u32::from(preset), |hash, byte| {
            (hash ^ u32::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0193)
        });
    let id = CIDR_SET_MANAGED | ((hash ^ (hash >> 16)) & 0x7fff) as u16;
    // Only the administrator's networks may carry the id that passes the firewall.
    if id == CIDR_SET_TRUSTED { id ^ 1 } else { id }
}

/// `ua_only` trusts any address, so its monitors get no address whitelisted at L3.
pub(crate) fn monitors_pass_by_address(config: &DitchConfig) -> bool {
    config.domains.iter().any(|domain| {
        let monitor = &domain.uptime_monitor;
        monitor.enabled
            && matches!(
                monitor.verify_mode,
                MonitorVerifyMode::IpOnly | MonitorVerifyMode::IpAndUa
            )
    })
}

/// The names in `listeners.trusted_proxies` that are not networks, as the client resolver reads them.
fn trusted_proxy_sets(config: &DitchConfig) -> Vec<String> {
    let mut names: Vec<String> = config
        .listeners
        .trusted_proxies
        .iter()
        .map(|entry| entry.trim())
        .filter(|entry| crate::ipset::parse_cidr_entry(entry).is_none())
        .map(|entry| strip_cidr_suffix(entry).to_ascii_lowercase())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

fn selected_proxy_sets(names: &[String], sets: &IpSetSnapshot) -> Vec<SelectedSet> {
    sets.sets()
        .iter()
        .filter(|set| {
            set.category == IpSetCategory::Proxies
                && names.iter().any(|name| set.name.eq_ignore_ascii_case(name))
        })
        .map(|set| SelectedSet {
            name: set.name.clone(),
            path: set.path.clone(),
            rule: CidrRule::trust(managed_set_id(PRESET_NONE, &set.name)),
            kind: SetKind::Trusted,
        })
        .collect()
}

/// Monitors and ASN `pass` sets sort first, so that a prefix they share with a blocklist stays
/// reachable. Malicious sets come next, then ASN sets, so that each names a prefix it shares with a
/// broader kind of list. Also returns, for the report, the listed sets that are missing or whose
/// preset is off. Pass sets are written as `trust`, because their ranges can be spoofed: they skip
/// the lists and bans, not the SYN proxy, the buckets or the stateless checks.
fn selected_sets(
    config: &XdpConfig,
    monitors: bool,
    sets: &IpSetSnapshot,
) -> (Vec<SelectedSet>, Vec<SetSync>) {
    let mut selected: Vec<SelectedSet> = sets
        .sets()
        .iter()
        .filter(|set| monitors && set.category == IpSetCategory::Uptime)
        .map(|set| SelectedSet {
            name: set.name.clone(),
            path: set.path.clone(),
            rule: CidrRule::trust(managed_set_id(PRESET_NONE, &set.name)),
            kind: SetKind::Uptime,
        })
        .collect();
    selected.sort_by(|a, b| a.name.cmp(&b.name));
    let mut idle = Vec::new();

    for (enabled, names, category, preset, kind) in [
        (
            true,
            &config.xdp_asn_pass_sets,
            IpSetCategory::Asn,
            PRESET_NONE,
            SetKind::AsnPass,
        ),
        (
            true,
            &config.xdp_geoblock_pass_sets,
            IpSetCategory::GeoIp,
            PRESET_GEOBLOCK,
            SetKind::GeoipPass,
        ),
        (
            true,
            &config.xdp_malicious_pass_sets,
            IpSetCategory::Malicious,
            PRESET_MALICIOUS,
            SetKind::MaliciousPass,
        ),
        (
            config.preset_malicious,
            &config.xdp_malicious_sets,
            IpSetCategory::Malicious,
            PRESET_MALICIOUS,
            SetKind::Malicious,
        ),
        (
            config.preset_asn,
            &config.xdp_asn_sets,
            IpSetCategory::Asn,
            PRESET_ASN,
            SetKind::Asn,
        ),
        (
            config.preset_geoblock,
            &config.xdp_geoblock_sets,
            IpSetCategory::GeoIp,
            PRESET_GEOBLOCK,
            SetKind::Geoip,
        ),
    ] {
        let first = selected.len();
        for name in names {
            let wanted = match category {
                IpSetCategory::Asn => asn_set_name(name).unwrap_or_else(|| name.clone()),
                _ => strip_cidr_suffix(name).to_owned(),
            };
            let set = sets
                .sets()
                .iter()
                .find(|set| set.category == category && set.name.eq_ignore_ascii_case(&wanted));
            let rule = |set_name: &str| match kind {
                SetKind::AsnPass => CidrRule::trust(managed_set_id(PRESET_ASN, set_name)),
                SetKind::GeoipPass | SetKind::MaliciousPass => {
                    CidrRule::trust(managed_set_id(preset, set_name))
                }
                _ => CidrRule::drop(preset, managed_set_id(preset, set_name)),
            };
            match set {
                Some(set) if enabled => selected.push(SelectedSet {
                    name: set.name.clone(),
                    path: set.path.clone(),
                    rule: rule(&set.name),
                    kind,
                }),
                Some(set) => idle.push(SetSync::new(&set.name, kind, false)),
                None => {
                    if enabled {
                        warn!(set = %name, "No IP set with this name is loaded for XDP");
                    }
                    let mut missing = SetSync::new(&wanted, kind, enabled);
                    missing.missing = true;
                    idle.push(missing);
                }
            }
        }
        selected[first..].sort_by(|a, b| a.name.cmp(&b.name));
    }
    (selected, idle)
}

#[derive(Debug, Default)]
struct Merged {
    desired: Vec<Sourced>,
    too_broad: Vec<usize>,
    shadowed: Vec<usize>,
}

#[cfg(test)]
fn merge_sets(lists: Vec<(CidrRule, Vec<IpNetwork>)>) -> Merged {
    let count = lists.len();
    let mut all = Vec::new();
    for (list, (rule, networks)) in lists.into_iter().enumerate() {
        let list = u32::try_from(list).unwrap_or(u32::MAX);
        all.extend(networks.into_iter().map(|network| (network, rule, list)));
    }
    merge_sorted(all, count, &[CidrRule::trust(CIDR_SET_TRUSTED)])
}

fn covers(outer: &IpNetwork, inner: &IpNetwork) -> bool {
    outer.netmask() <= inner.netmask() && outer.contains(inner.network_address())
}

/// One entry per prefix, from the first list that holds it. Counts are per list. Filtered in
/// place, since a second copy of a bad-network list would double what a sync holds in memory.
///
/// The filter obeys the longest match, so an entry inside a network of a `shielding` rule would
/// shut out part of it and is left out as well, unless an operator blocked it by hand.
fn merge_sorted(mut all: Vec<Sourced>, lists: usize, shielding: &[CidrRule]) -> Merged {
    let mut too_broad = vec![0; lists];
    let mut shadowed = vec![0; lists];
    all.sort_unstable_by_key(|(network, _, list)| (*network, *list));

    let mut previous = None;
    // A network sorts ahead of those inside it, so the last outermost one is all there is to check.
    let mut shield: Option<IpNetwork> = None;
    all.retain(|(network, rule, list)| {
        let list = *list as usize;
        if previous == Some(*network) {
            shadowed[list] += 1;
            return false;
        }
        previous = Some(*network);
        if is_too_broad(network) {
            too_broad[list] += 1;
            return false;
        }
        let shielded = shield.is_some_and(|outer| covers(&outer, network));
        if shielded && rule.set_id != CIDR_SET_TRUSTED && rule.preset_id != PRESET_MANUAL_BLOCK {
            shadowed[list] += 1;
            return false;
        }
        if !shielded && shielding.contains(rule) {
            shield = Some(*network);
        }
        true
    });
    all.shrink_to_fit();
    Merged {
        desired: all,
        too_broad,
        shadowed,
    }
}

/// A rebuild writes every prefix and holds the set twice until the switch, so it is chosen only
/// when the sync would rewrite most of the set anyway.
fn worth_replacing(changes: usize, desired: usize) -> bool {
    changes > 0 && changes.saturating_mul(2) >= desired
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    /// Indices into the desired entries.
    write: Vec<u32>,
    remove: Vec<IpNetwork>,
    /// The lists of the desired entries left to a foreign one.
    kept_foreign: Vec<u32>,
}

/// Both slices are sorted, with one entry per prefix.
fn plan_changes(actual: &[Entry], desired: &[Sourced]) -> Plan {
    let mut plan = Plan::default();
    let mut actual = actual.iter().peekable();
    let mut desired = desired
        .iter()
        .enumerate()
        .map(|(index, entry)| (u32::try_from(index).unwrap_or(u32::MAX), entry))
        .peekable();

    loop {
        let order = match (actual.peek(), desired.peek()) {
            (Some(have), Some((_, want))) => have.0.cmp(&want.0),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => return plan,
        };

        match order {
            Ordering::Less => {
                if let Some((network, rule)) = actual.next()
                    && rule.is_managed()
                {
                    plan.remove.push(*network);
                }
            }
            Ordering::Greater => plan.write.extend(desired.next().map(|(index, _)| index)),
            Ordering::Equal => {
                if let (Some(have), Some((index, want))) = (actual.next(), desired.next()) {
                    if !have.1.is_managed() {
                        plan.kept_foreign.push(want.2);
                    } else if have.1 != want.1 {
                        plan.write.push(index);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::CIDR_ACTION_TRUST;

    const GEO: CidrRule = CidrRule::drop(PRESET_GEOBLOCK, CIDR_SET_MANAGED | 1);
    const OTHER_GEO: CidrRule = CidrRule::drop(PRESET_GEOBLOCK, CIDR_SET_MANAGED | 2);
    const BAD: CidrRule = CidrRule::drop(PRESET_MALICIOUS, CIDR_SET_MANAGED | 3);
    const OPERATOR_DROP: CidrRule = CidrRule::drop(PRESET_GEOBLOCK, 5);
    const WHITELIST: CidrRule = CidrRule::pass(0);

    fn network(raw: &str) -> IpNetwork {
        raw.parse().expect("network")
    }

    fn sorted(entries: &[(&str, CidrRule)]) -> Vec<Entry> {
        let mut entries: Vec<Entry> = entries
            .iter()
            .map(|(raw, rule)| (network(raw), *rule))
            .collect();
        entries.sort_unstable_by_key(|(network, _)| *network);
        entries
    }

    fn from_list(entries: &[(&str, CidrRule)], list: u32) -> Vec<Sourced> {
        sorted(entries)
            .into_iter()
            .map(|(network, rule)| (network, rule, list))
            .collect()
    }

    #[test]
    fn a_set_is_rebuilt_only_when_most_of_it_changes() {
        assert!(worth_replacing(1, 1));
        assert!(worth_replacing(500, 1000));
        assert!(worth_replacing(3, 0));
        assert!(!worth_replacing(499, 1000));
        assert!(!worth_replacing(0, 0));
    }

    #[test]
    fn nothing_changes_when_the_trie_already_matches() {
        let same = [("192.0.2.0/24", GEO), ("2001:db8::/32", BAD)];

        assert_eq!(
            plan_changes(&sorted(&same), &from_list(&same, 0)),
            Plan::default()
        );
    }

    #[test]
    fn missing_prefixes_are_written_and_deselected_ones_removed() {
        let actual = sorted(&[("192.0.2.0/24", GEO), ("198.51.100.0/24", GEO)]);
        let desired = from_list(&[("192.0.2.0/24", GEO), ("203.0.113.0/24", BAD)], 0);

        let plan = plan_changes(&actual, &desired);

        assert_eq!(plan.write, [1], "203.0.113.0/24");
        assert_eq!(plan.remove, [network("198.51.100.0/24")]);
    }

    #[test]
    fn a_prefix_moves_to_the_set_that_still_holds_it() {
        let actual = sorted(&[("192.0.2.0/24", GEO)]);
        let desired = from_list(&[("192.0.2.0/24", OTHER_GEO)], 1);

        let plan = plan_changes(&actual, &desired);

        assert_eq!(plan.write, [0]);
        assert!(plan.remove.is_empty());
    }

    #[test]
    fn entries_the_sync_does_not_own_are_never_touched() {
        let actual = sorted(&[
            ("10.0.0.0/8", WHITELIST),
            ("192.0.2.0/24", OPERATOR_DROP),
            ("198.51.100.0/24", WHITELIST),
        ]);
        let desired = from_list(&[("10.0.0.0/8", BAD)], 2);

        let plan = plan_changes(&actual, &desired);

        assert!(plan.write.is_empty());
        assert!(plan.remove.is_empty());
        assert_eq!(
            plan.kept_foreign,
            [2],
            "counted against the list that wanted it"
        );
    }

    #[test]
    fn a_prefix_in_two_lists_goes_to_the_first() {
        let shared = network("192.0.2.0/24");

        let merged = merge_sets(vec![(BAD, vec![shared]), (GEO, vec![shared])]);

        assert_eq!(merged.desired, [(shared, BAD, 0)]);
        assert_eq!(merged.shadowed, [0, 1], "the later list lost it");
    }

    #[test]
    fn a_list_earlier_in_order_wins_however_the_networks_sort() {
        let lists = vec![
            (BAD, vec![network("203.0.113.0/24")]),
            (
                GEO,
                vec![network("192.0.2.0/24"), network("203.0.113.0/24")],
            ),
        ];

        let merged = merge_sets(lists);

        assert_eq!(
            merged.desired,
            [
                (network("192.0.2.0/24"), GEO, 1),
                (network("203.0.113.0/24"), BAD, 0)
            ]
        );
    }

    #[test]
    fn no_list_cuts_a_hole_into_a_trusted_network() {
        let trusted = CidrRule::trust(CIDR_SET_TRUSTED);
        let manual = CidrRule::drop(PRESET_MANUAL_BLOCK, 0x8005);
        let merged = merge_sets(vec![
            (
                trusted,
                vec![network("10.1.0.0/16"), network("2001:db8::/48")],
            ),
            (manual, vec![network("10.1.9.0/24")]),
            (
                BAD,
                vec![
                    network("10.0.0.0/12"),
                    network("10.1.2.0/24"),
                    network("10.1.9.9/32"),
                    network("10.2.0.0/24"),
                    network("2001:db8:0:1::/64"),
                    network("2001:db8:1::/64"),
                ],
            ),
        ]);
        let kept: Vec<_> = merged
            .desired
            .iter()
            .map(|(network, rule, _)| (*network, *rule))
            .collect();
        assert_eq!(
            kept,
            [
                (network("10.0.0.0/12"), BAD),
                (network("10.1.0.0/16"), trusted),
                (network("10.1.9.0/24"), manual),
                (network("10.2.0.0/24"), BAD),
                (network("2001:db8::/48"), trusted),
                (network("2001:db8:1::/64"), BAD),
            ]
        );
        assert_eq!(merged.shadowed, [0, 0, 3]);
    }

    #[test]
    fn only_the_administrators_networks_carry_the_id_that_passes_the_firewall() {
        // What every earlier release wrote for them, which the filter relies on.
        let hash = "trusted".bytes().fold(0x811c_9dc5_u32, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        });
        assert_eq!(
            CIDR_SET_MANAGED | ((hash ^ (hash >> 16)) & 0x7fff) as u16,
            CIDR_SET_TRUSTED
        );
        assert_ne!(managed_set_id(PRESET_NONE, "trusted"), CIDR_SET_TRUSTED);
        assert_ne!(managed_set_id(PRESET_NONE, UNBANNED_SET), CIDR_SET_TRUSTED);
    }

    #[test]
    fn prefixes_too_broad_for_a_kernel_drop_are_refused() {
        let lists = vec![(
            BAD,
            ["0.0.0.0/0", "128.0.0.0/1", "10.0.0.0/7", "::/0", "2000::/3"]
                .map(network)
                .to_vec(),
        )];

        let merged = merge_sets(lists);

        assert!(merged.desired.is_empty());
        assert_eq!(merged.too_broad, [5]);
    }

    #[test]
    fn the_broadest_real_allocations_are_accepted() {
        let lists = vec![(BAD, ["1.0.0.0/8", "2a00::/12"].map(network).to_vec())];

        let merged = merge_sets(lists);

        assert_eq!(merged.desired.len(), 2);
        assert_eq!(merged.too_broad, [0]);
    }

    #[test]
    fn monitors_pass_at_l3_only_where_their_address_is_what_is_verified() {
        let config = |enabled, verify_mode| {
            let mut domain: crate::config::DomainConfig =
                serde_json::from_value(serde_json::json!({
                    "domain": "example.com",
                    "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
                }))
                .expect("domain config");
            domain.uptime_monitor.enabled = enabled;
            domain.uptime_monitor.verify_mode = verify_mode;
            DitchConfig {
                domains: vec![domain],
                ..DitchConfig::default()
            }
        };

        assert!(monitors_pass_by_address(&config(
            true,
            MonitorVerifyMode::IpOnly
        )));
        assert!(monitors_pass_by_address(&config(
            true,
            MonitorVerifyMode::IpAndUa
        )));
        assert!(!monitors_pass_by_address(&config(
            true,
            MonitorVerifyMode::UaOnly
        )));
        assert!(!monitors_pass_by_address(&config(
            false,
            MonitorVerifyMode::IpOnly
        )));
        assert!(!monitors_pass_by_address(&DitchConfig::default()));
    }

    #[tokio::test]
    async fn proxy_sets_named_as_trusted_proxies_are_selected_as_trust() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        for name in ["edge.cidr", "other.cidr"] {
            std::fs::write(layout.ipsets_proxies_dir().join(name), "203.0.113.0/24\n")
                .expect("write set");
        }
        let sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets")
            .snapshot();
        let mut config = DitchConfig::default();
        config.listeners.trusted_proxies =
            vec!["198.51.100.0/24".to_string(), " Edge.cidr ".to_string()];

        let names = trusted_proxy_sets(&config);
        assert_eq!(names, ["edge"]);
        let selected = selected_proxy_sets(&names, &sets);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "edge");
        assert_eq!(selected[0].kind, SetKind::Trusted);
        assert_eq!(
            selected[0].rule,
            CidrRule::trust(managed_set_id(PRESET_NONE, "edge"))
        );
    }

    #[tokio::test]
    async fn monitor_sets_are_selected_as_pass_entries_ahead_of_blocklists() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        let write = |dir: &std::path::Path, name: &str| {
            std::fs::write(dir.join(name), "192.0.2.0/24\n").expect("write set");
        };
        write(layout.ipsets_uptime_dir(), "monitors.cidr");
        write(layout.ipsets_geoip_dir(), "XX.cidr");
        let sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets")
            .snapshot();
        let xdp = XdpConfig {
            preset_geoblock: true,
            xdp_geoblock_sets: vec!["XX".to_string()],
            ..XdpConfig::default()
        };

        let (selected, idle) = selected_sets(&xdp, true, &sets);
        assert!(idle.is_empty());
        let rules: Vec<_> = selected.iter().map(|set| set.rule).collect();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, CIDR_ACTION_TRUST);
        assert!(rules[0].is_managed());
        assert_eq!(rules[1].preset_id, PRESET_GEOBLOCK);

        let lists = selected
            .iter()
            .map(|set| (set.rule, vec![network("192.0.2.0/24")]))
            .collect();
        assert_eq!(
            merge_sets(lists).desired,
            [(network("192.0.2.0/24"), rules[0], 0)]
        );

        let (without_monitors, _) = selected_sets(&xdp, false, &sets);
        assert_eq!(without_monitors.len(), 1);
        assert_eq!(without_monitors[0].rule.preset_id, PRESET_GEOBLOCK);
    }

    #[tokio::test]
    async fn asn_pass_sets_go_first_and_asn_drops_sit_between_malicious_and_countries() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        let write = |dir: &std::path::Path, name: &str| {
            std::fs::write(dir.join(name), "192.0.2.0/24\n").expect("write set");
        };
        write(layout.ipsets_geoip_dir(), "XX.cidr");
        write(layout.ipsets_malicious_dir(), "bad.cidr");
        write(layout.ipsets_asn_dir(), "AS64500.cidr");
        write(layout.ipsets_asn_dir(), "group-pay.cidr");
        let sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets")
            .snapshot();
        let xdp = XdpConfig {
            preset_geoblock: true,
            xdp_geoblock_sets: vec!["XX".to_string()],
            xdp_malicious_sets: vec!["bad".to_string()],
            xdp_asn_sets: vec!["as64500".to_string(), "AS64501".to_string()],
            xdp_asn_pass_sets: vec!["group:pay".to_string()],
            ..XdpConfig::default()
        };

        let (selected, idle) = selected_sets(&xdp, false, &sets);
        let order: Vec<(&str, SetKind)> = selected
            .iter()
            .map(|set| (set.name.as_str(), set.kind))
            .collect();
        assert_eq!(
            order,
            [
                ("group-pay", SetKind::AsnPass),
                ("bad", SetKind::Malicious),
                ("AS64500", SetKind::Asn),
                ("XX", SetKind::Geoip),
            ]
        );
        assert_eq!(selected[0].rule.action, CIDR_ACTION_TRUST);
        assert!(selected[0].rule.is_managed());
        assert_eq!(selected[2].rule.preset_id, PRESET_ASN);
        let missing = idle
            .iter()
            .find(|set| set.name == "AS64501")
            .expect("missing");
        assert!(missing.missing && missing.kind == SetKind::Asn);

        let lists = selected
            .iter()
            .map(|set| (set.rule, vec![network("192.0.2.0/24")]))
            .collect();
        assert_eq!(
            merge_sets(lists).desired[0].1,
            selected[0].rule,
            "a pass entry keeps the prefix every list names"
        );

        let off = XdpConfig {
            preset_asn: false,
            ..xdp
        };
        let (selected, idle) = selected_sets(&off, false, &sets);
        assert!(selected.iter().all(|set| set.kind != SetKind::Asn));
        assert!(
            selected.iter().any(|set| set.kind == SetKind::AsnPass),
            "pass entries have no preset"
        );
        assert!(
            idle.iter()
                .any(|set| set.name == "AS64500" && !set.preset_enabled)
        );
    }

    #[tokio::test]
    async fn country_and_network_pass_sets_win_over_every_drop_list() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        for (dir, name) in [
            (layout.ipsets_geoip_dir(), "PL.cidr"),
            (layout.ipsets_geoip_dir(), "DE.cidr"),
            (layout.ipsets_malicious_dir(), "office.cidr"),
            (layout.ipsets_malicious_dir(), "bad.cidr"),
        ] {
            std::fs::write(dir.join(name), "192.0.2.0/24\n").expect("write set");
        }
        let sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets")
            .snapshot();
        let xdp = XdpConfig {
            preset_geoblock: true,
            xdp_geoblock_sets: vec!["DE".to_string()],
            xdp_geoblock_pass_sets: vec!["PL".to_string()],
            xdp_malicious_sets: vec!["bad".to_string()],
            xdp_malicious_pass_sets: vec!["office".to_string()],
            ..XdpConfig::default()
        };

        let (selected, _) = selected_sets(&xdp, false, &sets);
        let order: Vec<(&str, SetKind)> = selected
            .iter()
            .map(|set| (set.name.as_str(), set.kind))
            .collect();
        assert_eq!(
            order,
            [
                ("PL", SetKind::GeoipPass),
                ("office", SetKind::MaliciousPass),
                ("bad", SetKind::Malicious),
                ("DE", SetKind::Geoip),
            ]
        );
        assert!(
            selected[..2]
                .iter()
                .all(|set| set.rule.action == CIDR_ACTION_TRUST)
        );
    }

    #[tokio::test]
    async fn listed_sets_that_cannot_load_are_reported_and_stay_out() {
        let base = tempfile::TempDir::new().expect("tempdir");
        let layout = crate::layout::DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        std::fs::write(layout.ipsets_geoip_dir().join("XX.cidr"), "192.0.2.0/24\n")
            .expect("write set");
        std::fs::write(
            layout.ipsets_malicious_dir().join("bad.cidr"),
            "198.51.100.0/24\n",
        )
        .expect("write set");
        let sets = IpSetManager::load_from_layout(&layout)
            .await
            .expect("sets")
            .snapshot();
        let xdp = XdpConfig {
            preset_geoblock: false,
            xdp_geoblock_sets: vec!["XX".to_string()],
            xdp_malicious_sets: vec!["bad".to_string(), "gone".to_string()],
            ..XdpConfig::default()
        };

        let (selected, idle) = selected_sets(&xdp, false, &sets);

        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].name, "bad");
        let off = idle.iter().find(|set| set.name == "XX").expect("XX");
        assert!(!off.preset_enabled && !off.missing);
        let gone = idle.iter().find(|set| set.name == "gone").expect("gone");
        assert!(gone.preset_enabled && gone.missing);
    }

    #[test]
    fn set_ids_are_managed_and_ignore_case() {
        let id = managed_set_id(PRESET_GEOBLOCK, "CN");

        assert!(id >= CIDR_SET_MANAGED);
        assert_eq!(id, managed_set_id(PRESET_GEOBLOCK, "cn"));
        assert_ne!(id, managed_set_id(PRESET_GEOBLOCK, "RU"));
        assert_ne!(id, managed_set_id(PRESET_MALICIOUS, "CN"));
    }
}
