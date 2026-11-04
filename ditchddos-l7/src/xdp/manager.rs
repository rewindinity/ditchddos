use super::maps::{
    CidrRule, PRESET_GEOBLOCK, PRESET_MALICIOUS, PRESET_MANUAL_BLOCK, PRESET_NONE, XdpError,
    XdpMaps,
};
use crate::bans::{BanTarget, ManualBans, is_too_broad};
use crate::challenge::unix_now;
use crate::config::{ConfigEngine, DitchConfig, MonitorVerifyMode, XdpConfig};
use crate::ipset::{IpSetCategory, IpSetManager, IpSetSnapshot, read_networks, strip_cidr_suffix};
use crate::xdp::CIDR_SET_MANAGED;
use ip_network::IpNetwork;
use std::cmp::Ordering;
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{error, info, warn};

/// Expires manual subnets, which the trie keeps forever, and puts back manual bans the LRU map
/// evicted or a CLI `unban` lifted.
const MANUAL_CHECK_INTERVAL: Duration = Duration::from_secs(30);

type Entry = (IpNetwork, CidrRule);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub written: usize,
    pub removed: usize,
    /// Prefixes left to an entry the sync does not own, such as a whitelist.
    pub kept_foreign: usize,
    pub too_broad: usize,
    /// The trie ran out of room.
    pub not_loaded: usize,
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
    synced: Mutex<Option<Wanted>>,
    /// The list generation whose removals were last applied to the ban map.
    stored_generation: Mutex<Option<u64>>,
}

type Wanted = (XdpConfig, bool, u64, Vec<IpNetwork>);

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
            synced: Mutex::new(None),
            stored_generation: Mutex::new(None),
        }
    }

    /// Returns after the first sync, so that a node filters before it serves.
    pub async fn start(self) -> Result<(), XdpError> {
        let manager = Arc::new(self);
        let mut config_changes = manager.engine.subscribe();
        let mut set_changes = manager.ip_sets.subscribe();
        let mut manual_changes = manager.manual.subscribe();

        let first = Arc::clone(&manager);
        tokio::task::spawn_blocking(move || first.sync_and_log())
            .await
            .map_err(std::io::Error::other)??;

        tokio::spawn(async move {
            let mut ticks = tokio::time::interval(MANUAL_CHECK_INTERVAL);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticks.tick().await;
            loop {
                let changed = tokio::select! {
                    changed = config_changes.changed() => changed,
                    changed = set_changes.changed() => changed,
                    changed = manual_changes.changed() => changed,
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
        let wanted = (config.xdp.clone(), monitors, sets.generation(), subnets);
        if synced.as_ref() == Some(&wanted) {
            return Ok(None);
        }

        // Off before the trie changes and on after it, so that a preset never acts on a partial
        // set: turning one off takes effect at once, however long its prefixes take to remove.
        self.maps.disable_presets(&config.xdp)?;
        let report = self.reconcile(&config.xdp, monitors, &sets, &wanted.3);
        self.maps.apply_presets(&config.xdp)?;

        let report = report?;
        *synced = Some(wanted);
        Ok(Some(report))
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
    ) -> Result<SyncReport, XdpError> {
        let mut actual = self.maps.cidr_entries()?;
        actual.sort_unstable_by_key(|(network, _)| *network);

        // First, so that an operator's block wins a prefix it shares with any list.
        let manual_rule = CidrRule::drop(
            PRESET_MANUAL_BLOCK,
            managed_set_id(PRESET_MANUAL_BLOCK, "manual"),
        );
        let mut lists = vec![(manual_rule, manual_subnets.to_vec())];
        for set in selected_sets(config, monitors, sets) {
            match read_networks(&set.path) {
                Ok(networks) => lists.push((set.rule, networks)),
                // The same as a failed reload: a list that cannot be read must not lift its blocks.
                Err(err) => {
                    warn!(%err, set = set.name, "Keeping the loaded prefixes of an unreadable set");
                    let kept = actual
                        .iter()
                        .filter(|(_, rule)| *rule == set.rule)
                        .map(|(network, _)| *network);
                    lists.push((set.rule, kept.collect()));
                }
            }
        }

        let (desired, too_broad) = merge_sets(lists);
        let plan = plan_changes(&actual, &desired);
        let mut report = SyncReport {
            kept_foreign: plan.kept_foreign,
            too_broad,
            ..SyncReport::default()
        };
        self.apply(plan, &mut report)?;
        Ok(report)
    }

    /// Writes come first, so that replacing a list never leaves a gap in it.
    fn apply(&self, plan: Plan, report: &mut SyncReport) -> Result<(), XdpError> {
        let mut pending = self.write_until_full(&plan.write, report)?;
        for network in plan.remove {
            report.removed += usize::from(self.maps.remove_network(network)?);
        }
        pending = self.write_until_full(pending, report)?;
        report.not_loaded = pending.len();
        Ok(())
    }

    fn write_until_full<'a>(
        &self,
        entries: &'a [Entry],
        report: &mut SyncReport,
    ) -> Result<&'a [Entry], XdpError> {
        for (index, (network, rule)) in entries.iter().enumerate() {
            match self.maps.insert_network(*network, *rule) {
                Ok(()) => report.written += 1,
                Err(XdpError::Map(err)) if err.raw_os_error() == Some(libc::ENOSPC) => {
                    return Ok(&entries[index..]);
                }
                Err(err) => return Err(err),
            }
        }
        Ok(&[])
    }
}

struct SelectedSet {
    name: String,
    path: PathBuf,
    rule: CidrRule,
}

/// Stable across restarts and across other sets coming and going, which spares rewriting a list when
/// only its neighbours changed. A collision costs nothing but attribution.
fn managed_set_id(preset: u8, name: &str) -> u16 {
    let hash = name
        .bytes()
        .fold(0x811c_9dc5_u32 ^ u32::from(preset), |hash, byte| {
            (hash ^ u32::from(byte.to_ascii_lowercase())).wrapping_mul(0x0100_0193)
        });
    CIDR_SET_MANAGED | ((hash ^ (hash >> 16)) & 0x7fff) as u16
}

/// `ua_only` trusts any address, so its monitors get no address whitelisted at L3.
fn monitors_pass_by_address(config: &DitchConfig) -> bool {
    config.domains.iter().any(|domain| {
        let monitor = &domain.uptime_monitor;
        monitor.enabled
            && matches!(
                monitor.verify_mode,
                MonitorVerifyMode::IpOnly | MonitorVerifyMode::IpAndUa
            )
    })
}

/// Monitors sort first, so that a prefix they share with a blocklist stays reachable, and malicious
/// sets come next, so that they name a prefix they share with a country.
fn selected_sets(config: &XdpConfig, monitors: bool, sets: &IpSetSnapshot) -> Vec<SelectedSet> {
    let mut selected: Vec<SelectedSet> = sets
        .sets()
        .iter()
        .filter(|set| monitors && set.category == IpSetCategory::Uptime)
        .map(|set| SelectedSet {
            name: set.name.clone(),
            path: set.path.clone(),
            rule: CidrRule::pass(managed_set_id(PRESET_NONE, &set.name)),
        })
        .collect();
    selected.sort_by(|a, b| a.name.cmp(&b.name));

    for (enabled, names, category, preset) in [
        (
            config.preset_malicious,
            &config.xdp_malicious_sets,
            IpSetCategory::Malicious,
            PRESET_MALICIOUS,
        ),
        (
            config.preset_geoblock,
            &config.xdp_geoblock_sets,
            IpSetCategory::GeoIp,
            PRESET_GEOBLOCK,
        ),
    ] {
        if !enabled {
            continue;
        }

        let first = selected.len();
        for name in names {
            let wanted = strip_cidr_suffix(name);
            let set = sets
                .sets()
                .iter()
                .find(|set| set.category == category && set.name.eq_ignore_ascii_case(wanted));
            match set {
                Some(set) => selected.push(SelectedSet {
                    name: set.name.clone(),
                    path: set.path.clone(),
                    rule: CidrRule::drop(preset, managed_set_id(preset, &set.name)),
                }),
                None => warn!(set = name, "No IP set with this name is loaded for XDP"),
            }
        }
        selected[first..].sort_by(|a, b| a.name.cmp(&b.name));
    }
    selected
}

/// One entry per prefix, from the first list that holds it.
fn merge_sets(lists: Vec<(CidrRule, Vec<IpNetwork>)>) -> (Vec<Entry>, usize) {
    let mut merged: Vec<Entry> = lists
        .into_iter()
        .flat_map(|(rule, networks)| networks.into_iter().map(move |network| (network, rule)))
        .collect();
    merged.sort_by_key(|(network, _)| *network);
    merged.dedup_by_key(|(network, _)| *network);

    let total = merged.len();
    merged.retain(|(network, _)| !is_too_broad(network));
    let too_broad = total - merged.len();
    (merged, too_broad)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Plan {
    write: Vec<Entry>,
    remove: Vec<IpNetwork>,
    kept_foreign: usize,
}

/// Both slices are sorted, with one entry per prefix.
fn plan_changes(actual: &[Entry], desired: &[Entry]) -> Plan {
    let mut plan = Plan::default();
    let (mut actual, mut desired) = (actual.iter().peekable(), desired.iter().peekable());

    loop {
        let order = match (actual.peek(), desired.peek()) {
            (Some(have), Some(want)) => have.0.cmp(&want.0),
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
            Ordering::Greater => plan.write.extend(desired.next().copied()),
            Ordering::Equal => {
                if let (Some(have), Some(want)) = (actual.next(), desired.next()) {
                    if !have.1.is_managed() {
                        plan.kept_foreign += 1;
                    } else if have.1 != want.1 {
                        plan.write.push(*want);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdp::CIDR_ACTION_PASS;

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

    #[test]
    fn nothing_changes_when_the_trie_already_matches() {
        let same = sorted(&[("192.0.2.0/24", GEO), ("2001:db8::/32", BAD)]);

        assert_eq!(plan_changes(&same, &same), Plan::default());
    }

    #[test]
    fn missing_prefixes_are_written_and_deselected_ones_removed() {
        let actual = sorted(&[("192.0.2.0/24", GEO), ("198.51.100.0/24", GEO)]);
        let desired = sorted(&[("192.0.2.0/24", GEO), ("203.0.113.0/24", BAD)]);

        let plan = plan_changes(&actual, &desired);

        assert_eq!(plan.write, sorted(&[("203.0.113.0/24", BAD)]));
        assert_eq!(plan.remove, [network("198.51.100.0/24")]);
    }

    #[test]
    fn a_prefix_moves_to_the_set_that_still_holds_it() {
        let actual = sorted(&[("192.0.2.0/24", GEO)]);
        let desired = sorted(&[("192.0.2.0/24", OTHER_GEO)]);

        let plan = plan_changes(&actual, &desired);

        assert_eq!(plan.write, desired);
        assert!(plan.remove.is_empty());
    }

    #[test]
    fn entries_the_sync_does_not_own_are_never_touched() {
        let actual = sorted(&[
            ("10.0.0.0/8", WHITELIST),
            ("192.0.2.0/24", OPERATOR_DROP),
            ("198.51.100.0/24", WHITELIST),
        ]);
        let desired = sorted(&[("10.0.0.0/8", BAD)]);

        let plan = plan_changes(&actual, &desired);

        assert!(plan.write.is_empty());
        assert!(plan.remove.is_empty());
        assert_eq!(plan.kept_foreign, 1);
    }

    #[test]
    fn a_prefix_in_two_lists_goes_to_the_first() {
        let shared = network("192.0.2.0/24");

        let (merged, _) = merge_sets(vec![(BAD, vec![shared]), (GEO, vec![shared])]);

        assert_eq!(merged, [(shared, BAD)]);
    }

    #[test]
    fn prefixes_too_broad_for_a_kernel_drop_are_refused() {
        let lists = vec![(
            BAD,
            ["0.0.0.0/0", "128.0.0.0/1", "10.0.0.0/7", "::/0", "2000::/3"]
                .map(network)
                .to_vec(),
        )];

        let (merged, too_broad) = merge_sets(lists);

        assert!(merged.is_empty());
        assert_eq!(too_broad, 5);
    }

    #[test]
    fn the_broadest_real_allocations_are_accepted() {
        let lists = vec![(BAD, ["1.0.0.0/8", "2a00::/12"].map(network).to_vec())];

        let (merged, too_broad) = merge_sets(lists);

        assert_eq!(merged.len(), 2);
        assert_eq!(too_broad, 0);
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

        let selected = selected_sets(&xdp, true, &sets);
        let rules: Vec<_> = selected.iter().map(|set| set.rule).collect();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].action, CIDR_ACTION_PASS);
        assert!(rules[0].is_managed());
        assert_eq!(rules[1].preset_id, PRESET_GEOBLOCK);

        let lists = selected
            .iter()
            .map(|set| (set.rule, vec![network("192.0.2.0/24")]))
            .collect();
        assert_eq!(merge_sets(lists).0, [(network("192.0.2.0/24"), rules[0])]);

        let without_monitors = selected_sets(&xdp, false, &sets);
        assert_eq!(without_monitors.len(), 1);
        assert_eq!(without_monitors[0].rule.preset_id, PRESET_GEOBLOCK);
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
