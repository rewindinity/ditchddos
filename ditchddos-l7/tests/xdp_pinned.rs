//! Needs `CAP_BPF` and maps pinned by `ditchddos-xdp attach`, so these are `#[ignore]`d.
//! `ditchddos-l3/tests/vm-test.sh` runs them against a real kernel without root on the host.

use ditchddos_l7::bans::{BanScope, ManualBan, ManualBans};
use ditchddos_l7::challenge::unix_now;
use ditchddos_l7::config::{
    DomainConfig, MonitorVerifyMode, Step, SynProxyMode, XdpConfig, XdpLimitsConfig,
};
use ditchddos_l7::xdp::CIDR_SET_MANAGED;
use ditchddos_l7::xdp::quic::QuicCidKeys;
use ditchddos_l7::xdp::{BanCreator, SetKind};
use ditchddos_l7::xdp::{
    CIDR_ACTION_DROP, CIDR_ACTION_TRUST, PRESET_ANTI_AMP, PRESET_BYTE_RATE, PRESET_DITCHDDOS,
    PRESET_FRAGMENT, PRESET_GEOBLOCK, PRESET_ICMP, PRESET_L4_ANOMALY, PRESET_MALICIOUS,
    PRESET_MANUAL_BLOCK, PRESET_QUIC_ANOMALY, PRESET_RATELIMIT, PRESET_SYNFLOOD,
    PRESET_TLS_ANOMALY, STAT_NON_IP, STAT_PASSED, STAT_WHITELISTED,
};
use ditchddos_l7::xdp::{QuicCell, StageController, SynProxyController};
use ditchddos_l7::{
    BanPreset, BanRequest, BanSink, CidrRule, ConfigEngine, DirectoryLayout, IpSetManager,
    OperatingMode, SyncReport, XdpControl, XdpError, XdpManager, XdpMaps,
};
use ip_network::IpNetwork;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const LISTED: usize = 100;
const LIVE: Duration = Duration::from_secs(3600);

fn pin_dir() -> PathBuf {
    std::env::var_os("DITCHDDOS_TEST_PIN_DIR").map_or_else(
        || PathBuf::from(ditchddos_l7::layout::DEFAULT_BPF_PIN_DIR),
        PathBuf::from,
    )
}

fn maps() -> XdpMaps {
    let maps = XdpMaps::open(&pin_dir()).expect("open pinned maps");
    for preset in [
        BanPreset::DitchDdos,
        BanPreset::RateLimit,
        BanPreset::Manual,
    ] {
        maps.flush_preset(preset);
    }
    maps
}

fn ip(raw: &str) -> IpAddr {
    raw.parse().expect("ip")
}

fn network(raw: &str) -> IpNetwork {
    raw.parse().expect("network")
}

fn ban(maps: &XdpMaps, raw: &str, duration: Duration, preset: BanPreset) {
    maps.ban(BanRequest {
        ip: ip(raw),
        duration,
        preset,
    });
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn bans_round_trip_for_both_address_families() {
    let maps = maps();
    ban(&maps, "192.0.2.10", LIVE, BanPreset::RateLimit);
    ban(&maps, "2001:db8::10", LIVE, BanPreset::DitchDdos);

    let list = maps.bans(LISTED);

    assert_eq!(list.total, 2);
    let v4 = list.bans.iter().find(|ban| ban.ip == ip("192.0.2.10"));
    let v4 = v4.expect("v4 ban listed");
    assert_eq!(v4.preset, BanPreset::RateLimit);
    assert!(v4.remaining_secs.is_some_and(|secs| secs > 3590));
    let v6 = list.bans.iter().find(|ban| ban.ip == ip("2001:db8::"));
    let v6 = v6.expect("the v6 client prefix is listed");
    assert_eq!(v6.preset, BanPreset::DitchDdos);
    assert_eq!(v6.prefix_len, Some(64));
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn an_ipv6_ban_covers_the_client_prefix_that_xdp_masks_to() {
    let maps = maps();
    assert_eq!(
        maps.limits().expect("limits").v6_ban_prefix,
        64,
        "seeded by attach"
    );
    maps.ban_for_rule(
        BanRequest {
            ip: ip("2001:db8:1:2:aaaa::1"),
            duration: LIVE,
            preset: BanPreset::RateLimit,
        },
        "rate-limit:hard",
    );

    let listed = maps.bans(LISTED);
    let ban = listed
        .bans
        .iter()
        .find(|ban| ban.ip == ip("2001:db8:1:2::"))
        .expect("listed under its network");
    assert_eq!(ban.prefix_len, Some(64));
    assert_eq!(
        ban.creator,
        Some(BanCreator::Rule {
            rule: "rate-limit:hard".to_string()
        })
    );
    assert_eq!(
        maps.live_ban(ip("2001:db8:1:2:ffff::9")),
        Some(BanPreset::RateLimit)
    );
    assert_eq!(maps.live_ban(ip("2001:db8:1:3::1")), None);
    assert!(
        maps.unban(ip("2001:db8:1:2::77")),
        "any address of the network lifts it"
    );
    assert_eq!(maps.live_ban(ip("2001:db8:1:2::1")), None);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn unbanning_an_ipv6_address_lifts_its_own_ban_and_that_of_its_network() {
    let maps = maps();
    let single = ip("2001:db8:1:2::77");
    ban(&maps, "2001:db8:1:2::77", LIVE, BanPreset::Manual);
    maps.ban_for_rule(
        BanRequest {
            ip: ip("2001:db8:1:2::1"),
            duration: LIVE,
            preset: BanPreset::RateLimit,
        },
        "rate-limit:hard",
    );
    assert!(maps.unban(single));
    assert_eq!(maps.live_ban(single), None, "neither ban may outlive it");
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn a_mapped_client_is_banned_in_the_v4_map_that_xdp_reads() {
    let maps = maps();
    ban(&maps, "::ffff:192.0.2.11", LIVE, BanPreset::DitchDdos);

    let list = maps.bans(LISTED);

    assert_eq!(list.bans[0].ip, ip("192.0.2.11"));
    assert!(maps.unban(ip("::ffff:192.0.2.11")));
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn unban_reports_whether_it_removed_a_live_ban() {
    let maps = maps();
    ban(&maps, "192.0.2.12", LIVE, BanPreset::DitchDdos);
    ban(&maps, "192.0.2.13", Duration::ZERO, BanPreset::DitchDdos);

    assert_eq!(maps.bans(LISTED).total, 1, "the expired one is not listed");
    assert!(maps.unban(ip("192.0.2.12")));
    assert!(!maps.unban(ip("192.0.2.12")), "already gone");
    assert!(!maps.unban(ip("192.0.2.13")), "already expired");
    assert!(!maps.unban(ip("192.0.2.14")), "never banned");
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn flushing_a_preset_leaves_the_others_alone() {
    let maps = maps();
    ban(&maps, "192.0.2.15", LIVE, BanPreset::RateLimit);
    ban(&maps, "2001:db8::15", LIVE, BanPreset::RateLimit);
    ban(&maps, "192.0.2.16", LIVE, BanPreset::DitchDdos);

    assert_eq!(maps.flush_preset(BanPreset::RateLimit), 2);
    assert_eq!(maps.flush_preset(BanPreset::RateLimit), 0);

    let list = maps.bans(LISTED);
    assert_eq!(list.total, 1);
    assert_eq!(list.bans[0].preset, BanPreset::DitchDdos);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn flushing_a_rule_preset_keeps_a_manual_ban_on_the_same_address() {
    let maps = maps();
    ban(&maps, "192.0.2.17", LIVE, BanPreset::RateLimit);
    ban(&maps, "192.0.2.17", LIVE, BanPreset::Manual);

    assert_eq!(maps.flush_preset(BanPreset::RateLimit), 1);
    let list = maps.bans(LISTED);
    assert_eq!(list.total, 1);
    assert_eq!(list.bans[0].preset, BanPreset::Manual);
    assert!(maps.unban(ip("192.0.2.17")));
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn a_listing_spans_several_kernel_batches_but_honors_the_limit() {
    let maps = maps();
    let total: u64 = 10_000;
    for index in 0..total {
        let [_, _, high, low] = u32::try_from(index).expect("small index").to_be_bytes();
        let address = format!("10.1.{high}.{low}");
        ban(&maps, &address, LIVE, BanPreset::RateLimit);
    }

    let list = maps.bans(7);

    assert_eq!(list.total, total);
    assert_eq!(list.bans.len(), 7);
    assert_eq!(maps.flush_preset(BanPreset::RateLimit), total);
    assert_eq!(maps.bans(LISTED).total, 0);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn cidr_rules_round_trip_with_their_set_id() {
    let maps = maps();
    let blocked = network("203.0.113.0/24");
    let trusted = network("2001:db8:5::/48");

    maps.insert_network(blocked, CidrRule::drop(PRESET_GEOBLOCK, 77))
        .expect("insert v4");
    maps.insert_network(trusted, CidrRule::trust(78))
        .expect("insert v6");

    let rule = maps
        .network_rule(blocked)
        .expect("read v4")
        .expect("v4 rule");
    assert_eq!(rule.action, CIDR_ACTION_DROP);
    assert_eq!(rule.preset_id, PRESET_GEOBLOCK);
    assert_eq!(rule.set_id, 77);
    let rule = maps
        .network_rule(trusted)
        .expect("read v6")
        .expect("v6 rule");
    assert_eq!(rule.action, CIDR_ACTION_TRUST);
    assert_eq!(rule.set_id, 78);

    assert!(maps.remove_network(blocked).expect("remove v4"));
    assert!(maps.remove_network(trusted).expect("remove v6"));
    assert!(!maps.remove_network(trusted).expect("remove again"));
    assert_eq!(maps.network_rule(blocked).expect("read v4"), None);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn preset_switches_land_in_the_array_cells() {
    let maps = maps();
    let cells = [
        PRESET_DITCHDDOS,
        PRESET_RATELIMIT,
        PRESET_GEOBLOCK,
        PRESET_MALICIOUS,
        PRESET_ANTI_AMP,
        PRESET_TLS_ANOMALY,
        PRESET_QUIC_ANOMALY,
        PRESET_SYNFLOOD,
        PRESET_ICMP,
        PRESET_FRAGMENT,
        PRESET_L4_ANOMALY,
        PRESET_BYTE_RATE,
    ];

    let mut config = XdpConfig {
        preset_ditchddos: true,
        preset_ratelimit: true,
        preset_geoblock: true,
        preset_malicious: true,
        preset_anti_amp: true,
        preset_tls_anomaly: true,
        preset_quic_anomaly: true,
        preset_synflood: true,
        preset_icmp: true,
        preset_fragment: true,
        preset_l4_anomaly: true,
        preset_byte_rate: true,
        ..XdpConfig::default()
    };
    maps.apply_presets(&config).expect("enable all");
    for id in cells {
        assert!(maps.preset_enabled(id).expect("read cell"), "cell {id}");
    }

    config.preset_geoblock = false;
    maps.apply_presets(&config).expect("disable one");
    for id in cells {
        let enabled = maps.preset_enabled(id).expect("read cell");
        assert_eq!(enabled, id != PRESET_GEOBLOCK, "cell {id}");
    }

    maps.apply_presets(&XdpConfig::default()).expect("restore");
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn the_drop_total_reads_every_cpu() {
    let maps = maps();

    let first = maps.dropped_packets().expect("read counters");
    let slots = maps.stat_counters().expect("read every slot");
    let list = maps.bans(LISTED);

    let dropped: u64 = slots
        .iter()
        .enumerate()
        .filter(|(slot, _)| ![STAT_PASSED, STAT_WHITELISTED, STAT_NON_IP].contains(&(*slot as u32)))
        .map(|(_, count)| count)
        .sum();
    assert!(dropped >= first);
    assert!(list.dropped_total >= dropped);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn live_bans_are_counted_by_preset() {
    let maps = maps();
    let manual = |maps: &XdpMaps| {
        maps.live_bans_by_preset()
            .into_iter()
            .find(|(preset, _)| *preset == BanPreset::Manual)
            .map(|(_, count)| count)
            .expect("manual preset")
    };
    let before = manual(&maps);

    ban(&maps, "198.51.100.71", LIVE, BanPreset::Manual);
    ban(&maps, "2001:db8::71", LIVE, BanPreset::Manual);
    ban(&maps, "198.51.100.72", Duration::ZERO, BanPreset::Manual);
    let counted = manual(&maps);
    for raw in ["198.51.100.71", "2001:db8::71", "198.51.100.72"] {
        maps.unban(ip(raw));
    }

    assert_eq!(counted, before + 2, "expired bans are not live");
    assert_eq!(manual(&maps), before);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn limits_round_trip_through_the_kernel() {
    let maps = maps();
    let before = maps.limits().expect("read limits");
    assert_eq!(before.v4_prefix, 32, "seeded by attach");

    let mut changed = before;
    changed.syn_pps = before.syn_pps + 7;
    changed.v6_max_ext = 3;
    assert!(maps.write_limits(&changed).expect("write"));
    assert!(
        !maps.write_limits(&changed).expect("write again"),
        "no change"
    );
    let read = maps.limits().expect("read back");

    maps.write_limits(&before).expect("restore");
    assert_eq!(read, changed);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn reflector_ports_are_read_in_batches_and_written_as_a_difference() {
    let maps = maps();
    let before = maps.amp_ports().expect("read ports");
    assert!(
        before.contains(&53) && before.contains(&37810),
        "{before:?}"
    );

    let changed = maps.write_amp_ports(&[53, 65535]).expect("write");
    let read = maps.amp_ports().expect("read back");
    let restored = maps.write_amp_ports(&before).expect("restore");

    assert_eq!(read, [53, 65535]);
    assert_eq!(changed, before.len() - 1 + 1);
    assert_eq!(restored, changed);
    assert_eq!(maps.amp_ports().expect("read"), before);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn the_status_reads_counters_limits_ports_and_interfaces() {
    let maps = maps();

    let status = maps.status();

    assert!(status.loaded);
    assert_eq!(status.error, None);
    assert_eq!(status.passed.len(), 3);
    assert_eq!(status.dropped.len(), ditchddos_l7::xdp::DROP_SLOTS.len());
    assert_eq!(status.limits, Some(maps.limits().expect("limits")));
    assert_eq!(status.amp_ports, Some(maps.amp_ports().expect("ports")));
    let v0 = status.interfaces.iter().position(|name| name == "v0");
    assert_eq!(
        v0.and_then(|at| status.attach_modes.get(at))
            .map(String::as_str),
        Some("native"),
        "{status:?}"
    );
    assert_eq!(
        maps.drops().map(|drops| drops.len()),
        Some(status.dropped.len())
    );
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn a_rule_ban_names_its_rule_and_other_bans_name_their_writer() {
    let maps = maps();
    maps.ban_for_rule(
        BanRequest {
            ip: ip("192.0.2.40"),
            duration: LIVE,
            preset: BanPreset::DitchDdos,
        },
        "geoip:XX",
    );
    ban(&maps, "192.0.2.41", LIVE, BanPreset::RateLimit);

    let list = maps.bans(LISTED);
    let creator = |raw: &str| {
        list.bans
            .iter()
            .find(|ban| ban.ip == ip(raw))
            .and_then(|ban| ban.creator.clone())
    };

    assert_eq!(
        creator("192.0.2.40"),
        Some(BanCreator::Rule {
            rule: "geoip:XX".to_string()
        })
    );
    assert_eq!(creator("192.0.2.41"), Some(BanCreator::L7));
    maps.flush_preset(BanPreset::DitchDdos);
    maps.flush_preset(BanPreset::RateLimit);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn a_map_of_the_wrong_shape_is_refused() {
    let source = pin_dir();
    let swapped = source.with_file_name(format!(
        "{}_swapped",
        source.file_name().expect("name").to_string_lossy()
    ));
    fs::create_dir_all(&swapped).expect("create swapped pins");
    for name in ditchddos_l7::layout::EXPECTED_BPF_MAPS {
        let original = if *name == "xdp_banlist_v4" {
            "xdp_cidr_v4"
        } else {
            name
        };
        fs::hard_link(source.join(original), swapped.join(name)).expect("link pin");
    }

    let err = XdpMaps::open(&swapped).expect_err("wrong map refused");

    fs::remove_dir_all(&swapped).expect("remove swapped pins");
    assert!(matches!(err, XdpError::Incompatible { .. }), "{err}");
}

struct Node {
    _base: TempDir,
    layout: DirectoryLayout,
    engine: ConfigEngine,
    ip_sets: IpSetManager,
    maps: Arc<XdpMaps>,
    manual: ManualBans,
    manager: XdpManager,
}

impl Node {
    async fn start() -> Self {
        let base = TempDir::new().expect("tempdir");
        let layout = DirectoryLayout::new(base.path());
        layout.ensure_directories().expect("dirs");
        let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
        let ip_sets = IpSetManager::load_from_layout(&layout).await.expect("sets");
        let maps = Arc::new(XdpMaps::open(&pin_dir()).expect("open pinned maps"));
        let manual = ManualBans::load(layout.bans_file()).expect("manual bans");
        let manager = XdpManager::new(
            Arc::clone(&maps),
            engine.clone(),
            ip_sets.clone(),
            manual.clone(),
        );
        let node = Self {
            _base: base,
            layout,
            engine,
            ip_sets,
            maps,
            manual,
            manager,
        };
        node.configure(|xdp| {
            xdp.preset_geoblock = true;
            xdp.preset_malicious = true;
        });
        node.sync();
        node
    }

    fn write_country(&self, name: &str, content: &str) {
        let path = self.layout.ipsets_geoip_dir().join(format!("{name}.cidr"));
        fs::write(path, content).expect("write set");
    }

    fn write_malicious(&self, name: &str, content: &str) {
        let path = self
            .layout
            .ipsets_malicious_dir()
            .join(format!("{name}.cidr"));
        fs::write(path, content).expect("write set");
    }

    async fn reload(&self) {
        self.ip_sets.reload().await.expect("reload");
    }

    fn write_monitors(&self, content: &str) {
        let path = self.layout.ipsets_uptime_dir().join("monitors.cidr");
        fs::write(path, content).expect("write set");
    }

    fn verify_monitors(&self, verify_mode: Option<MonitorVerifyMode>) {
        let mut config = (**self.engine.load()).clone();
        config.domains = verify_mode.into_iter().map(monitored_domain).collect();
        self.engine.save_local(config).expect("save config");
    }

    fn configure(&self, edit: impl FnOnce(&mut XdpConfig)) {
        let mut config = (**self.engine.load()).clone();
        edit(&mut config.xdp);
        self.engine.save_local(config).expect("save config");
    }

    fn sync(&self) -> SyncReport {
        self.manager.sync().expect("sync").expect("something to do")
    }

    fn rule(&self, raw: &str) -> Option<CidrRule> {
        self.maps
            .cidr_entries()
            .expect("walk")
            .into_iter()
            .find_map(|(entry, rule)| (entry == network(raw)).then_some(rule))
    }

    fn holds(&self, raw: &str) -> bool {
        self.rule(raw).is_some()
    }

    fn set_manual(&self, bans: Vec<ManualBan>) {
        self.manual
            .edit(|list| {
                *list = bans;
                Ok::<_, String>(())
            })
            .expect("edit manual bans");
    }
}

fn manual(raw: &str, expires_at: Option<u64>, scope: BanScope) -> ManualBan {
    ManualBan {
        target: raw.parse().expect("target"),
        expires_at,
        note: "test".to_string(),
        scope,
        created_at: unix_now(),
        created_by: None,
    }
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn manual_subnets_enter_the_trie_and_leave_when_they_expire_or_go() {
    let node = Node::start().await;
    let now = unix_now();
    node.set_manual(vec![
        manual("198.51.100.0/24", None, BanScope::All),
        manual("2001:db8:77::/48", Some(now + 2), BanScope::All),
        manual(
            "203.0.113.0/25",
            None,
            BanScope::Nodes(vec!["elsewhere".into()]),
        ),
    ]);

    node.sync();
    let rule = node.rule("198.51.100.0/24").expect("the block is loaded");
    assert_eq!(
        (rule.action, rule.preset_id),
        (CIDR_ACTION_DROP, PRESET_MANUAL_BLOCK)
    );
    assert!(rule.is_managed());
    assert!(node.holds("2001:db8:77::/48"));
    assert!(!node.holds("203.0.113.0/25"), "another node's block");
    assert!(node.maps.preset_enabled(PRESET_MANUAL_BLOCK).expect("cell"));

    tokio::time::sleep(Duration::from_millis(2100)).await;
    node.sync();
    assert!(!node.holds("2001:db8:77::/48"), "expired");

    node.set_manual(Vec::new());
    node.sync();
    assert!(!node.holds("198.51.100.0/24"));
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn trusted_and_panel_networks_are_loaded_as_trust_and_follow_the_config() {
    let node = Node::start().await;
    node.configure(|xdp| xdp.trusted_networks = vec!["198.51.100.7".into()]);
    let mut config = (**node.engine.load()).clone();
    config.panel.allowed_networks = vec!["2001:db8:5::/48".into(), "0.0.0.0/0".into()];
    node.engine.save_local(config).expect("save config");

    node.sync();
    for raw in ["198.51.100.7/32", "2001:db8:5::/48"] {
        let rule = node.rule(raw).expect("trusted");
        assert_eq!(rule.action, CIDR_ACTION_TRUST, "{raw}");
        assert!(rule.is_managed(), "{raw}");
    }
    assert!(!node.holds("0.0.0.0/0"), "too broad to trust");

    node.configure(|xdp| xdp.trusted_networks.clear());
    node.sync();
    assert!(!node.holds("198.51.100.7/32"));
    assert!(node.holds("2001:db8:5::/48"), "the panel allow list stays");
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn manual_addresses_are_flagged_and_only_flagged_ones_are_lifted() {
    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let node = runtime.block_on(Node::start());
    let (listed, typed) = (ip("192.0.2.81"), ip("192.0.2.82"));
    ban(&node.maps, "192.0.2.82", LIVE, BanPreset::Manual);
    node.set_manual(vec![manual(
        "192.0.2.81",
        Some(unix_now() + 3600),
        BanScope::All,
    )]);

    let first = node.manager.sync_stored_bans().expect("sync");
    assert_eq!(first.written, 1);
    assert_eq!(node.maps.live_ban(listed), Some(BanPreset::Manual));
    assert!(node.maps.stored_ban_addresses().contains(&listed));
    assert!(
        !node.maps.stored_ban_addresses().contains(&typed),
        "the CLI ban is not flagged"
    );
    assert_eq!(
        node.manager.sync_stored_bans().expect("again").written,
        0,
        "nothing to rewrite"
    );

    ban(
        &node.maps,
        "192.0.2.81",
        Duration::from_secs(5),
        BanPreset::DitchDdos,
    );
    assert_eq!(
        node.maps.live_ban(listed),
        Some(BanPreset::Manual),
        "a rule cannot shorten it"
    );

    node.maps.unban(listed);
    assert_eq!(
        node.manager.sync_stored_bans().expect("restore").written,
        1,
        "put back"
    );

    node.set_manual(Vec::new());
    let lifted = node.manager.sync_stored_bans().expect("lift");
    assert_eq!(lifted.removed, 1);
    assert_eq!(node.maps.live_ban(listed), None);
    assert_eq!(
        node.maps.live_ban(typed),
        Some(BanPreset::Manual),
        "the CLI ban stays"
    );
    node.maps.unban(typed);
}

fn monitored_domain(verify_mode: MonitorVerifyMode) -> DomainConfig {
    let mut domain: DomainConfig = serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "mode": { "type": "proxy", "backend_url": "http://127.0.0.1:1" }
    }))
    .expect("domain config");
    domain.uptime_monitor.enabled = true;
    domain.uptime_monitor.verify_mode = verify_mode;
    domain
}

fn select(list: &mut Vec<String>, names: &[&str]) {
    *list = names.iter().map(ToString::to_string).collect();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn selecting_a_set_loads_it_and_deselecting_removes_it() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n2001:db8:aa::/48\n");
    node.reload().await;

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    let report = node.sync();

    assert_eq!(report.written, 2);
    let rule = node.rule("203.0.113.0/24").expect("v4 loaded");
    assert_eq!(rule.action, CIDR_ACTION_DROP);
    assert_eq!(rule.preset_id, PRESET_GEOBLOCK);
    assert!(rule.set_id >= CIDR_SET_MANAGED);
    assert!(node.holds("2001:db8:aa::/48"));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    assert_eq!(node.sync().removed, 2);
    assert!(!node.holds("203.0.113.0/24"));
    assert!(!node.holds("2001:db8:aa::/48"));
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn configured_limits_reach_the_map_and_win_over_a_later_cli_change() {
    let node = Node::start().await;
    let untouched = node.maps.limits().expect("limits");
    let untouched_guard = node.maps.guard().expect("guard").expect("attach made it");
    node.manager.sync_limits().expect("sync limits");
    assert_eq!(
        node.maps.limits().expect("limits"),
        untouched,
        "nothing configured"
    );

    node.configure(|xdp| {
        xdp.limits = Some(XdpLimitsConfig {
            syn_pps: 321,
            syn_burst: 642,
            amp_ephemeral: Some(40_000),
            amp_ports: vec![53, 123],
            pps: 777,
            pps_burst: 1554,
            auto_ban_secs: 90,
            ..XdpLimitsConfig::default()
        });
    });
    node.manager.sync_limits().expect("sync limits");
    let written = node.maps.limits().expect("limits");
    assert_eq!((written.syn_pps, written.amp_ephemeral), (321, 40_000));
    let guard = node.maps.guard().expect("guard").expect("guard map");
    assert_eq!(
        (guard.pps, guard.pps_burst, guard.ban_secs),
        (777, 1554, 90)
    );
    assert_eq!(guard.ban_after, XdpLimitsConfig::default().auto_ban_after);
    assert_eq!(node.maps.amp_ports().expect("ports"), [53, 123]);

    let mut tampered = written;
    tampered.syn_pps = 1;
    node.maps.write_limits(&tampered).expect("tamper");
    node.manager.sync_limits().expect("sync limits");
    assert_eq!(node.maps.limits().expect("limits").syn_pps, 321);

    node.configure(|xdp| xdp.limits = Some(XdpLimitsConfig::default()));
    node.manager.sync_limits().expect("restore defaults");
    node.configure(|xdp| xdp.limits = None);
    node.maps.write_limits(&untouched).expect("restore");
    node.maps
        .write_guard(&untouched_guard)
        .expect("restore guard");
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn limits_the_cli_set_return_once_the_attack_is_over() {
    let mut node = Node::start().await;
    let attack = ditchddos_l7::under_attack::UnderAttack::in_memory();
    node.manager = node.manager.with_under_attack(attack.clone());
    let posture = |node| ditchddos_l7::under_attack::Posture {
        enforcing: true,
        node,
        ..Default::default()
    };
    let held = |maps: &XdpMaps| {
        let guard = maps.guard().expect("guard").expect("guard map");
        (maps.limits().expect("limits"), guard)
    };
    node.manager.sync_limits().expect("no attack yet");
    let before = held(&node.maps);

    attack.set_posture(posture(Step::Ban));
    node.manager.sync_limits().expect("ban sooner");
    node.manager.sync_limits().expect("only once");
    assert_eq!(
        held(&node.maps).1.ban_after,
        before.1.ban_after.div_ceil(4),
        "the ban step works without xdp.limits"
    );

    node.configure(|xdp| {
        xdp.under_attack.limits =
            Some(serde_json::from_value(serde_json::json!({"syn_pps": 7})).expect("limits"));
    });
    attack.set_posture(posture(Step::Limit));
    node.manager.sync_limits().expect("tighten");
    assert_eq!(held(&node.maps).0.syn_pps, 7);

    attack.set_posture(posture(Step::Observe));
    node.manager.sync_limits().expect("calm");
    assert_eq!(held(&node.maps), before);
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn the_last_sync_is_reported_set_by_set() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n0.0.0.0/1\n");
    node.write_malicious("drop", "203.0.113.0/24\n");
    node.reload().await;
    node.configure(|xdp| {
        select(&mut xdp.xdp_geoblock_sets, &["CN", "XX"]);
        select(&mut xdp.xdp_malicious_sets, &["drop"]);
    });
    node.sync();

    let status = node.maps.sync_status().expect("recorded");
    let set = |name: &str| {
        status
            .sets
            .iter()
            .find(|set| set.name == name)
            .cloned()
            .expect("reported")
    };

    assert_eq!(set("manual").kind, SetKind::Manual);
    let country = set("CN");
    assert_eq!((country.prefixes, country.loaded), (2, 0));
    assert_eq!((country.too_broad, country.shadowed), (1, 1));
    let malicious = set("drop");
    assert_eq!((malicious.loaded, malicious.written), (1, 1));
    assert!(set("XX").missing);

    node.configure(|xdp| {
        select(&mut xdp.xdp_geoblock_sets, &[]);
        select(&mut xdp.xdp_malicious_sets, &[]);
    });
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn nothing_is_rewritten_when_nothing_changed() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    node.sync();

    assert_eq!(node.manager.sync().expect("sync"), None);

    node.write_country("RU", "198.51.100.0/24\n");
    node.reload().await;
    let report = node.sync();
    assert_eq!((report.written, report.removed), (0, 0));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_prefix_held_by_two_sets_survives_losing_one() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.write_country("RU", "203.0.113.0/24\n198.51.100.0/24\n");
    node.write_malicious("spamhaus", "203.0.113.0/24\n");
    node.reload().await;

    node.configure(|xdp| {
        select(&mut xdp.xdp_geoblock_sets, &["CN", "RU"]);
        select(&mut xdp.xdp_malicious_sets, &["spamhaus"]);
    });
    node.sync();
    let shared = node.rule("203.0.113.0/24").expect("loaded");
    assert_eq!(shared.preset_id, PRESET_MALICIOUS);

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &[]));
    node.sync();
    let shared = node.rule("203.0.113.0/24").expect("still in the countries");
    assert_eq!(shared.preset_id, PRESET_GEOBLOCK);
    let first_owner = shared.set_id;

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["RU"]));
    node.sync();
    let shared = node.rule("203.0.113.0/24").expect("still in RU");
    assert_ne!(shared.set_id, first_owner);

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();
    assert!(!node.holds("203.0.113.0/24"));
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_disabled_preset_leaves_the_trie_so_it_cannot_hide_an_enabled_one() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.write_malicious("spamhaus", "203.0.113.128/25\n");
    node.reload().await;
    node.configure(|xdp| {
        select(&mut xdp.xdp_geoblock_sets, &["CN"]);
        select(&mut xdp.xdp_malicious_sets, &["spamhaus"]);
    });
    node.sync();
    assert!(node.holds("203.0.113.128/25"));

    node.configure(|xdp| xdp.preset_malicious = false);
    node.sync();

    assert!(!node.holds("203.0.113.128/25"));
    assert!(node.holds("203.0.113.0/24"));
    assert!(!node.maps.preset_enabled(PRESET_MALICIOUS).expect("cell"));
    assert!(node.maps.preset_enabled(PRESET_GEOBLOCK).expect("cell"));

    node.configure(|xdp| {
        xdp.preset_malicious = true;
        select(&mut xdp.xdp_geoblock_sets, &[]);
        select(&mut xdp.xdp_malicious_sets, &[]);
    });
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn monitors_pass_at_l3_while_a_domain_verifies_them_by_address() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.write_monitors("203.0.113.7\n198.51.100.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    node.sync();
    assert!(!node.holds("203.0.113.7/32"));

    node.verify_monitors(Some(MonitorVerifyMode::IpAndUa));
    assert_eq!(node.sync().written, 2);

    let monitor = node.rule("203.0.113.7/32").expect("monitor loaded");
    assert_eq!(monitor.action, CIDR_ACTION_TRUST);
    assert!(monitor.is_managed());
    assert!(node.holds("203.0.113.0/24"), "the country around it stays");

    node.verify_monitors(Some(MonitorVerifyMode::UaOnly));
    assert_eq!(node.sync().removed, 2);
    assert!(!node.holds("203.0.113.7/32"));

    node.verify_monitors(None);
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn l7_reads_live_bans_and_whether_xdp_drops_them() {
    let maps = Arc::new(maps());
    ban(&maps, "192.0.2.30", LIVE, BanPreset::RateLimit);
    ban(&maps, "192.0.2.31", Duration::ZERO, BanPreset::DitchDdos);
    let enforced = maps.bans(LISTED).enforced;

    assert_eq!(maps.is_filtering(), enforced);
    assert!(enforced || !maps.is_enforcing());
    assert_eq!(maps.live_ban(ip("192.0.2.30")), Some(BanPreset::RateLimit));
    assert_eq!(
        maps.live_ban(ip("::ffff:192.0.2.30")),
        Some(BanPreset::RateLimit)
    );
    assert_eq!(maps.live_ban(ip("192.0.2.31")), None, "expired");
    assert_eq!(maps.live_ban(ip("192.0.2.32")), None);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn an_expired_operator_ban_does_not_hide_a_live_rule_ban() {
    let maps = maps();
    ban(&maps, "192.0.2.33", Duration::ZERO, BanPreset::Manual);
    ban(&maps, "192.0.2.33", LIVE, BanPreset::RateLimit);
    ban(&maps, "2001:db8:7:7::1", Duration::ZERO, BanPreset::Manual);
    ban(&maps, "2001:db8:7:7::2", LIVE, BanPreset::RateLimit);

    assert_eq!(maps.live_ban(ip("192.0.2.33")), Some(BanPreset::RateLimit));
    assert_eq!(
        maps.live_ban_behind_proxy(ip("192.0.2.33")),
        Some(BanPreset::RateLimit)
    );
    assert_eq!(
        maps.live_ban(ip("2001:db8:7:7::1")),
        Some(BanPreset::RateLimit),
        "IPv6 reads the auto-ban map too"
    );
    assert!(maps.unban(ip("192.0.2.33")));
    assert_eq!(maps.live_ban(ip("192.0.2.33")), None);
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_restart_removes_what_was_deselected_meanwhile() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    node.sync();
    assert!(node.holds("203.0.113.0/24"));
    drop(node);

    let restarted = Node::start().await;

    assert!(!restarted.holds("203.0.113.0/24"));
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn entries_the_sync_does_not_own_survive_it() {
    let node = Node::start().await;
    let trusted = network("203.0.113.0/24");
    let operator = network("198.51.100.0/24");
    node.maps
        .insert_network(trusted, CidrRule::pass(0))
        .expect("whitelist");
    node.maps
        .insert_network(operator, CidrRule::drop(PRESET_GEOBLOCK, 9))
        .expect("operator entry");

    node.write_country("CN", "203.0.113.0/24\n192.0.2.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    let report = node.sync();

    assert_eq!(report.written, 1);
    assert_eq!(report.kept_foreign, 1);
    assert_eq!(node.rule("203.0.113.0/24"), Some(CidrRule::pass(0)));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();

    assert_eq!(node.rule("203.0.113.0/24"), Some(CidrRule::pass(0)));
    assert!(node.holds("198.51.100.0/24"));
    node.maps.remove_network(trusted).expect("remove");
    node.maps.remove_network(operator).expect("remove");
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_set_that_mostly_changes_is_switched_in_whole() {
    let node = Node::start().await;
    let trusted = network("203.0.113.0/24");
    let trusted_v6 = network("2001:db8:5::/48");
    node.maps
        .insert_network(trusted, CidrRule::pass(0))
        .expect("whitelist");
    node.maps
        .insert_network(trusted_v6, CidrRule::pass(0))
        .expect("whitelist");

    node.write_country("CN", "192.0.2.0/24\n198.51.100.0/24\n2001:db8:6::/48\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    let report = node.sync();

    assert!(report.replaced, "{report:?}");
    assert_eq!(report.written, 3);
    assert!(node.holds("192.0.2.0/24") && node.holds("2001:db8:6::/48"));
    assert_eq!(node.rule("203.0.113.0/24"), Some(CidrRule::pass(0)));
    assert_eq!(node.rule("2001:db8:5::/48"), Some(CidrRule::pass(0)));
    assert!(
        node.maps
            .network_rule(network("192.0.2.9/32"))
            .expect("read")
            .is_some()
    );

    node.write_country(
        "CN",
        "192.0.2.0/24\n198.51.100.0/24\n2001:db8:6::/48\n10.7.0.0/16\n",
    );
    node.reload().await;
    let report = node.sync();

    assert!(!report.replaced, "{report:?}");
    assert_eq!(report.written, 1);
    assert!(node.holds("10.7.0.0/16") && node.holds("198.51.100.0/24"));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    let report = node.sync();

    assert!(report.replaced, "{report:?}");
    assert_eq!(report.removed, 4);
    assert!(!node.holds("192.0.2.0/24") && !node.holds("10.7.0.0/16"));
    assert_eq!(node.rule("203.0.113.0/24"), Some(CidrRule::pass(0)));
    // A writer that opens after the switch must find the trie now in use.
    assert!(node.maps.remove_network(trusted).expect("remove"));
    assert!(node.maps.remove_network(trusted_v6).expect("remove"));
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn an_edited_file_replaces_its_prefixes_on_reload() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    node.sync();

    node.write_country("CN", "198.51.100.0/24\n");
    node.reload().await;
    let report = node.sync();

    assert_eq!((report.written, report.removed), (1, 1));
    assert!(node.holds("198.51.100.0/24"));
    assert!(!node.holds("203.0.113.0/24"));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_set_that_turns_unreadable_keeps_its_blocks() {
    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;
    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    node.sync();

    let path = node.layout.ipsets_geoip_dir().join("CN.cidr");
    fs::write(path, "<html>503</html>\n").expect("break set");
    node.configure(|xdp| xdp.preset_anti_amp = !xdp.preset_anti_amp);
    let report = node.sync();

    assert_eq!(report.removed, 0);
    assert!(node.holds("203.0.113.0/24"));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_list_cannot_block_the_whole_internet() {
    let node = Node::start().await;
    node.write_malicious("oops", "0.0.0.0/0\n::/0\n203.0.113.0/24\n");
    node.reload().await;

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &["oops"]));
    let report = node.sync();

    assert_eq!(report.too_broad, 2);
    assert_eq!(report.written, 1);

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &[]));
    node.sync();
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn a_running_manager_follows_config_and_file_changes() {
    async fn until(node: &Node, raw: &str, present: bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while node.holds(raw) != present {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the trie follows the change");
    }

    let node = Node::start().await;
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;
    let manager = XdpManager::new(
        Arc::clone(&node.maps),
        node.engine.clone(),
        node.ip_sets.clone(),
        node.manual.clone(),
    );
    manager.start().await.expect("start");

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    until(&node, "203.0.113.0/24", true).await;

    node.write_country("CN", "198.51.100.0/24\n");
    node.reload().await;
    until(&node, "198.51.100.0/24", true).await;
    until(&node, "203.0.113.0/24", false).await;

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    until(&node, "198.51.100.0/24", false).await;
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn sync_times_at_list_scale() {
    let prefixes: u32 = std::env::var("XDP_SYNC_PREFIXES")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(200_000);
    let list: String = (0..prefixes)
        .map(|index| format!("{}/32\n", std::net::Ipv4Addr::from(0x4000_0000 + index)))
        .collect();

    let node = Node::start().await;
    node.write_malicious("feed", &list);
    node.write_country("CN", "203.0.113.0/24\n");
    node.reload().await;

    let timed = |label: &str, started: Instant, report: SyncReport| {
        println!("sync {label}: {:?} {report:?}", started.elapsed());
    };

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &["feed"]));
    let started = Instant::now();
    let loaded = node.sync();
    timed("load", started, loaded);

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &["CN"]));
    let started = Instant::now();
    let selected = node.sync();
    timed("select a country beside it", started, selected);
    assert!(node.holds("203.0.113.0/24"));

    node.configure(|xdp| select(&mut xdp.xdp_geoblock_sets, &[]));
    let started = Instant::now();
    let deselected = node.sync();
    timed("deselect the country", started, deselected);

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &[]));
    let started = Instant::now();
    let removed = node.sync();
    timed("remove", started, removed);
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn the_synproxy_cell_round_trips_and_switching_off_opens_the_grace_period() {
    let maps = maps();
    assert!(maps.has_proxy_maps(), "{:?}", maps.missing_proxy_maps());
    let before = maps.synproxy().expect("read");
    assert_eq!(before.validated_ttl_secs, 3600, "seeded by attach");
    assert_eq!(
        (before.validated_syn_pps, before.validated_syn_burst),
        (100, 200),
        "seeded by attach"
    );
    assert!(before.rcv_wscale <= 14);

    assert!(
        maps.update_synproxy(|cell| {
            cell.active = true;
            cell.synack_max_pps = 1234;
            cell.synack_burst = 2468;
        })
        .expect("on")
    );
    assert!(
        !maps
            .update_synproxy(|cell| cell.active = true)
            .expect("again"),
        "no change"
    );
    let on = maps.synproxy().expect("read");
    assert!(on.active && on.synack_max_pps == 1234 && on.synack_burst == 2468);
    assert_eq!(on.handshake_ready, before.handshake_ready, "left to attach");

    maps.update_synproxy(|cell| cell.active = false)
        .expect("off");
    let off = maps.synproxy().expect("read");
    assert!(!off.active && off.ack_until_ns > before.ack_until_ns);

    maps.update_synproxy(|cell| *cell = before)
        .expect("restore");
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn synproxy_ports_and_keys_are_written_as_asked() {
    let maps = maps();
    let ports = maps.synproxy_ports().expect("ports");
    let key = maps.synproxy_key(1).expect("key");

    assert_eq!(maps.write_synproxy_ports(&[443, 8443]).expect("write"), {
        let wanted = [443u16, 8443];
        wanted.iter().filter(|port| !ports.contains(port)).count()
            + ports.iter().filter(|port| !wanted.contains(port)).count()
    });
    assert_eq!(maps.synproxy_ports().expect("read"), [443, 8443]);
    maps.write_synproxy_key(1, (7, 9)).expect("key");
    assert_eq!(maps.synproxy_key(1).expect("read"), (7, 9));

    maps.write_synproxy_key(1, key).expect("restore");
    maps.write_synproxy_ports(&ports).expect("restore");
    assert!(maps.validated_sources().is_ok());
    assert!(maps.synproxy_counters().is_ok());
}

#[test]
#[ignore = "needs CAP_BPF and pinned maps"]
fn quic_cells_and_keys_round_trip() {
    let maps = Arc::new(maps());
    let before = maps.quic().expect("read");
    assert!(before.enabled && before.ports[0] == 443, "seeded by attach");
    assert_eq!(
        (before.cid_pps, before.cid_burst),
        (100_000, 200_000),
        "seeded by attach"
    );

    let cell = QuicCell {
        ports: [8443, 0, 0, 0, 0, 0, 0, 0],
        initial_pps: 5,
        ..before
    };
    assert!(maps.write_quic(&cell).expect("write"));
    assert!(!maps.write_quic(&cell).expect("again"));
    assert_eq!(maps.quic().expect("read"), cell);
    maps.write_quic(&before).expect("restore");

    let keys = QuicCidKeys::new(Some(Arc::clone(&maps)));
    let [slot0, slot1] = maps.quic_keys().expect("keys");
    assert!(slot0 != (0, 0) && slot1 == (0, 0));
    keys.rotate();
    let [after0, after1] = maps.quic_keys().expect("keys");
    assert!(after0 == slot0 && after1 != (0, 0));
    let status = maps.status();
    let quic = status.quic.expect("quic status");
    assert!(quic.keyed && quic.key_age_secs.is_some());

    keys.release();
    assert_eq!(maps.quic_keys().expect("keys"), [(0, 0), (0, 0)]);
    assert!(!maps.status().quic.expect("quic").keyed);
    assert!(maps.status().missing_maps.is_empty());
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn the_controller_follows_the_mode_and_protects_the_listeners() {
    let base = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(base.path());
    layout.ensure_directories().expect("dirs");
    let engine = ConfigEngine::load_or_init_local(layout.config_file()).expect("config");
    let mut config = (*engine.snapshot()).clone();
    config.listeners.http_bind = "0.0.0.0:18080".to_string();
    config.listeners.https_bind = "0.0.0.0:18443".to_string();
    config.listeners.panel_bind = "127.0.0.1:8998".to_string();
    config.xdp.synproxy.mode = SynProxyMode::On;
    config.xdp.synproxy.synack_max_pps = 777;
    config.xdp.synproxy.synack_burst = 777;
    engine.save_local(config.clone()).expect("save");

    let maps = Arc::new(maps());
    let before = maps.synproxy().expect("read");
    let ports = maps.synproxy_ports().expect("ports");
    let quic = maps.quic().expect("quic");
    let task = SynProxyController::new(Arc::clone(&maps), engine.clone(), OperatingMode::All)
        .start()
        .expect("controller");

    let deadline = Instant::now() + Duration::from_secs(5);
    while !maps.synproxy().expect("read").active && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let on = maps.synproxy().expect("read");
    assert!(on.active && on.synack_max_pps == 777);
    assert_ne!(on.key_slot, before.key_slot, "a fresh key on start");
    assert_ne!(maps.synproxy_key(on.key_slot).expect("key"), (0, 0));
    assert_eq!(maps.synproxy_ports().expect("ports"), [18080, 18443]);
    assert_eq!(maps.quic().expect("quic").ports[0], 18443);

    config.xdp.synproxy.mode = SynProxyMode::Off;
    engine.save_local(config).expect("save");
    let deadline = Instant::now() + Duration::from_secs(5);
    while maps.synproxy().expect("read").active && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(!maps.synproxy().expect("read").active);

    task.abort();
    maps.update_synproxy(|cell| *cell = before)
        .expect("restore");
    maps.write_synproxy_ports(&ports).expect("restore");
    maps.write_quic(&quic).expect("restore");
}

/// Kernel memory of the LPM tries, from the descriptors this process holds.
fn trie_memlock() -> u64 {
    let mut total = 0;
    for entry in fs::read_dir("/proc/self/fdinfo").expect("fdinfo").flatten() {
        let Ok(info) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let field = |name: &str| {
            info.lines()
                .find_map(|line| line.strip_prefix(name))
                .map(str::trim)
        };
        if field("map_type:") == Some("11") {
            total += field("memlock:")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
        }
    }
    total
}

fn slab_kib() -> u64 {
    fs::read_to_string("/proc/meminfo")
        .expect("meminfo")
        .lines()
        .find_map(|line| {
            line.strip_prefix("Slab:")?
                .trim()
                .strip_suffix("kB")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn peak_rss_kib() -> u64 {
    fs::read_to_string("/proc/self/status")
        .expect("status")
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")?
                .trim()
                .strip_suffix("kB")?
                .trim()
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// `DITCHDDOS_TEST_BITWIRE=<inbound.txt>`: the real bad-network list through the XDP sync, with
/// timings, trie memory and the writes an unchanged or slightly changed list costs.
#[tokio::test]
#[ignore = "needs CAP_BPF, pinned maps and the downloaded bitwire list"]
async fn a_bitwire_sized_list_syncs_within_budget() {
    let Some(path) = std::env::var_os("DITCHDDOS_TEST_BITWIRE") else {
        return;
    };
    let list = fs::read_to_string(path).expect("list");
    let node = Node::start().await;
    let memlock_before = trie_memlock();
    let slab_before = slab_kib();
    node.write_malicious("bitwire", &list);
    let started = Instant::now();
    node.reload().await;
    println!("bitwire: L7 load {} ms", started.elapsed().as_millis());

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &["bitwire"]));
    let started = Instant::now();
    let first = node.sync();
    println!(
        "bitwire: first full sync {} ms, {first:?}, trie memlock {} MiB more, kernel slab {} MiB more, peak RSS {} MiB",
        started.elapsed().as_millis(),
        (trie_memlock() - memlock_before) >> 20,
        slab_kib().saturating_sub(slab_before) >> 10,
        peak_rss_kib() >> 10
    );
    assert_eq!(first.not_loaded, 0, "the trie holds the whole list");

    node.reload().await;
    let started = Instant::now();
    let unchanged = node.sync();
    println!(
        "bitwire: walk of an unchanged list {} ms, {unchanged:?}",
        started.elapsed().as_millis()
    );
    assert_eq!(
        (unchanged.written, unchanged.removed),
        (0, 0),
        "zero map writes"
    );

    let mut changed: Vec<String> = list
        .lines()
        .enumerate()
        .filter(|(index, _)| index % 100 != 0)
        .map(|(_, line)| line.to_string())
        .collect();
    let added = changed.len() / 99;
    changed.extend(
        (0..added).map(|n| format!("100.{}.{}.{}", 64 + n / 65_536 % 64, n / 256 % 256, n % 256)),
    );
    node.write_malicious("bitwire", &(changed.join("\n") + "\n"));
    node.reload().await;
    let started = Instant::now();
    let update = node.sync();
    println!(
        "bitwire: a 1% update {} ms, {update:?}",
        started.elapsed().as_millis()
    );
    assert!(update.written >= added && update.removed > 0);

    node.configure(|xdp| select(&mut xdp.xdp_malicious_sets, &[]));
    let started = Instant::now();
    let removed = node.sync();
    println!(
        "bitwire: deselecting {} ms, {removed:?}",
        started.elapsed().as_millis()
    );
    assert_eq!(
        removed.removed,
        first.written - update.removed + update.written
    );
}

#[test]
#[ignore = "needs pinned XDP maps"]
fn the_firewall_plan_lands_in_the_maps_and_keeps_what_attach_detected() {
    use ditchddos_l7::config::{
        DitchConfig, FirewallConfig, FirewallMode, FirewallProto, FirewallRule, PortRange,
        ProtocolsConfig, SshService,
    };

    let maps = maps();
    let before = maps.firewall_status().expect("firewall maps");
    let mut config = DitchConfig::default();
    config.listeners.http_bind = "0.0.0.0:80".into();
    config.xdp.firewall = Some(FirewallConfig {
        mode: FirewallMode::AllowSelected,
        ssh_port: Some(2222),
        rules: vec![FirewallRule {
            proto: FirewallProto::Tcp,
            ports: PortRange::parse("3306").expect("range"),
            sources: vec!["10.8.0.0/24".into()],
            comment: String::new(),
            action: None,
            enabled: true,
        }],
        ..FirewallConfig::default()
    });
    config.xdp.protocols = Some(ProtocolsConfig {
        ssh: Some(SshService {
            port: 2222,
            ..SshService::default()
        }),
        ..ProtocolsConfig::default()
    });
    let plan = ditchddos_l7::xdp::firewall_plan(&config, OperatingMode::All);
    assert!(maps.apply_firewall(&plan).expect("apply") > 0);
    assert_eq!(
        maps.apply_firewall(&plan).expect("again"),
        0,
        "a second pass changes nothing"
    );
    let status = maps.firewall_status().expect("status");
    assert_eq!(status.mode, FirewallMode::AllowSelected);
    assert_eq!(status.state, "enforced");
    assert_eq!(status.ssh_port, Some(2222));
    assert_eq!(status.flows_ready, before.flows_ready);

    let plan = ditchddos_l7::xdp::firewall_plan(&DitchConfig::default(), OperatingMode::All);
    maps.apply_firewall(&plan).expect("reset");
    assert_eq!(maps.firewall_status().expect("status").state, "off");
}

#[tokio::test]
#[ignore = "needs pinned XDP maps and the client namespace of vm-guest.sh"]
async fn a_capture_reads_dropped_packets_from_the_ring() {
    use ditchddos_l7::xdp::capture::{CaptureRequest, Captures};

    let maps = Arc::new(maps());
    let tmp = TempDir::new().expect("tempdir");
    let layout = DirectoryLayout::new(tmp.path());
    layout.ensure_directories().expect("layout");
    let captures = Captures::new(Some(Arc::clone(&maps)), &layout, None);
    assert!(captures.available(), "the capture maps are pinned");
    ban(&maps, "10.99.0.2", LIVE, BanPreset::Manual);
    let running = captures
        .start(
            CaptureRequest {
                seconds: 3,
                ..CaptureRequest::default()
            },
            "test",
        )
        .expect("start");
    assert!(
        captures.start(CaptureRequest::default(), "second").is_err(),
        "one at a time"
    );
    let pinged = std::process::Command::new("ip")
        .args([
            "netns",
            "exec",
            "client",
            "ping",
            "-c",
            "3",
            "-i",
            "0.2",
            "-W",
            "1",
            "10.99.0.1",
        ])
        .output();
    if pinged.is_err() {
        maps.unban(ip("10.99.0.2"));
        return;
    }
    for _ in 0..100 {
        if captures.running().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    maps.unban(ip("10.99.0.2"));
    let path = captures.path(&running.name).expect("file");
    let bytes = fs::read(&path).expect("read");
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("dropped manual"), "{} bytes", bytes.len());
    assert!(bytes.len() > 200);
}

#[test]
#[ignore = "needs CAP_BPF and the program pinned by ditchddos-xdp attach"]
fn a_crafted_connection_attempt_gets_the_answer_of_the_live_program() {
    use ditchddos_l7::xdp::probe;

    let dir = pin_dir();
    assert!(
        probe::available(&dir),
        "the program and its scratch map are pinned"
    );
    let ask = |from: &str, to: &str| {
        probe::connect(&dir, from.parse().expect("from"), to.parse().expect("to"))
            .expect("test run")
            .expect("one address family")
    };
    let maps = XdpMaps::open(&dir).expect("maps");
    for (client, server) in [
        ("192.0.2.77", "198.51.100.1:443"),
        ("2001:db8:77::1", "[2001:db8:1::1]:443"),
    ] {
        let from = std::net::SocketAddr::new(ip(client), 40_000).to_string();
        let before = ask(&from, server);
        assert!(matches!(before.verdict, "pass" | "tx"), "{before:?}");
        maps.ban(BanRequest {
            ip: ip(client),
            duration: Duration::from_secs(60),
            preset: BanPreset::Manual,
        });
        let banned = ask(&from, server);
        assert_eq!(
            (banned.verdict, banned.counter.as_str()),
            ("drop", "manual")
        );
        assert!(maps.unban(ip(client)));
    }
}

#[test]
#[ignore = "needs CAP_BPF and the program pinned by ditchddos-xdp attach"]
fn destinations_are_counted_only_while_asked_for() {
    let dir = pin_dir();
    let maps = XdpMaps::open(&dir).expect("maps");
    assert!(maps.counts_destinations(), "the map is pinned");
    let server = "198.51.100.77";
    let packets = || {
        ditchddos_l7::xdp::probe::connect(
            &dir,
            "192.0.2.78:40000".parse().expect("from"),
            format!("{server}:443").parse().expect("to"),
        )
        .expect("test run");
        let seen = maps.destinations().expect("read").expect("counted");
        seen.get(&ip(server)).map_or(0, |totals| totals.packets)
    };
    assert_eq!(packets(), 0);
    assert!(maps.count_destinations(true).expect("switch on"));
    assert_eq!((packets(), packets()), (1, 2));
    assert!(maps.count_destinations(false).expect("switch off"));
    assert_eq!(packets(), 2);
}

#[tokio::test]
#[ignore = "needs CAP_BPF and pinned maps"]
async fn targets_and_tcp_state_follow_the_config_and_are_handed_back() {
    let node = Node::start().await;
    let stages = StageController::new(
        Arc::clone(&node.maps),
        node.engine.clone(),
        node.ip_sets.clone(),
        ditchddos_l7::under_attack::UnderAttack::in_memory(),
    );
    let status = || {
        node.maps
            .shield_status()
            .expect("status")
            .expect("the maps of this ditchddos-l3")
    };
    let names = || -> Vec<String> {
        let targets = status().targets;
        targets.into_iter().map(|target| target.name).collect()
    };
    let state = |mode: &str, learn: u64| {
        serde_json::from_value(serde_json::json!({"mode": mode, "learn_secs": learn}))
            .expect("tcp state")
    };

    node.configure(|xdp| {
        xdp.targets = Some(
            serde_json::from_value(serde_json::json!([
                {"name": "game", "matches": [
                    {"network": "192.0.2.10", "proto": "udp", "ports": ["27015-27020"]},
                    {"network": "2001:db8:77::/64"}
                ], "deny": {"networks": ["198.51.100.0/24"]}},
                {"name": "web", "matches": [{"network": "192.0.2.10", "proto": "tcp"}]}
            ]))
            .expect("targets"),
        );
        xdp.services = Some(
            serde_json::from_value(serde_json::json!({"entries": [
                {"service": "source", "ports": ["27015-27020"]}
            ]}))
            .expect("services"),
        );
        xdp.tcp_state = Some(state("on", 0));
    });
    stages.sync().expect("sync");
    stages.sync().expect("nothing left to write");
    assert_eq!(names(), ["game", "web"]);
    assert_eq!(status().tcp_state, "on");

    node.configure(|xdp| {
        xdp.targets.as_mut().expect("targets").remove(0);
        xdp.tcp_state = Some(state("off", 0));
    });
    stages.sync().expect("sync a change");
    assert_eq!(names(), ["web"]);
    assert_eq!(status().tcp_state, "off");

    node.configure(|xdp| xdp.tcp_state = Some(state("on", 300)));
    stages.sync().expect("sync the learning state");
    assert_eq!(status().tcp_state, "observe", "it learns before it drops");

    node.configure(|xdp| {
        xdp.targets = None;
        xdp.services = None;
        xdp.tcp_state = None;
    });
    stages.sync().expect("hand back");
    assert_eq!(status().tcp_state, "off");
}
