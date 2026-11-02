//! Needs `CAP_BPF` and maps pinned by `ditchddos-xdp attach`, so these are `#[ignore]`d.
//! `ditchddos-l3/tests/vm-test.sh` runs them against a real kernel without root on the host.

use ditchddos_l7::config::XdpConfig;
use ditchddos_l7::xdp::{
    CIDR_ACTION_DROP, CIDR_ACTION_PASS, PRESET_ANTI_AMP, PRESET_DITCHDDOS, PRESET_GEOBLOCK,
    PRESET_MALICIOUS, PRESET_QUIC_ANOMALY, PRESET_RATELIMIT, PRESET_TLS_ANOMALY,
};
use ditchddos_l7::{BanPreset, BanRequest, BanSink, CidrRule, XdpControl, XdpError, XdpMaps};
use ip_network::IpNetwork;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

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
    let v6 = list.bans.iter().find(|ban| ban.ip == ip("2001:db8::10"));
    assert_eq!(v6.expect("v6 ban listed").preset, BanPreset::DitchDdos);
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
    maps.insert_network(trusted, CidrRule::pass(78))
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
    assert_eq!(rule.action, CIDR_ACTION_PASS);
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
    ];

    let mut config = XdpConfig {
        preset_ditchddos: true,
        preset_ratelimit: true,
        preset_geoblock: true,
        preset_malicious: true,
        preset_anti_amp: true,
        preset_tls_anomaly: true,
        preset_quic_anomaly: true,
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
