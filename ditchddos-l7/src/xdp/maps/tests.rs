use super::cidr::{settle_words, slash24s, slash27s};
use super::limits::preset_cells;
use super::*;
use crate::config::XdpConfig;
use crate::waf::BanPreset;
use crate::xdp::{XdpGuardValues, XdpLimitValues};

#[test]
fn a_prefix_marks_every_slash24_it_touches() {
    let bits = |network: &str| {
        let IpNetwork::V4(network) = network.parse().expect("network") else {
            panic!("IPv4 only");
        };
        slash24s(network)
    };

    assert_eq!(bits("10.1.2.3/32"), 0x0a_0102..0x0a_0103);
    assert_eq!(bits("10.1.2.0/24"), 0x0a_0102..0x0a_0103);
    assert_eq!(bits("10.1.2.0/23"), 0x0a_0102..0x0a_0104);
    assert_eq!(bits("10.0.0.0/8"), 0x0a_0000..0x0b_0000);
    assert_eq!(bits("0.0.0.0/0"), 0..1 << 24);
}

const HEADER: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../ditchddos-l3/include/ditchddos_maps.h"
));

fn c_define(name: &str) -> u32 {
    HEADER
        .lines()
        .filter_map(|line| line.strip_prefix("#define "))
        .filter_map(|define| define.split_once(char::is_whitespace))
        .find(|(candidate, _)| *candidate == name)
        .and_then(|(_, value)| {
            let value = value.split_whitespace().next()?;
            match value.strip_prefix("0x") {
                Some(hex) => u32::from_str_radix(hex, 16).ok(),
                None => value.parse().ok(),
            }
        })
        .unwrap_or_else(|| panic!("{name} is not a numeric #define"))
}

fn network(raw: &str) -> IpNetwork {
    raw.parse().expect("network")
}

#[test]
fn identifiers_match_the_c_contract() {
    for (name, value) in [
        ("PRESET_NONE", PRESET_NONE),
        ("PRESET_DITCHDDOS", PRESET_DITCHDDOS),
        ("PRESET_RATELIMIT", PRESET_RATELIMIT),
        ("PRESET_MANUAL", PRESET_MANUAL),
        ("PRESET_GEOBLOCK", PRESET_GEOBLOCK),
        ("PRESET_MALICIOUS", PRESET_MALICIOUS),
        ("PRESET_ANTI_AMP", PRESET_ANTI_AMP),
        ("PRESET_TLS_ANOMALY", PRESET_TLS_ANOMALY),
        ("PRESET_QUIC_ANOMALY", PRESET_QUIC_ANOMALY),
        ("PRESET_SYNFLOOD", PRESET_SYNFLOOD),
        ("PRESET_ICMP", PRESET_ICMP),
        ("PRESET_FRAGMENT", PRESET_FRAGMENT),
        ("PRESET_L4_ANOMALY", PRESET_L4_ANOMALY),
        ("PRESET_BYTE_RATE", PRESET_BYTE_RATE),
        ("PRESET_MANUAL_BLOCK", PRESET_MANUAL_BLOCK),
        ("PRESET_ASN", PRESET_ASN),
        ("PRESET_SYNPROXY", PRESET_SYNPROXY),
        ("BAN_FLAG_STORED", BAN_FLAG_STORED),
        ("BAN_FLAG_L7", BAN_FLAG_L7),
        ("BAN_FLAG_PREFIX", BAN_FLAG_PREFIX),
        ("BAN_FLAG_AUTO", BAN_FLAG_AUTO),
        ("CIDR_ACTION_PASS", CIDR_ACTION_PASS),
        ("CIDR_ACTION_DROP", CIDR_ACTION_DROP),
        ("CIDR_ACTION_TRUST", CIDR_ACTION_TRUST),
    ] {
        assert_eq!(c_define(name), u32::from(value), "{name}");
    }
    assert_eq!(c_define("PRESET_SLOTS"), PRESET_SLOTS);
    assert_eq!(c_define("CIDR_SET_MANAGED"), u32::from(CIDR_SET_MANAGED));
    assert_eq!(c_define("CIDR_SET_LOCAL"), u32::from(CIDR_SET_LOCAL));
    assert_eq!(c_define("CIDR_SET_TRUSTED"), u32::from(CIDR_SET_TRUSTED));
    for (name, cell) in [
        ("SYNPROXY_STAT_SYN", SYNPROXY_STAT_SYN),
        ("SYNPROXY_STAT_SYNACK_SENT", SYNPROXY_STAT_SYNACK_SENT),
        ("SYNPROXY_STAT_BUDGET_DROP", SYNPROXY_STAT_BUDGET_DROP),
        ("SYNPROXY_STAT_EGRESS_DROP", SYNPROXY_STAT_EGRESS_DROP),
        ("SYNPROXY_STAT_COOKIE_OK", SYNPROXY_STAT_COOKIE_OK),
        ("SYNPROXY_STAT_COOKIE_BAD", SYNPROXY_STAT_COOKIE_BAD),
        ("SYNPROXY_STAT_VALIDATED_PASS", SYNPROXY_STAT_VALIDATED_PASS),
        ("SYNPROXY_STAT_ASSIGN_FAILED", SYNPROXY_STAT_ASSIGN_FAILED),
        ("SYNPROXY_STAT_SHAPE_DROP", SYNPROXY_STAT_SHAPE_DROP),
        (
            "SYNPROXY_STAT_VALIDATED_CAPPED",
            SYNPROXY_STAT_VALIDATED_CAPPED,
        ),
        ("SYNPROXY_STAT_SLOTS", SYNPROXY_STAT_SLOTS),
    ] {
        assert_eq!(c_define(name) as usize, cell, "{name}");
    }
    assert_eq!(c_define("STAT_WHITELISTED"), STAT_WHITELISTED);
    assert_eq!(c_define("STAT_MALFORMED"), STAT_MALFORMED);
    assert_eq!(c_define("STAT_NON_IP"), STAT_NON_IP);
    assert_eq!(c_define("AMP_PORT_SLOTS"), AMP_PORT_SLOTS);
    assert!(HEADER.contains(&format!("LIMIT_MAX_PPS {LIMIT_MAX_PPS}ULL")));
    assert!(HEADER.contains(&format!("LIMIT_MAX_RATE_BYTES {LIMIT_MAX_RATE_BYTES}ULL")));
    assert!(HEADER.contains("LIMIT_MAX_BURST (1ULL << 50)"));
}

#[test]
fn struct_sizes_match_the_c_contract() {
    for (name, size) in [
        ("ban_entry", BAN_ENTRY_SIZE),
        ("cidr_rule", CIDR_RULE_SIZE),
        ("cidr_key_v4", CIDR_KEY_V4_SIZE),
        ("cidr_key_v6", CIDR_KEY_V6_SIZE),
        ("xdp_limits", XDP_LIMITS_SIZE),
        ("xdp_source_guard", GUARD_SIZE),
    ] {
        let assertion = format!("sizeof(struct {name}) == {size},");
        assert!(HEADER.contains(&assertion), "{assertion}");
    }
}

#[test]
fn a_rewrite_clears_only_bits_it_knew_and_keeps_new_ones() {
    let live = [AtomicU64::new(0b1111)];
    let before = [0b0111];
    live[0].fetch_or(0b1000, Ordering::SeqCst);
    settle_words(&live, &before, &[0b0001]);
    assert_eq!(
        live[0].load(Ordering::SeqCst),
        0b1001,
        "bit 3 was set after the snapshot"
    );
}

#[test]
fn ipv6_hint_bits_cover_global_unicast_only() {
    let bits = |raw: &str| match raw.parse::<IpNetwork>().expect("network") {
        IpNetwork::V6(network) => slash27s(network),
        IpNetwork::V4(_) => unreachable!(),
    };
    assert_eq!(bits("2000::/27"), 0..1);
    assert_eq!(bits("2001:db8::/32").len(), 1);
    assert_eq!(bits("2000::/24"), 0..8);
    assert_eq!(bits("2000::/3"), 0..1 << 24);
    assert_eq!(bits("::/0"), 0..1 << 24);
    assert_eq!(bits("fd00::/8"), 0..0);
    assert_eq!(bits("4000::/2"), 0..0);
}

#[test]
fn limit_fields_follow_the_c_struct_in_order() {
    let body = HEADER
        .split("struct xdp_limits {")
        .nth(1)
        .and_then(|rest| rest.split("};").next())
        .expect("struct xdp_limits");
    let mut fields: Vec<&str> = body
        .lines()
        .filter_map(|line| line.trim().strip_prefix("__u64 "))
        .map(|field| field.trim_end_matches(';'))
        .filter(|field| !field.starts_with("reserved"))
        .collect();
    assert_eq!(
        fields.pop(),
        Some("icmp_echo_total_pps"),
        "the budget L7 writes by offset follows the flag"
    );
    assert_eq!(ICMP_ECHO_TOTAL_OFFSET, (fields.len()) * 8);
    assert_eq!(
        fields.pop(),
        Some("v6_prefix_bans_only"),
        "the flag L7 writes by offset follows the limits"
    );
    assert_eq!(PREFIX_BANS_ONLY_OFFSET, fields.len() * 8);
    let json = serde_json::to_value(XdpLimitValues::default()).expect("json");
    let names: Vec<&str> = json
        .as_object()
        .expect("object")
        .keys()
        .map(String::as_str)
        .collect();

    assert_eq!(fields.len(), LIMIT_FIELDS);
    let mut sorted_fields = fields.clone();
    sorted_fields.push("icmp_echo_total_pps");
    sorted_fields.sort_unstable();
    assert_eq!(names, sorted_fields, "serde_json sorts the keys");

    let probe = XdpLimitValues::from_fields(std::array::from_fn(|index| index as u64));
    let probe = serde_json::to_value(probe).expect("json");
    for (index, field) in fields.iter().enumerate() {
        assert_eq!(probe[field], index as u64, "{field} is field {index}");
    }
}

#[test]
fn guard_fields_follow_the_c_struct_in_order() {
    let body = HEADER
        .split("struct xdp_source_guard {")
        .nth(1)
        .and_then(|rest| rest.split("};").next())
        .expect("struct xdp_source_guard");
    let fields: Vec<&str> = body
        .lines()
        .filter_map(|line| line.trim().strip_prefix("__u64 "))
        .filter_map(|field| field.split(';').next())
        .filter(|field| !field.starts_with("reserved"))
        .collect();
    assert_eq!(
        fields,
        [
            "pps",
            "pps_burst",
            "ban_after",
            "ban_window_secs",
            "ban_secs"
        ]
    );

    let mut bytes = [0xAB; GUARD_SIZE];
    let values = XdpGuardValues {
        pps: 1,
        pps_burst: 2,
        ban_after: 3,
        ban_window_secs: 4,
        ban_secs: 5,
    };
    values.write_into(&mut bytes);
    assert_eq!(XdpGuardValues::from_bytes(&bytes), values);
    assert_eq!(bytes[16..24], 3u64.to_ne_bytes());
    assert_eq!(
        bytes[GUARD_FIELDS * 8..],
        [0xAB; GUARD_SIZE - GUARD_FIELDS * 8]
    );
}

#[test]
fn writing_limits_keeps_the_prefix_flag_and_sets_the_echo_budget() {
    let mut bytes = [0xAB; XDP_LIMITS_SIZE];
    let values = XdpLimitValues {
        syn_pps: 500,
        v6_max_ext: 3,
        icmp_echo_total_pps: 2000,
        ..XdpLimitValues::default()
    };

    values.write_into(&mut bytes);

    assert_eq!(XdpLimitValues::from_bytes(&bytes), values);
    assert_eq!(
        bytes[PREFIX_BANS_ONLY_OFFSET..ICMP_ECHO_TOTAL_OFFSET],
        [0xAB; 8]
    );
    assert_eq!(ICMP_ECHO_TOTAL_OFFSET + 8, XDP_LIMITS_SIZE);
}

#[test]
fn every_preset_switch_has_its_own_cell() {
    let cells = preset_cells(&XdpConfig::default());
    let mut ids: Vec<u8> = cells.iter().map(|(id, _)| *id).collect();
    ids.sort_unstable();
    ids.dedup();

    assert_eq!(ids.len(), cells.len());
    assert!(ids.iter().all(|id| u32::from(*id) < PRESET_SLOTS));
}

#[test]
fn preset_switches_reach_the_matching_cell() {
    let config = XdpConfig {
        preset_ditchddos: false,
        preset_ratelimit: false,
        preset_geoblock: true,
        preset_malicious: false,
        preset_anti_amp: false,
        preset_tls_anomaly: false,
        preset_quic_anomaly: false,
        preset_synflood: false,
        preset_icmp: false,
        preset_fragment: false,
        preset_l4_anomaly: false,
        preset_byte_rate: false,
        preset_asn: false,
        ..XdpConfig::default()
    };

    let enabled: Vec<u8> = preset_cells(&config)
        .iter()
        .filter(|(_, enabled)| *enabled)
        .map(|(id, _)| *id)
        .collect();

    assert_eq!(
        enabled,
        [PRESET_MANUAL_BLOCK, PRESET_GEOBLOCK],
        "manual blocks have no switch"
    );
}

#[test]
fn a_ban_entry_is_laid_out_like_the_c_struct() {
    let entry = BanEntry {
        expires_at_ns: 0x0102_0304_0506_0708,
        dropped_packets: 0x1112_1314_1516_1718,
        preset_id: PRESET_RATELIMIT,
        flags: BAN_FLAG_STORED | BAN_FLAG_PREFIX,
        prefixlen: 56,
        cause: 0,
    };

    let bytes = entry.to_bytes();

    assert_eq!(bytes[..8], entry.expires_at_ns.to_ne_bytes());
    assert_eq!(bytes[8..16], entry.dropped_packets.to_ne_bytes());
    assert_eq!(bytes[16], PRESET_RATELIMIT);
    assert_eq!(bytes[17], BAN_FLAG_STORED | BAN_FLAG_PREFIX);
    assert_eq!(bytes[18], 56);
    assert_eq!(bytes[19..], [0; 5]);
    assert_eq!(BanEntry::from_bytes(&bytes), Some(entry));
}

#[test]
fn a_cidr_rule_is_laid_out_like_the_c_struct() {
    let rule = CidrRule::drop(PRESET_GEOBLOCK, 0x0102);

    let bytes = rule.to_bytes();

    assert_eq!(bytes[0], CIDR_ACTION_DROP);
    assert_eq!(bytes[1], PRESET_GEOBLOCK);
    assert_eq!(bytes[2..], 0x0102u16.to_ne_bytes());
    assert_eq!(CidrRule::from_bytes(bytes), rule);
}

#[test]
fn a_v4_key_holds_the_prefix_then_the_address_in_network_order() {
    let (is_v4, key, size) = cidr_key(network("203.0.113.0/24"));

    assert!(is_v4);
    assert_eq!(size, CIDR_KEY_V4_SIZE);
    assert_eq!(key[..4], 24u32.to_ne_bytes());
    assert_eq!(key[4..8], [203, 0, 113, 0]);
}

#[test]
fn a_v6_key_holds_the_prefix_then_the_address_in_network_order() {
    let (is_v4, key, size) = cidr_key(network("2001:db8::/32"));

    assert!(!is_v4);
    assert_eq!(size, CIDR_KEY_V6_SIZE);
    assert_eq!(key[..4], 32u32.to_ne_bytes());
    assert_eq!(key[4..8], [0x20, 0x01, 0x0d, 0xb8]);
    assert_eq!(key[8..], [0; 12]);
}

#[test]
fn a_key_decodes_back_into_its_network() {
    for raw in [
        "203.0.113.0/24",
        "2001:db8::/32",
        "0.0.0.0/0",
        "192.0.2.1/32",
    ] {
        let (_, key, size) = cidr_key(network(raw));
        assert_eq!(network_from_key(&key[..size]), Some(network(raw)), "{raw}");
    }
}

#[test]
fn a_key_with_an_impossible_prefix_is_ignored() {
    let (_, mut key, size) = cidr_key(network("203.0.113.0/24"));
    key[..4].copy_from_slice(&33u32.to_ne_bytes());

    assert_eq!(network_from_key(&key[..size]), None);
}

#[test]
fn zero_means_permanent_rather_than_expired() {
    let permanent = BanEntry {
        expires_at_ns: 0,
        dropped_packets: 0,
        preset_id: PRESET_MANUAL,
        flags: 0,
        prefixlen: 0,
        cause: 0,
    };

    assert!(permanent.is_live(u64::MAX));
    assert_eq!(permanent.remaining_secs(u64::MAX), None);
}

#[test]
fn a_ban_expires_at_its_deadline() {
    let entry = BanEntry {
        expires_at_ns: 5_000_000_000,
        dropped_packets: 0,
        preset_id: PRESET_DITCHDDOS,
        flags: 0,
        prefixlen: 0,
        cause: 0,
    };

    assert!(entry.is_live(4_999_999_999));
    assert!(!entry.is_live(5_000_000_000));
    assert_eq!(entry.remaining_secs(2_000_000_000), Some(3));
}

#[test]
fn only_ban_presets_are_listed() {
    assert_eq!(preset_from_id(PRESET_MANUAL), Some(BanPreset::Manual));
    assert_eq!(preset_from_id(PRESET_NONE), None);
    assert_eq!(preset_from_id(PRESET_GEOBLOCK), None);
}
