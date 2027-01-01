use crate::waf::BanPreset;
use crate::xdp::{BanCreator, BanRecord, XdpGuardValues, XdpLimitValues};
use ip_network::IpNetwork;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PRESET_NONE: u8 = 0;
pub const PRESET_DITCHDDOS: u8 = BanPreset::DitchDdos as u8;
pub const PRESET_RATELIMIT: u8 = BanPreset::RateLimit as u8;
pub const PRESET_MANUAL: u8 = BanPreset::Manual as u8;
pub const PRESET_GEOBLOCK: u8 = 10;
pub const PRESET_MALICIOUS: u8 = 11;
pub const PRESET_ANTI_AMP: u8 = 12;
pub const PRESET_TLS_ANOMALY: u8 = 13;
pub const PRESET_QUIC_ANOMALY: u8 = 14;
pub const PRESET_SYNFLOOD: u8 = 15;
pub const PRESET_ICMP: u8 = 16;
pub const PRESET_FRAGMENT: u8 = 17;
pub const PRESET_L4_ANOMALY: u8 = 18;
pub const PRESET_BYTE_RATE: u8 = 19;
pub const PRESET_MANUAL_BLOCK: u8 = 20;
pub const PRESET_ASN: u8 = 21;
pub const PRESET_SYNPROXY: u8 = 22;
pub const PRESET_FIREWALL: u8 = 23;
pub const PRESET_PROTOCOL: u8 = 24;
pub const PRESET_TCP_STATE: u8 = 25;
pub const PRESET_TARGET: u8 = 26;
pub const PRESET_SIGNATURE: u8 = 27;
pub const PRESET_SLOTS: u32 = 32;

pub const BAN_FLAG_STORED: u8 = 0x1;
pub const BAN_FLAG_L7: u8 = 0x2;
pub const BAN_FLAG_PREFIX: u8 = 0x4;
pub const BAN_FLAG_AUTO: u8 = 0x8;

pub const CIDR_ACTION_PASS: u8 = 0;
pub const CIDR_ACTION_DROP: u8 = 1;
pub const CIDR_ACTION_TRUST: u8 = 2;
pub const CIDR_SET_MANAGED: u16 = 0x8000;
pub const CIDR_SET_LOCAL: u16 = 0x7fff;
/// The one managed `trust` set that also passes the host firewall.
pub const CIDR_SET_TRUSTED: u16 = 0xf135;

pub const STAT_PASSED: u32 = 0;
pub const STAT_WHITELISTED: u32 = 4;
pub const STAT_MALFORMED: u32 = 5;
pub const STAT_NON_IP: u32 = 6;

/// Names match `ditchddos-xdp status`.
pub const PASSED_SLOTS: [(u32, &str); 3] = [
    (STAT_PASSED, "passed"),
    (STAT_WHITELISTED, "whitelisted"),
    (STAT_NON_IP, "non_ip"),
];
pub const DROP_SLOTS: [(u8, &str); 22] = [
    (STAT_MALFORMED as u8, "malformed"),
    (PRESET_DITCHDDOS, "ditchddos"),
    (PRESET_RATELIMIT, "ratelimit"),
    (PRESET_MANUAL, "manual"),
    (PRESET_GEOBLOCK, "geoblock"),
    (PRESET_MALICIOUS, "malicious"),
    (PRESET_ANTI_AMP, "anti_amp"),
    (PRESET_TLS_ANOMALY, "tls_anomaly"),
    (PRESET_QUIC_ANOMALY, "quic_anomaly"),
    (PRESET_SYNFLOOD, "synflood"),
    (PRESET_ICMP, "icmp"),
    (PRESET_FRAGMENT, "fragment"),
    (PRESET_L4_ANOMALY, "l4_anomaly"),
    (PRESET_BYTE_RATE, "byte_rate"),
    (PRESET_MANUAL_BLOCK, "manual_block"),
    (PRESET_ASN, "asn"),
    (PRESET_SYNPROXY, "synproxy"),
    (PRESET_FIREWALL, "firewall"),
    (PRESET_PROTOCOL, "protocol"),
    (PRESET_TCP_STATE, "tcp_state"),
    (PRESET_TARGET, "target"),
    (PRESET_SIGNATURE, "signature"),
];

pub(super) const BAN_ENTRY_SIZE: usize = 24;
pub(in crate::xdp) const XDP_LIMITS_SIZE: usize = 128;
/// `xdp_limits.v6_prefix_bans_only`, after the fields of [`XdpLimitValues`].
pub(super) const PREFIX_BANS_ONLY_OFFSET: usize = 14 * 8;
/// `xdp_limits.icmp_echo_total_pps`, after the flag.
pub(super) const ICMP_ECHO_TOTAL_OFFSET: usize = 15 * 8;

pub(super) const LIMIT_FIELDS: usize = 14;
pub(in crate::xdp) const GUARD_SIZE: usize = 64;
pub(super) const GUARD_FIELDS: usize = 5;
/// Gained after 7.12. Without it the filter neither meters packets per source nor bans by itself.
pub const GUARD_MAP: &str = "xdp_source_guard";
pub(super) const AMP_PORT_SLOTS: u32 = 65_536;

pub(super) const CIDR_RULE_SIZE: usize = 4;
pub(super) const CIDR_KEY_V4_SIZE: usize = 8;
pub(super) const CIDR_KEY_V6_SIZE: usize = 20;

pub(super) const SYNPROXY_CONFIG_SIZE: usize = 128;
pub(super) const QUIC_CONFIG_SIZE: usize = 128;
pub(super) const SIPHASH_KEY_SIZE: usize = 16;
pub(in crate::xdp) const BUCKET_KEY_SIZE: usize = 16;
/// `DST_CLASSES` and `struct dst_traffic`.
pub(in crate::xdp) const DST_CLASSES: usize = 7;
pub(in crate::xdp) const DST_TRAFFIC_SIZE: usize = 80;
pub(super) const PORT_SLOTS: u32 = 65_536;

/// What the filter's 64-bit refill arithmetic holds; see `LIMIT_MAX_*` in the header.
pub(in crate::xdp) const LIMIT_MAX_RATE_BYTES: u64 = 10_000_000_000;
pub(in crate::xdp) const LIMIT_MAX_PPS: u64 = 10_000_000;
pub(in crate::xdp) const LIMIT_MAX_BURST: u64 = 1 << 50;
const QUIC_PORTS: usize = 8;
pub const SYNPROXY_STAT_SLOTS: usize = 16;
/// Two cookie periods and slack, as `SYNPROXY_ACK_GRACE_NS` in `ditchddos_maps.h`.
pub(super) const SYNPROXY_ACK_GRACE_NS: u64 = 130_000_000_000;

/// Maps of the IPv4 trie hint, which an older `ditchddos-l3` object lacks.
pub const CIDR_HINT_MAPS: [&str; 2] = ["xdp_cidr_v4_hint", "xdp_cidr_hint_state"];
pub(super) const CIDR_V4_HINT_WORDS: u32 = 1 << 18;
/// The IPv6 hint, which an object from before it lacks while it has the IPv4 one.
pub(super) const CIDR_V6_HINT_MAP: &str = "xdp_cidr_v6_hint";
pub(super) const CIDR_V6_HINT_WORDS: u32 = 1 << 18;
pub(super) const HINT_STATE_SIZE: usize = 32;

/// Maps that `ditchddos-l3` gained in 7.1 and 7.2. An object from before has none of them.
pub const PROXY_MAPS: [&str; 7] = [
    "xdp_synproxy_config",
    "xdp_synproxy_keys",
    "xdp_synproxy_ports",
    "xdp_synproxy_stats",
    "xdp_syn_validated",
    "xdp_quic_config",
    "xdp_quic_keys",
];

pub const SYNPROXY_OFF: u32 = 0;
pub const SYNPROXY_ON: u32 = 1;
pub const SYNPROXY_AUTO: u32 = 2;

/// Cells of `xdp_synproxy_stats`.
pub const SYNPROXY_STAT_SYN: usize = 0;
pub const SYNPROXY_STAT_SYNACK_SENT: usize = 1;
pub const SYNPROXY_STAT_BUDGET_DROP: usize = 2;
pub const SYNPROXY_STAT_EGRESS_DROP: usize = 3;
pub const SYNPROXY_STAT_COOKIE_OK: usize = 4;
pub const SYNPROXY_STAT_COOKIE_BAD: usize = 5;
pub const SYNPROXY_STAT_VALIDATED_PASS: usize = 6;
pub const SYNPROXY_STAT_ASSIGN_FAILED: usize = 7;
pub const SYNPROXY_STAT_SHAPE_DROP: usize = 8;
pub const SYNPROXY_STAT_VALIDATED_CAPPED: usize = 9;

/// `struct xdp_synproxy_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SynProxyCell {
    pub mode: u32,
    pub active: bool,
    pub key_slot: u32,
    /// Written by `ditchddos-xdp attach`: the kernel has the kfunc and TC ingress is attached.
    pub handshake_ready: bool,
    pub ack_until_ns: u64,
    pub validated_ttl_secs: u64,
    pub synack_max_pps: u64,
    pub synack_burst: u64,
    pub rcv_wscale: u32,
    pub features: u32,
    /// `0` stands for the built-in cap in XDP, never for none.
    pub validated_syn_pps: u64,
    pub validated_syn_burst: u64,
}

impl SynProxyCell {
    fn read_u32(bytes: &[u8; SYNPROXY_CONFIG_SIZE], at: usize) -> u32 {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
    }

    fn read_u64(bytes: &[u8; SYNPROXY_CONFIG_SIZE], at: usize) -> u64 {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
    }

    pub(super) fn from_bytes(bytes: &[u8; SYNPROXY_CONFIG_SIZE]) -> Self {
        Self {
            mode: Self::read_u32(bytes, 0),
            active: Self::read_u32(bytes, 4) != 0,
            key_slot: Self::read_u32(bytes, 8),
            handshake_ready: Self::read_u32(bytes, 12) != 0,
            ack_until_ns: Self::read_u64(bytes, 16),
            validated_ttl_secs: Self::read_u64(bytes, 24),
            synack_max_pps: Self::read_u64(bytes, 32),
            synack_burst: Self::read_u64(bytes, 40),
            rcv_wscale: Self::read_u32(bytes, 48),
            features: Self::read_u32(bytes, 52),
            validated_syn_pps: Self::read_u64(bytes, 56),
            validated_syn_burst: Self::read_u64(bytes, 64),
        }
    }

    /// Leaves the spare fields as they were.
    pub(super) fn write_into(&self, bytes: &mut [u8; SYNPROXY_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&self.mode.to_ne_bytes());
        bytes[4..8].copy_from_slice(&u32::from(self.active).to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.key_slot.to_ne_bytes());
        bytes[12..16].copy_from_slice(&u32::from(self.handshake_ready).to_ne_bytes());
        bytes[16..24].copy_from_slice(&self.ack_until_ns.to_ne_bytes());
        bytes[24..32].copy_from_slice(&self.validated_ttl_secs.to_ne_bytes());
        bytes[32..40].copy_from_slice(&self.synack_max_pps.to_ne_bytes());
        bytes[40..48].copy_from_slice(&self.synack_burst.to_ne_bytes());
        bytes[48..52].copy_from_slice(&self.rcv_wscale.to_ne_bytes());
        bytes[52..56].copy_from_slice(&self.features.to_ne_bytes());
        bytes[56..64].copy_from_slice(&self.validated_syn_pps.to_ne_bytes());
        bytes[64..72].copy_from_slice(&self.validated_syn_burst.to_ne_bytes());
    }
}

/// `struct xdp_quic_config` without its spare fields.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuicCell {
    pub enabled: bool,
    pub ports: [u16; QUIC_PORTS],
    pub initial_pps: u64,
    pub initial_burst: u64,
    pub unknown_version_pps: u64,
    pub unknown_version_burst: u64,
    /// `0` stands for the built-in cap in XDP, never for none.
    pub cid_pps: u64,
    pub cid_burst: u64,
}

impl QuicCell {
    pub(super) fn from_bytes(bytes: &[u8; QUIC_CONFIG_SIZE]) -> Self {
        let u64_at = |at: usize| u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8"));
        let mut ports = [0; QUIC_PORTS];
        for (index, port) in ports.iter_mut().enumerate() {
            let at = 8 + index * 2;
            *port = u16::from_ne_bytes([bytes[at], bytes[at + 1]]);
        }
        Self {
            enabled: u32::from_ne_bytes(bytes[0..4].try_into().expect("4")) != 0,
            ports,
            initial_pps: u64_at(24),
            initial_burst: u64_at(32),
            unknown_version_pps: u64_at(40),
            unknown_version_burst: u64_at(48),
            cid_pps: u64_at(56),
            cid_burst: u64_at(64),
        }
    }

    pub(super) fn write_into(&self, bytes: &mut [u8; QUIC_CONFIG_SIZE]) {
        bytes[0..4].copy_from_slice(&u32::from(self.enabled).to_ne_bytes());
        for (index, port) in self.ports.iter().enumerate() {
            let at = 8 + index * 2;
            bytes[at..at + 2].copy_from_slice(&port.to_ne_bytes());
        }
        for (at, value) in [
            (24, self.initial_pps),
            (32, self.initial_burst),
            (40, self.unknown_version_pps),
            (48, self.unknown_version_burst),
            (56, self.cid_pps),
            (64, self.cid_burst),
        ] {
            bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
        }
    }
}

/// A SipHash key as the maps store it. All zero means the slot is empty.
pub type SipKey = (u64, u64);

pub(super) fn key_bytes(key: SipKey) -> [u8; SIPHASH_KEY_SIZE] {
    let mut bytes = [0; SIPHASH_KEY_SIZE];
    bytes[..8].copy_from_slice(&key.0.to_ne_bytes());
    bytes[8..].copy_from_slice(&key.1.to_ne_bytes());
    bytes
}

pub(super) fn key_from_bytes(bytes: &[u8; SIPHASH_KEY_SIZE]) -> SipKey {
    (
        u64::from_ne_bytes(bytes[..8].try_into().expect("8")),
        u64::from_ne_bytes(bytes[8..].try_into().expect("8")),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BanEntry {
    pub expires_at_ns: u64,
    pub dropped_packets: u64,
    pub preset_id: u8,
    pub flags: u8,
    /// With [`BAN_FLAG_PREFIX`], the IPv6 key is a network this long.
    pub prefixlen: u8,
    /// With [`BAN_FLAG_AUTO`], the preset whose limit the source kept going over.
    pub cause: u8,
}

impl BanEntry {
    pub(super) fn to_bytes(self) -> [u8; BAN_ENTRY_SIZE] {
        let mut bytes = [0; BAN_ENTRY_SIZE];
        bytes[..8].copy_from_slice(&self.expires_at_ns.to_ne_bytes());
        bytes[8..16].copy_from_slice(&self.dropped_packets.to_ne_bytes());
        bytes[16] = self.preset_id;
        bytes[17] = self.flags;
        bytes[18] = self.prefixlen;
        bytes[19] = self.cause;
        bytes
    }

    pub(super) fn from_bytes(bytes: &[u8]) -> Option<Self> {
        Some(Self {
            expires_at_ns: u64::from_ne_bytes(bytes.get(..8)?.try_into().ok()?),
            dropped_packets: u64::from_ne_bytes(bytes.get(8..16)?.try_into().ok()?),
            preset_id: *bytes.get(16)?,
            flags: *bytes.get(17)?,
            prefixlen: *bytes.get(18)?,
            cause: *bytes.get(19)?,
        })
    }

    pub(super) const fn is_live(&self, now_ns: u64) -> bool {
        self.expires_at_ns == 0 || self.expires_at_ns > now_ns
    }

    /// `None` means permanent, as in [`BanRecord`].
    pub(super) const fn remaining_secs(&self, now_ns: u64) -> Option<u64> {
        if self.expires_at_ns == 0 {
            None
        } else {
            Some(self.expires_at_ns.saturating_sub(now_ns) / 1_000_000_000)
        }
    }

    pub(super) fn record(
        &self,
        ip: IpAddr,
        preset: BanPreset,
        now_ns: u64,
        creator: BanCreator,
    ) -> BanRecord {
        BanRecord {
            ip,
            preset,
            remaining_secs: self.remaining_secs(now_ns),
            dropped_packets: self.dropped_packets,
            creator: Some(creator),
            prefix_len: (self.flags & BAN_FLAG_PREFIX != 0).then_some(self.prefixlen),
        }
    }
}

impl XdpLimitValues {
    const fn fields(&self) -> [u64; LIMIT_FIELDS] {
        [
            self.rate_bytes,
            self.rate_burst,
            self.syn_pps,
            self.syn_burst,
            self.icmp_pps,
            self.icmp_burst,
            self.icmp_errors,
            self.frag_pps,
            self.frag_burst,
            self.amp_ephemeral,
            self.v4_prefix,
            self.v6_prefix,
            self.v6_max_ext,
            self.v6_ban_prefix,
        ]
    }

    pub(super) const fn from_fields(fields: [u64; LIMIT_FIELDS]) -> Self {
        Self {
            rate_bytes: fields[0],
            rate_burst: fields[1],
            syn_pps: fields[2],
            syn_burst: fields[3],
            icmp_pps: fields[4],
            icmp_burst: fields[5],
            icmp_errors: fields[6],
            frag_pps: fields[7],
            frag_burst: fields[8],
            amp_ephemeral: fields[9],
            v4_prefix: fields[10],
            v6_prefix: fields[11],
            v6_max_ext: fields[12],
            v6_ban_prefix: fields[13],
            icmp_echo_total_pps: 0,
        }
    }

    /// Leaves `v6_prefix_bans_only` as it was.
    pub(in crate::xdp) fn write_into(&self, bytes: &mut [u8; XDP_LIMITS_SIZE]) {
        for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.fields()) {
            *cell = value.to_ne_bytes();
        }
        bytes[ICMP_ECHO_TOTAL_OFFSET..ICMP_ECHO_TOTAL_OFFSET + 8]
            .copy_from_slice(&self.icmp_echo_total_pps.to_ne_bytes());
    }

    pub(super) fn from_bytes(bytes: &[u8; XDP_LIMITS_SIZE]) -> Self {
        let mut fields = [0; LIMIT_FIELDS];
        for (field, cell) in fields.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *field = u64::from_ne_bytes(*cell);
        }
        let mut echo = [0; 8];
        echo.copy_from_slice(&bytes[ICMP_ECHO_TOTAL_OFFSET..ICMP_ECHO_TOTAL_OFFSET + 8]);
        Self {
            icmp_echo_total_pps: u64::from_ne_bytes(echo),
            ..Self::from_fields(fields)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CidrRule {
    pub action: u8,
    pub preset_id: u8,
    pub set_id: u16,
}

impl CidrRule {
    /// Skips every XDP check, including the SYN proxy and the per-source buckets.
    #[must_use]
    pub const fn pass(set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_PASS,
            preset_id: PRESET_NONE,
            set_id,
        }
    }

    /// Skips drop lists and bans only, so that a spoofed source in the range still meets the
    /// stateless checks, the buckets and the SYN proxy.
    #[must_use]
    pub const fn trust(set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_TRUST,
            preset_id: PRESET_NONE,
            set_id,
        }
    }

    /// A source this rule matches is exempt from bans and drop lists.
    #[must_use]
    pub const fn exempts(self) -> bool {
        self.action == CIDR_ACTION_PASS || self.action == CIDR_ACTION_TRUST
    }

    #[must_use]
    pub const fn drop(preset_id: u8, set_id: u16) -> Self {
        Self {
            action: CIDR_ACTION_DROP,
            preset_id,
            set_id,
        }
    }

    #[must_use]
    pub const fn is_managed(self) -> bool {
        self.set_id >= CIDR_SET_MANAGED
    }

    pub(super) fn to_bytes(self) -> [u8; CIDR_RULE_SIZE] {
        let set_id = self.set_id.to_ne_bytes();
        [self.action, self.preset_id, set_id[0], set_id[1]]
    }

    pub(super) fn from_bytes(bytes: [u8; CIDR_RULE_SIZE]) -> Self {
        Self {
            action: bytes[0],
            preset_id: bytes[1],
            set_id: u16::from_ne_bytes([bytes[2], bytes[3]]),
        }
    }
}

pub(super) fn drop_slot_name(slot: u8) -> &'static str {
    DROP_SLOTS
        .iter()
        .find(|(id, _)| *id == slot)
        .map_or("unknown", |(_, name)| name)
}

impl XdpGuardValues {
    const fn fields(&self) -> [u64; GUARD_FIELDS] {
        [
            self.pps,
            self.pps_burst,
            self.ban_after,
            self.ban_window_secs,
            self.ban_secs,
        ]
    }

    pub(super) fn from_bytes(bytes: &[u8; GUARD_SIZE]) -> Self {
        let mut fields = [0; GUARD_FIELDS];
        for (field, cell) in fields.iter_mut().zip(bytes.as_chunks::<8>().0) {
            *field = u64::from_ne_bytes(*cell);
        }
        let [pps, pps_burst, ban_after, ban_window_secs, ban_secs] = fields;
        Self {
            pps,
            pps_burst,
            ban_after,
            ban_window_secs,
            ban_secs,
        }
    }

    /// Leaves the spare fields after the known ones as they were.
    pub(in crate::xdp) fn write_into(&self, bytes: &mut [u8; GUARD_SIZE]) {
        for (cell, value) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(self.fields()) {
            *cell = value.to_ne_bytes();
        }
    }
}

pub(super) const fn preset_from_id(id: u8) -> Option<BanPreset> {
    match id {
        PRESET_DITCHDDOS => Some(BanPreset::DitchDdos),
        PRESET_RATELIMIT => Some(BanPreset::RateLimit),
        PRESET_MANUAL => Some(BanPreset::Manual),
        _ => None,
    }
}

pub(super) fn cidr_key(network: IpNetwork) -> (bool, [u8; CIDR_KEY_V6_SIZE], usize) {
    let mut key = [0; CIDR_KEY_V6_SIZE];
    key[..4].copy_from_slice(&u32::from(network.netmask()).to_ne_bytes());
    match network {
        IpNetwork::V4(network) => {
            key[4..8].copy_from_slice(&network.network_address().octets());
            (true, key, CIDR_KEY_V4_SIZE)
        }
        IpNetwork::V6(network) => {
            key[4..20].copy_from_slice(&network.network_address().octets());
            (false, key, CIDR_KEY_V6_SIZE)
        }
    }
}

pub(super) fn network_from_key(key: &[u8]) -> Option<IpNetwork> {
    let prefix = u32::from_ne_bytes(key.get(..4)?.try_into().ok()?);
    let address = match key.len() {
        CIDR_KEY_V4_SIZE => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&key[4..]).ok()?)),
        CIDR_KEY_V6_SIZE => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&key[4..]).ok()?)),
        _ => return None,
    };
    IpNetwork::new(address, u8::try_from(prefix).ok()?).ok()
}
