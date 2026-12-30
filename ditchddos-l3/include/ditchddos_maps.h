/* Binary contract with ditchddos-l7/src/xdp/maps/abi.rs. */
#ifndef DITCHDDOS_MAPS_H
#define DITCHDDOS_MAPS_H

#include <linux/types.h>

#define DITCHDDOS_PIN_DIR "/sys/fs/bpf/ditchddos"
#define DITCHDDOS_LINK_PREFIX "link_"
/* The attached program, which L7 runs crafted packets through with BPF_PROG_TEST_RUN. */
#define DITCHDDOS_PROGRAM_PIN "prog_xdp_filter"

/* A preset id is its cell in xdp_presets_config and its drop counter in xdp_stats. */
#define PRESET_NONE 0
#define PRESET_DITCHDDOS 1
#define PRESET_RATELIMIT 2
#define PRESET_MANUAL 3
#define PRESET_GEOBLOCK 10
#define PRESET_MALICIOUS 11
#define PRESET_ANTI_AMP 12
#define PRESET_TLS_ANOMALY 13
#define PRESET_QUIC_ANOMALY 14
#define PRESET_SYNFLOOD 15
#define PRESET_ICMP 16
#define PRESET_FRAGMENT 17
#define PRESET_L4_ANOMALY 18
#define PRESET_BYTE_RATE 19
/* Subnets blocked by hand. Like manual bans they have no toggle, so their cell is always on. */
#define PRESET_MANUAL_BLOCK 20
/* Networks of chosen autonomous systems, loaded by L7 from ipsets/asn. */
#define PRESET_ASN 21
/* Budget drops and bad cookies of the SYN proxy. Its mode decides, so this cell is no toggle. */
#define PRESET_SYNPROXY 22
/* Ports the host firewall closes. Its mode decides, so this cell is no toggle either. */
#define PRESET_FIREWALL 23
/* Packets the protocol filters of declared services refuse. */
#define PRESET_PROTOCOL 24
/* TCP segments that belong to no connection, past the budget kept for the kernel's resets. */
#define PRESET_TCP_STATE 25
/* Sources a protected target's own lists refuse. */
#define PRESET_TARGET 26
/* Packets that match an attack signature. */
#define PRESET_SIGNATURE 27

/*
 * What a cell of xdp_presets_config holds. An object from before PRESET_OBSERVE drops on any value
 * but 0, so a writer looks for the xdp_observed pin first. The cells without a toggle take
 * PRESET_OBSERVE as well.
 */
#define PRESET_OFF 0
#define PRESET_ON 1
#define PRESET_OBSERVE 2 /* counts in xdp_observed what it would drop, and lets it pass */

/* Spare cells let later presets ship without a map change, which would invalidate the pins. */
#define PRESET_SLOTS 32

#define STAT_PASSED PRESET_NONE
#define STAT_WHITELISTED 4
#define STAT_MALFORMED 5
#define STAT_NON_IP 6

/* Skips every check. Only for sources that cannot be spoofed, such as a load balancer's own link. */
#define CIDR_ACTION_PASS 0
#define CIDR_ACTION_DROP 1
/* Skips drop lists and bans, but the stateless checks, buckets and SYN proxy still apply. */
#define CIDR_ACTION_TRUST 2

/* The L7 sync owns these set ids and leaves every other entry alone. */
#define CIDR_SET_MANAGED 0x8000
/*
 * The one managed set of administrator networks and cluster peers, as every L7 has named it. Of the
 * managed `trust` entries only these also pass the host firewall and the second program. The others
 * are a country, an AS or a CDN, exempt from lists and bans alone.
 */
#define CIDR_SET_TRUSTED 0xf135
/* Local address space trusted by attach, which records each entry in xdp_cidr_local. */
#define CIDR_SET_LOCAL 0x7fff
/* Local space that is not on a filtered interface, whose sources are exempt from lists and bans alone. */
#define CIDR_SET_LOCAL_LISTS 0x7ffe
#define CIDR_LOCAL_MAX_ENTRIES 256

/*
 * Each family has two tries, xdp_cidr_vN and xdp_cidr_vN_alt, and the filter reads the one whose id
 * sits in cell 0 of xdp_cidr_vN_active. L7 replaces a set by filling the idle trie and switching
 * that cell. Whoever writes a trie holds flock(LOCK_EX) on the pin directory from reading the cell
 * to its last write, or a switch in between would leave the write in the idle trie.
 */
#define CIDR_ALT_SUFFIX "_alt"
#define CIDR_ACTIVE_SUFFIX "_active"

/* Filter auto-bans and L7 rule bans, whose number an attacker controls. */
#define BAN_MAX_ENTRIES (1 << 20)
/* Bans an operator wrote: the CLI's, L7's manual list (at most 100 000) and single IPv6 addresses. */
#define OPERATOR_BAN_MAX_ENTRIES (1 << 17)
#define CIDR_V4_MAX_ENTRIES (1 << 23)
#define CIDR_V6_MAX_ENTRIES (1 << 21)
#define BUCKET_MAX_ENTRIES (1 << 17)
#define FRAGMENT_BUCKET_MAX_ENTRIES (1 << 15)
#define AMP_PORT_SLOTS 65536
#define PORT_SLOTS 65536
#define SYN_VALIDATED_MAX_ENTRIES (1 << 18)
/* IPv6 sources are capped per /64 and /48, so their table can be the smaller one. */
#define SYN_VALIDATED_V6_MAX_ENTRIES (1 << 17)
/* IPv6 /64s and /48s with a validation count; an IPv4 address is one client and needs none. */
#define SYN_VALIDATED_NET_MAX_ENTRIES (1 << 16)
/*
 * Validations one IPv6 /64, and one /48, may hold per validated_ttl_secs, so that neither can evict
 * everyone else's: a /48 holds 65 536 /64s, which would otherwise fill the table on their own.
 */
#define SYN_VALIDATED_PER_NET 16
#define SYN_VALIDATED_PER_SITE 256
#define QUIC_BUCKET_MAX_ENTRIES (1 << 17)
#define QUIC_VN_BUCKET_MAX_ENTRIES (1 << 15)
/* One bit per IPv4 /24, in 64-bit words. */
#define CIDR_V4_HINT_WORDS (1 << 18)
/* One bit per /27 of 2000::/3, the global unicast space; other sources always read the trie. */
#define CIDR_V6_HINT_WORDS (1 << 18)

/* ban_entry.flags: written from L7's list of manual bans, which may remove only these. */
#define BAN_FLAG_STORED 0x1
/* Written by an L7 rule, which tells such a ban apart from one made with `ditchddos-xdp ban`. */
#define BAN_FLAG_L7 0x2
/* The key is an IPv6 network of prefixlen bits, matched against xdp_limits.v6_ban_prefix. */
#define BAN_FLAG_PREFIX 0x4
/* Written by the filter itself for a source that kept going over a limit; `cause` names the preset. */
#define BAN_FLAG_AUTO 0x8

struct ban_entry {
	/* bpf_ktime_get_ns() clock, 0 = permanent. Read on the coarse clock, so up to a tick late. */
	__u64 expires_at_ns;
	__u64 dropped_packets;
	__u8 preset_id;
	__u8 flags;
	__u8 prefixlen;
	__u8 cause;
	__u8 reserved[4];
};

struct cidr_rule {
	__u8 action;
	__u8 preset_id;
	__u16 set_id;
};

struct cidr_key_v4 {
	__u32 prefixlen;
	__u32 addr;
};

struct cidr_key_v6 {
	__u32 prefixlen;
	__u8 addr[16];
};

/* Spare fields let later tunables ship without a map change, like PRESET_SLOTS. */
struct xdp_limits {
	__u64 rate_bytes;
	__u64 rate_burst;
	__u64 syn_pps;
	__u64 syn_burst;
	__u64 icmp_pps;
	__u64 icmp_burst;
	__u64 icmp_errors;
	__u64 frag_pps;
	__u64 frag_burst;
	__u64 amp_ephemeral;
	__u64 v4_prefix;
	__u64 v6_prefix;
	__u64 v6_max_ext;
	/* 0 or 128: IPv6 bans hold single addresses only. */
	__u64 v6_ban_prefix;
	/*
	 * Set by L7 after a walk of xdp_banlist_v6 found only prefix bans, and cleared by whoever
	 * writes a single-address one or changes these limits, so that a v6 packet then pays one
	 * ban lookup and not two. Only userspace writes it: escalation adds single addresses only
	 * while v6_ban_prefix is 0 or 128, when the flag is not obeyed.
	 */
	__u64 v6_prefix_bans_only;
	/*
	 * Echo requests from every source together, so that a random-source flood is not answered
	 * one reply per packet. Was spare before, so an older writer leaves it at 0, which is off.
	 */
	__u64 icmp_echo_total_pps;
};

/*
 * Lives in its own map so that pins from before it are seeded on the next attach. Every field at 0
 * is off. A source whose limit drops exceed ban_after within ban_window_secs is banned for ban_secs
 * under PRESET_DITCHDDOS, so a sustained flood costs one ban lookup per packet instead of buckets.
 */
struct xdp_source_guard {
	__u64 pps; /* every packet of a source, whatever its protocol, counted under PRESET_BYTE_RATE */
	__u64 pps_burst;
	__u64 ban_after;
	__u64 ban_window_secs;
	__u64 ban_secs;
	__u64 reserved[3];
};

#define GUARD_MAX_BAN_SECS (30ULL * 86400ULL)

/*
 * The filter multiplies a rate by up to a second of nanoseconds, and a packet rate by MILLI_TOKENS
 * before that, in 64 bits. Every writer of a rate or burst keeps to these.
 */
#define LIMIT_MAX_RATE_BYTES 10000000000ULL
#define LIMIT_MAX_PPS 10000000ULL
#define LIMIT_MAX_BURST (1ULL << 50)

/*
 * xdp_cidr_v4_hint lets a source in a /24 without any rule skip the trie, and xdp_cidr_v6_hint one
 * in a /27 of 2000::/3. Whoever adds a prefix sets its bits before and after the insert, with
 * atomic ORs on the mapped words. The filter trusts both hints only until valid_until_ns, a lease
 * that L7 renews after it has rebuilt them from the tries, so a writer that does not know a hint
 * costs speed and never a rule.
 */
struct cidr_hint_state {
	__u64 valid_until_ns; /* as ban_entry.expires_at_ns, 0 = never */
	/*
	 * The lease of xdp_cidr_v6_hint alone. Only an L7 that holds that map sets it; an older one
	 * writes it as 0 with every renewal, so a v6 hint it never fills is not trusted.
	 */
	__u64 v6_valid_until_ns;
	__u64 reserved[2];
};

struct cidr_local_key {
	__u32 prefixlen;
	__u32 family; /* AF_INET or AF_INET6 */
	__u8 addr[16];
};

/* IPv4 sources are stored as ::ffff:a.b.c.d, so that both families share one path. */
struct bucket_key {
	__u8 addr[16];
};

/* Tokens are signed: CPUs racing past the last token overdraw it by at most one cost each. */
struct bucket {
	__s64 tokens;
	__u64 last_refill_ns;
};

/* The byte and packet budgets of one source, which every packet pays together. */
struct rate_bucket {
	__s64 byte_tokens;
	__s64 packet_tokens;
	__u64 last_refill_ns;
};

#define SYNPROXY_OFF 0
#define SYNPROXY_ON 1
#define SYNPROXY_AUTO 2

#define SYNPROXY_NO_WSCALE 0x1
#define SYNPROXY_NO_SACK 0x2
#define SYNPROXY_NO_TIMESTAMPS 0x4

/* Cells of xdp_synproxy_stats. */
#define SYNPROXY_STAT_SYN 0 /* SYNs to protected ports, which auto mode watches */
#define SYNPROXY_STAT_SYNACK_SENT 1
#define SYNPROXY_STAT_BUDGET_DROP 2
#define SYNPROXY_STAT_EGRESS_DROP 3 /* SYN-ACKs of the kernel over the budget */
#define SYNPROXY_STAT_COOKIE_OK 4
#define SYNPROXY_STAT_COOKIE_BAD 5
#define SYNPROXY_STAT_VALIDATED_PASS 6
#define SYNPROXY_STAT_ASSIGN_FAILED 7
/* SYNs the proxy cannot rebuild (IP options, IPv6 extension headers, fragments), dropped. */
#define SYNPROXY_STAT_SHAPE_DROP 8
/* SYNs of validated sources over validated_syn_pps, answered with a cookie instead. */
#define SYNPROXY_STAT_VALIDATED_CAPPED 9
#define SYNPROXY_STAT_SLOTS 16

/* Two cookie periods plus slack: TC keeps completing handshakes this long after turning off. */
#define SYNPROXY_ACK_GRACE_NS (130ULL * 1000000000ULL)
#define SYN_COOKIE_PERIOD_NS (64ULL * 1000000000ULL)

/* What a zero in the fields below means, so that pins from before them get the cap too. */
#define SYNPROXY_VALIDATED_SYN_PPS 100
#define SYNPROXY_VALIDATED_SYN_BURST 200
#define QUIC_CID_PPS 100000
#define QUIC_CID_BURST 200000

#define QUIC_PORTS 8
#define QUIC_CID_LEN 8
#define QUIC_CID_SLOT_BIT 0x80

struct siphash_key {
	__u64 k0;
	__u64 k1;
};

struct xdp_synproxy_config {
	__u32 mode;
	__u32 active; /* what XDP obeys; L7 flips it in auto mode */
	__u32 key_slot; /* slot of xdp_synproxy_keys that new cookies use */
	__u32 handshake_ready; /* the kfunc exists and TC ingress is attached */
	__u64 ack_until_ns;
	__u64 validated_ttl_secs;
	__u64 synack_max_pps; /* 0 = unlimited */
	__u64 synack_burst;
	__u32 rcv_wscale;
	__u32 features; /* SYNPROXY_NO_*: what the sysctls make the kernel refuse in a request */
	/* SYNs per second and address that skip the proxy once validated. Over it, cookies again. */
	__u64 validated_syn_pps;
	__u64 validated_syn_burst;
	__u64 reserved[7];
};

struct quic_cid_key {
	__u8 cid[QUIC_CID_LEN];
};

/* One host-wide budget: the SYN-ACKs of the SYN proxy, or the echo requests answered. */
struct synack_budget {
	__s64 tokens;
	__u64 last_refill_ns;
};

struct xdp_quic_config {
	__u32 enabled;
	__u32 reserved0;
	__u16 ports[QUIC_PORTS]; /* all zero = 443 */
	__u64 initial_pps;
	__u64 initial_burst;
	__u64 unknown_version_pps; /* 0 drops versions other than 1 and 2 */
	__u64 unknown_version_burst;
	/* Packets per second addressed to one connection ID we issued, from every source together. */
	__u64 cid_pps;
	__u64 cid_burst;
	__u64 reserved[7];
};

#define FW_MODE_NO_BLOCK 0
#define FW_MODE_ALLOW_SELECTED 1
#define FW_MODE_DENY_SELECTED 2

/* Nothing is enforced until L7 has an SSH port to keep open. */
#define FW_STATE_PENDING 0
#define FW_STATE_ENFORCED 1

#define FW_ICMP_ALLOW 0
#define FW_ICMP_LIMIT 1
#define FW_ICMP_DENY 2 /* echo requests only: errors about the host's own traffic always pass */

/*
 * A cell of xdp_fw_ports, indexed by destination port. The low byte is the firewall's, the next
 * two bytes name the protocol filter of a declared TCP and UDP service on that port.
 */
#define FW_PORT_TCP 0x1 /* listed in the rules */
#define FW_PORT_UDP 0x2
#define FW_PORT_TCP_SCOPED 0x4 /* listed for the sources in xdp_fw_src_rules only */
#define FW_PORT_UDP_SCOPED 0x8
#define FW_PORT_TCP_ALWAYS 0x10 /* SSH, L7's binds and declared services: open in every mode */
#define FW_PORT_UDP_ALWAYS 0x20
#define FW_PORT_TCP_KIND_SHIFT 8
#define FW_PORT_UDP_KIND_SHIFT 16

/* fw_src_key.kind besides IPPROTO_TCP and IPPROTO_UDP, whose port field is 0 unless named. */
#define FW_SRC_ADMIN 255 /* passes every rule and mode */
#define FW_SRC_WG_PEER 254
#define FW_SRC_DNS_CLIENT 253
#define FW_SRC_MAX_ENTRIES 16384
#define FW_FLOW_MAX_ENTRIES 65536

struct xdp_fw_config {
	__u32 mode;
	__u32 state;
	__u32 icmp;
	/* Written by attach: TC egress records the host's own flows, so replies are matched exactly. */
	__u32 flows_ready;
	/* Without flows: TCP replies, and UDP from ports 53 and 123, pass into this range. */
	__u16 ephemeral_low;
	__u16 ephemeral_high;
	/* Any protocol filter is declared, so packets pay the port lookup in no_block as well. */
	__u32 protocols;
	__u64 flow_ttl_secs; /* how long a UDP flow's replies pass after its last packet out */
	/* Kept open in every mode; the state stays pending while it is 0. */
	__u16 ssh_port;
	__u16 reserved0;
	__u32 reserved1;
	__u64 reserved[3];
};

/* The kind, pad and port are always whole in the prefix, so a lookup matches them exactly. */
struct fw_src_key {
	__u32 prefixlen;
	__u8 kind;
	__u8 pad;
	__u16 port;
	__u8 addr[16]; /* IPv4 as ::ffff:a.b.c.d */
};

#define FW_SRC_KEY_FIXED_BITS 32

struct fw_flow_key {
	__u8 remote[16];
	__u16 remote_port;
	__u16 local_port;
	__u8 proto;
	__u8 pad[3];
};

#define PROTO_NONE 0
#define PROTO_WIREGUARD 1
#define PROTO_DNS 2
#define PROTO_DNS_RESOLVER 3 /* queries only from FW_SRC_DNS_CLIENT sources */
#define PROTO_FTP 4
#define PROTO_SSH 5
#define PROTO_KINDS 8

#define PROTO_FLAG_PEERS 0x1 /* WireGuard initiations only from FW_SRC_WG_PEER sources */
#define PROTO_FLAG_DROP_ANY 0x2 /* DNS queries of type ANY */

/* Rates in thousandths of a packet per second, so that SSH can meter per minute. */
struct xdp_proto_config {
	__u64 rate_milli;
	__u64 burst;
	__u64 ban_after; /* excess packets within ban_window_secs, 0 = never ban */
	__u64 ban_window_secs;
	__u64 ban_secs;
	__u64 flags;
	__u64 reserved[2];
};

/* Cells of xdp_proto_stats: PROTO_STAT(kind, reason). */
#define PROTO_REASON_SHAPE 0
#define PROTO_REASON_RATE 1
#define PROTO_REASON_SOURCE 2
#define PROTO_REASON_REFLECTION 3
#define PROTO_REASONS 4
#define PROTO_STAT(kind, reason) ((kind) * PROTO_REASONS + (reason))
#define PROTO_STAT_SLOTS (PROTO_KINDS * PROTO_REASONS)

struct proto_bucket_key {
	__u8 addr[16];
	__u32 kind; /* PROTO_*, with PROTO_STRIKE for the strike bucket */
};

#define PROTO_STRIKE 0x100

#define CAPTURE_DROPPED 0x1
#define CAPTURE_PASSED 0x2
#define CAPTURE_BYTES 128
#define CAPTURE_RING_BYTES (1 << 22)

/* What XDP copies into xdp_capture while enabled and before until_ns. Zero filters take all. */
struct xdp_capture_config {
	__u32 enabled;
	__u32 which; /* CAPTURE_DROPPED, CAPTURE_PASSED or both */
	__u32 preset; /* the drop counter's slot, 0 = any */
	__u16 port; /* destination port, 0 = any */
	__u8 proto; /* IPPROTO_*, 0 = any */
	__u8 reserved0;
	__u32 sample_one_in;
	__u32 reserved1;
	__u64 max_pps; /* records per second from every CPU together */
	__u64 until_ns; /* bpf_ktime_get_ns clock */
	__u64 reserved[3];
};

struct capture_record {
	__u64 ts_ns; /* bpf_ktime_get_ns */
	__u32 len; /* of the frame */
	__u32 caplen; /* bytes in data */
	__u32 ifindex;
	__u16 slot; /* the counter the verdict went to */
	__u8 dropped;
	__u8 reserved;
	__u8 data[CAPTURE_BYTES];
};

/*
 * The programs xdp_filter tail-calls, in xdp_programs. Each is verified on its own and has a stack
 * of its own, which one program no longer had room for on 6.1 and 6.8.
 */
#define STAGE_TARGET 0 /* xdp_filter for a packet to a protected target, under its profile */
#define STAGE_SERVICES 1 /* target lists, signatures, service filters and TCP state */
#define STAGE_SLOTS 8

#define STAGE_FLAG_TARGETS 0x1
#define STAGE_FLAG_SERVICES 0x2 /* a port of xdp_fw_ports names a SERVICE_* kind */
#define STAGE_FLAG_TCP_STATE 0x4
#define STAGE_FLAG_SIGNATURES 0x8
#define STAGE_FLAG_SAMPLES 0x10
/* xdp_local_addrs holds every address of the host, so any other destination is forwarded. */
#define STAGE_FLAG_LOCAL_ADDRS 0x20
/* Counts what arrives for each destination in xdp_destinations, before any filter. */
#define STAGE_FLAG_DESTINATIONS 0x40
/* The target lookup, the address list and the destination counters need no second program. */
#define STAGE_FLAGS_SECOND 0x1f

struct xdp_stage_config {
	__u32 flags;
	__u32 sample_one_in;
	__u64 sample_until_ns; /* bpf_ktime_get_ns clock */
	/* Segments of no known connection that still reach the kernel, so that it resets a few. */
	__u64 unknown_pps;
	__u64 unknown_burst;
	__u64 flow_idle_secs; /* how long a forwarded connection may be silent */
	__u64 sample_max_pps;
	__u64 reserved[2];
};

/* Protected targets: a destination prefix, and on it ports and a protocol, under one profile. */
#define TARGET_MAX_ENTRIES 4096
#define TARGET_RULES 8
#define PROFILE_SLOTS 64 /* 0 is the host itself */
#define TARGET_LIST_MAX_ENTRIES (1 << 21)

struct target_key {
	__u32 prefixlen;
	__u8 addr[16]; /* IPv4 as ::ffff:a.b.c.d */
};

struct target_rule {
	__u8 proto; /* 0 = any */
	__u8 profile; /* 0 ends the list */
	__u16 port_low; /* 0 to 65535 also takes packets without ports */
	__u16 port_high;
	__u16 reserved;
};

struct target_entry {
	struct target_rule rules[TARGET_RULES]; /* the first match decides */
};

#define PROFILE_OBSERVE 0x1 /* nothing the filters find is dropped, only counted */
#define PROFILE_IGNORE_LISTS 0x2 /* the host's country, ASN and malicious lists do not apply */
#define PROFILE_LISTS 0x4 /* xdp_target_lists holds entries of this profile */
#define PROFILE_ALLOW_ONLY 0x8 /* only sources its lists allow pass */
#define PROFILE_SYN_RESET 0x10 /* under a SYN flood, sources prove themselves by a reset cookie */
#define PROFILE_NO_TCP_STATE 0x20

struct xdp_profile {
	struct xdp_limits limits;
	struct xdp_source_guard guard;
	__u32 flags;
	__u32 preset_override; /* bits of the presets this profile decides itself */
	__u32 preset_value;
	__u32 reserved0;
	__u64 reserved[6];
};

#define TARGET_LIST_DENY 1
#define TARGET_LIST_ALLOW 2

struct target_list_key {
	__u32 prefixlen;
	__u32 profile;
	__u8 addr[16];
};

#define TARGET_LIST_FIXED_BITS 32

struct xdp_target_stats {
	__u64 passed_packets;
	__u64 passed_bytes;
	__u64 dropped_packets;
	__u64 dropped_bytes;
};

/*
 * Forwarded connections, recorded by TC egress. One moves from xdp_tcp_half to xdp_tcp_flows once
 * the client acknowledges the server's sequence number, so spoofed SYNs never evict a real one.
 */
#define TCP_FLOW_MAX_ENTRIES (1 << 18)
#define TCP_HALF_MAX_ENTRIES (1 << 16)
#define LOCAL_ADDR_MAX_ENTRIES 4096

struct tcp_flow_key {
	__u8 remote[16];
	__u8 local[16];
	__be16 remote_port;
	__be16 local_port;
};

struct tcp_half {
	__u64 at_ns;
	__u32 expected_ack; /* the server's sequence number plus one */
	__u32 reserved;
};

/*
 * Service kinds past the PROTO_* ones, in the same bytes of xdp_fw_ports, with their settings in
 * xdp_service_config. An object from before them would read a kind modulo PROTO_KINDS, so a writer
 * looks for the xdp_service_config pin first.
 */
#define SERVICE_SOURCE 8 /* Source engine and other A2S games */
#define SERVICE_FIVEM 9
#define SERVICE_MINECRAFT 10 /* Java Edition, TCP */
#define SERVICE_RAKNET 11 /* Bedrock before 26.60 and other RakNet games */
#define SERVICE_WEBRTC 12 /* Bedrock's NetherNet: STUN and DTLS */
#define SERVICE_TEAMSPEAK 13
#define SERVICE_OPENVPN 14
#define SERVICE_MUMBLE 15
#define SERVICE_SIP 16
#define SERVICE_FIVEM_TCP 17
#define SERVICE_DNS 18
#define SERVICE_DNS_TCP 19
#define SERVICE_TLS 20
#define SERVICE_HTTP 21
#define SERVICE_TCP 22 /* any TCP service: new connections are metered */
#define SERVICE_REDIS 23
#define SERVICE_RDP 24
#define SERVICE_RDP_UDP 25
#define SERVICE_CS2 26
#define SERVICE_CSGO 27
#define SERVICE_SCPSL 28 /* SCP: Secret Laboratory, LiteNetLib */
#define SERVICE_WIREGUARD 29
#define SERVICE_QUIC 30
#define SERVICE_UDP 31 /* any UDP service: every packet is metered */
#define SERVICE_KINDS 64

struct xdp_service_config {
	/* Queries, handshakes or new connections of one source, in thousandths a second. 0 = off. */
	__u64 rate_milli;
	__u64 burst;
	__u64 all_pps; /* every packet of one source */
	__u64 all_burst;
	__u64 total_pps; /* what rate_milli meters, from every source together */
	__u64 total_burst;
	__u64 reserved[2];
};

#define SERVICE_STAT(kind, reason) ((kind) * PROTO_REASONS + (reason))
#define SERVICE_STAT_SLOTS (SERVICE_KINDS * PROTO_REASONS)
#define SERVICE_BUCKET_ALL 0x200 /* proto_bucket_key.kind of the all_pps bucket */

/*
 * A packet as signatures see it. words[0]: protocol, TCP flags, TTL, 0, IP length, TCP window;
 * words[1]: source port, destination port, 0, 0; words[2]: the first eight payload bytes, zero past
 * its end. Bytes sit in this order from the lowest, and 16-bit values are in network order.
 */
#define SIGNATURE_WORDS 3
#define SIGNATURE_SLOTS 8
#define SIGNATURE_OFF 0
#define SIGNATURE_DROP 1
#define SIGNATURE_OBSERVE 2

struct xdp_signature {
	__u64 value[SIGNATURE_WORDS];
	__u64 mask[SIGNATURE_WORDS];
	__u64 until_ns; /* bpf_ktime_get_ns clock, 0 = until removed */
	__u32 action;
	__u32 profile; /* only packets to this target, 0 = all */
};

struct packet_sample {
	__u64 words[SIGNATURE_WORDS];
	__u8 source[16];
	__u8 dest[16];
	__u32 profile;
	__u32 reserved;
};

#define SAMPLE_RING_BYTES (1 << 19)

/* What a packet counts as in dst_traffic. A fragment is one whatever it carries. */
#define DST_CLASS_TCP_SYN 0
#define DST_CLASS_TCP 1
#define DST_CLASS_UDP 2
#define DST_CLASS_UDP_AMP 3 /* from a source port of xdp_amp_ports */
#define DST_CLASS_ICMP 4
#define DST_CLASS_FRAGMENT 5
#define DST_CLASS_OTHER 6
#define DST_CLASSES 7
#define DST_MAX_ENTRIES (1 << 13)

/* One CPU's share of what arrived for a destination, keyed by a bucket_key. */
struct dst_traffic {
	__u64 packets;
	__u64 bytes; /* of whole frames, as the link carries them */
	__u64 class_bytes[DST_CLASSES];
	__u32 amp_port; /* source port of the last DST_CLASS_UDP_AMP packet */
	__u32 reserved;
};

_Static_assert(sizeof(struct dst_traffic) == 80, "dst_traffic ABI");
_Static_assert(sizeof(struct xdp_stage_config) == 64, "xdp_stage_config ABI");
_Static_assert(sizeof(struct target_key) == 20, "target_key ABI");
_Static_assert(sizeof(struct target_entry) == 64, "target_entry ABI");
_Static_assert(sizeof(struct xdp_profile) == 256, "xdp_profile ABI");
_Static_assert(sizeof(struct target_list_key) == 24, "target_list_key ABI");
_Static_assert(sizeof(struct xdp_target_stats) == 32, "xdp_target_stats ABI");
_Static_assert(sizeof(struct tcp_flow_key) == 36, "tcp_flow_key ABI");
_Static_assert(sizeof(struct tcp_half) == 16, "tcp_half ABI");
_Static_assert(sizeof(struct xdp_service_config) == 64, "xdp_service_config ABI");
_Static_assert(sizeof(struct xdp_signature) == 64, "xdp_signature ABI");
_Static_assert(sizeof(struct packet_sample) == 64, "packet_sample ABI");
_Static_assert(sizeof(struct xdp_capture_config) == 64, "xdp_capture_config ABI");
_Static_assert(sizeof(struct capture_record) == 152, "capture_record ABI");
_Static_assert(sizeof(struct xdp_fw_config) == 64, "xdp_fw_config ABI");
_Static_assert(sizeof(struct fw_src_key) == 24, "fw_src_key ABI");
_Static_assert(sizeof(struct fw_flow_key) == 24, "fw_flow_key ABI");
_Static_assert(sizeof(struct xdp_proto_config) == 64, "xdp_proto_config ABI");
_Static_assert(sizeof(struct proto_bucket_key) == 20, "proto_bucket_key ABI");
_Static_assert(sizeof(struct ban_entry) == 24, "ban_entry ABI");
_Static_assert(sizeof(struct cidr_rule) == 4, "cidr_rule ABI");
_Static_assert(sizeof(struct cidr_key_v4) == 8, "cidr_key_v4 ABI");
_Static_assert(sizeof(struct cidr_key_v6) == 20, "cidr_key_v6 ABI");
_Static_assert(sizeof(struct xdp_limits) == 128, "xdp_limits ABI");
_Static_assert(sizeof(struct xdp_source_guard) == 64, "xdp_source_guard ABI");
_Static_assert(sizeof(struct cidr_hint_state) == 32, "cidr_hint_state ABI");
_Static_assert(sizeof(struct cidr_local_key) == 24, "cidr_local_key ABI");
_Static_assert(sizeof(struct bucket) == 16, "bucket ABI");
_Static_assert(sizeof(struct rate_bucket) == 24, "rate_bucket ABI");
_Static_assert(sizeof(struct siphash_key) == 16, "siphash_key ABI");
_Static_assert(sizeof(struct xdp_synproxy_config) == 128, "xdp_synproxy_config ABI");
_Static_assert(sizeof(struct synack_budget) == 16, "synack_budget ABI");
_Static_assert(sizeof(struct xdp_quic_config) == 128, "xdp_quic_config ABI");
_Static_assert(sizeof(struct quic_cid_key) == 8, "quic_cid_key ABI");

#endif
