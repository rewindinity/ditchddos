/* Binary contract with ditchddos-l7/src/xdp/maps.rs. */
#ifndef DITCHDDOS_MAPS_H
#define DITCHDDOS_MAPS_H

#include <linux/types.h>

#define DITCHDDOS_PIN_DIR "/sys/fs/bpf/ditchddos"
#define DITCHDDOS_LINK_PREFIX "link_"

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

/* Spare cells let later presets ship without a map change, which would invalidate the pins. */
#define PRESET_SLOTS 32

#define STAT_PASSED PRESET_NONE
#define STAT_WHITELISTED 4
#define STAT_MALFORMED 5
#define STAT_NON_IP 6

#define CIDR_ACTION_PASS 0
#define CIDR_ACTION_DROP 1

/* The L7 sync owns these set ids and leaves every other entry alone. */
#define CIDR_SET_MANAGED 0x8000

#define BAN_MAX_ENTRIES (1 << 20)
#define CIDR_V4_MAX_ENTRIES (1 << 23)
#define CIDR_V6_MAX_ENTRIES (1 << 21)
#define BUCKET_MAX_ENTRIES (1 << 17)
#define FRAGMENT_BUCKET_MAX_ENTRIES (1 << 15)
#define AMP_PORT_SLOTS 65536

/* ban_entry.flags: written from L7's list of manual bans, which may remove only these. */
#define BAN_FLAG_STORED 0x1
/* Written by an L7 rule, which tells such a ban apart from one made with `ditchddos-xdp ban`. */
#define BAN_FLAG_L7 0x2

struct ban_entry {
	__u64 expires_at_ns; /* bpf_ktime_get_ns() clock, 0 = permanent */
	__u64 dropped_packets;
	__u8 preset_id;
	__u8 flags;
	__u8 reserved[6];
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
	__u64 reserved[3];
};

/* IPv4 sources are stored as ::ffff:a.b.c.d, so that both families share one path. */
struct bucket_key {
	__u8 addr[16];
};

struct bucket {
	__u64 tokens;
	__u64 last_refill_ns;
};

_Static_assert(sizeof(struct ban_entry) == 24, "ban_entry ABI");
_Static_assert(sizeof(struct cidr_rule) == 4, "cidr_rule ABI");
_Static_assert(sizeof(struct cidr_key_v4) == 8, "cidr_key_v4 ABI");
_Static_assert(sizeof(struct cidr_key_v6) == 20, "cidr_key_v6 ABI");
_Static_assert(sizeof(struct xdp_limits) == 128, "xdp_limits ABI");

#endif
