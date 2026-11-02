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

struct ban_entry {
	__u64 expires_at_ns; /* bpf_ktime_get_ns() clock, 0 = permanent */
	__u64 dropped_packets;
	__u8 preset_id;
	__u8 reserved[7];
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

_Static_assert(sizeof(struct ban_entry) == 24, "ban_entry ABI");
_Static_assert(sizeof(struct cidr_rule) == 4, "cidr_rule ABI");
_Static_assert(sizeof(struct cidr_key_v4) == 8, "cidr_key_v4 ABI");
_Static_assert(sizeof(struct cidr_key_v6) == 20, "cidr_key_v6 ABI");

#endif
