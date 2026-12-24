#include <linux/bpf.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "ditchddos_maps.h"
#include "ditchddos_siphash.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#ifndef ETH_P_QINQ1
#define ETH_P_QINQ1 0x9100
#endif

#define NO_VERDICT (-1)
#define NOT_DROPPED STAT_PASSED

#define HTTPS_PORT 443
#define NSEC_PER_SEC 1000000000ULL
#define MILLI_TOKENS 1000
#define MAX_REFILL_SECS 60

#define TLS_CONTENT_HANDSHAKE 0x16
#define TLS_HANDSHAKE_CLIENT_HELLO 0x01
#define TLS_MAX_RECORD 16384

#define QUIC_V1 0x00000001
#define QUIC_V2 0x6b3343cf
#define QUIC_MIN_DATAGRAM 1200
#define QUIC_MAX_CID 20
#define QUIC_TYPE_INITIAL 0
#define QUIC_TYPE_0RTT 1
#define QUIC_TYPE_HANDSHAKE 2

#define TCP_OPT_EOL 0
#define TCP_OPT_NOP 1
#define TCP_OPT_MSS 2
#define TCP_OPT_WSCALE 3
#define TCP_OPT_SACK_PERM 4
#define TCP_OPT_TIMESTAMP 8
#define TCP_MAX_OPTIONS 40
#define TCP_OPTION_STEPS 16
#define TCP_MAX_WSCALE 14
#define SYNACK_TTL 64
#define SYNACK_TCP_SHORT 24
#define SYNACK_TCP_LONG 40
/* ETH_ZLEN less an untagged IPv4 reply without timestamps. */
#define SYNACK_PADDING 2

/* The low bits of a cookie: MSS index, counter parity, key slot. The hash fills the rest. */
#define COOKIE_LOW_BITS 0xf
/* The low bits of our TSval carry what a cookie without state cannot, as cookie_init_timestamp. */
#define TS_OPT_WSCALE_NONE 0xf
#define TS_OPT_SACK 0x10
#define TS_OPT_ECN 0x20
#define TS_OPT_MASK 0x3f
#define BUDGET_REFILL_NS 1000000ULL
#define BUCKET_REFILL_NS 1000000LL
/* Ban drops counted one by one; past this, one in BAN_COUNT_SAMPLE is counted for all of them. */
#define BAN_COUNT_EXACT 64
#define BAN_COUNT_SAMPLE 64
/* What synproxy_ack leaves in the metadata for TC. */
#define ACK_META_PASS 0xd17c0a01U
#define ACK_META_ASSIGN 0xd17c0a02U
#define ACK_META_SOCKET 0xd17c0a03U /* as ACK_META_PASS, for a segment some socket owns */

#define PMTU_MIN_V4 552
#define PMTU_MIN_V6 1280

#define V6_MAX_EXTHDR 4
#define V6_MAX_CHAIN 512
/* Above the largest offset of a transport header: VLAN tags, the IPv6 header and its chain. */
#define L4_OFFSET_MASK 1023

/* How synproxy_syn sees a packet. */
#define SYN_V4 0x1
#define SYN_UNANSWERABLE 0x2 /* a SYN behind IP options, extension headers or in a fragment */
#define SYN_NO_TRANSPORT 0x4 /* an IPv6 chain that hides the transport header */
_Static_assert(PROFILE_SYN_RESET >> 1 == 0x8, "SYN_BY_RESET is that flag shifted, without a branch");
#define SYN_BY_RESET 0x8 /* to a target whose sources prove themselves with a cookie and a reset */

#define IPPROTO_ROUTING_ 43
#define IPPROTO_FRAGMENT_ 44
#define IPPROTO_ICMPV6_ 58
#define IPPROTO_NONE_ 59
#define IPPROTO_DSTOPTS_ 60
#define IPPROTO_MH_ 135

struct vlan_tag {
	__be16 tci;
	__be16 encapsulated_proto;
};

enum fragment_kind { FRAGMENT_NONE, FRAGMENT_FIRST, FRAGMENT_LATER, FRAGMENT_ATOMIC };
enum icmp_class { ICMP_PASS, ICMP_DROP, ICMP_LIMIT };
enum bucket_kind {
	BUCKET_NONE,
	BUCKET_SYN,
	BUCKET_ICMP,
	BUCKET_ICMP_ECHO, /* metered per source, then against xdp_icmp_budget */
	BUCKET_QUIC_INITIAL,
	BUCKET_QUIC_VN,
	BUCKET_QUIC_CID_SHORT, /* from judge_quic: our tagged CID, in a short header */
	BUCKET_QUIC_CID_LONG, /* in a long header */
	BUCKET_QUIC_CID, /* the CID is in stage_scratch.cid */
};

/* A source no list, ban or guard applies to. */
#define EXEMPT_LISTS 1
/* An administrator, a cluster peer or local space: the firewall and the second program skip it too. */
#define EXEMPT_ALL 3
#define EXEMPT_FIREWALL 2

struct parsed {
	void *l3;
	void *l4;
	struct bucket_key source;
	__u32 length;
	__u32 l4_length; /* 0 when the header does not say */
	__u8 proto;
	__u8 fragment;
	__u8 tiny_first_fragment;
	__u8 overlapping_fragment;
	__u8 chain_anomaly;
	__u8 bare_syn;
	__u8 l3_offset;
	__u16 l4_offset;
	__u8 trusted; /* EXEMPT_* */
	__u8 no_transport;
	/* 0 for the host itself. */
	__u32 profile;
	__u32 profile_flags;
};

/* What the header checks need of it, on a stack that is deeper by then. */
struct l4_at {
	void *l4;
	__u32 l4_length;
	__u32 l4_offset;
	__u32 profile;
	__u32 bare_syn;
};

struct tcp_options {
	__u32 tsval;
	__u32 tsecr;
	__u16 mss;
	__u8 wscale;
	__u8 sack_ok;
	__u8 ts_ok;
};

/* What a cookie is computed over, with IPv4 addresses mapped like bucket keys. */
struct syn_flow {
	__u8 saddr[16];
	__u8 daddr[16];
	__be16 sport;
	__be16 dport;
	__u32 isn;
};

/* The layout of the kernel's struct, which libbpf matches by size and the kfunc by attrs__sz. */
struct bpf_tcp_req_attrs {
	__u32 rcv_tsval;
	__u32 rcv_tsecr;
	__u16 mss;
	__u8 rcv_wscale;
	__u8 snd_wscale;
	__u8 ecn_ok;
	__u8 wscale_ok;
	__u8 sack_ok;
	__u8 tstamp_ok;
	__u8 usec_ts_ok;
	__u8 reserved[3];
};

/* A local definition keeps libbpf's type check composite-to-composite. */
struct sock {
	int unused;
};

/* Since 6.9. Weak, so that the object still loads on older kernels and keeps the egress budget. */
extern int bpf_sk_assign_tcp_reqsk(struct __sk_buff *skb, struct sock *sk,
				   struct bpf_tcp_req_attrs *attrs, int attrs__sz) __ksym __weak;

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OPERATOR_BAN_MAX_ENTRIES);
	__type(key, __u32);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_banlist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, OPERATOR_BAN_MAX_ENTRIES);
	__type(key, struct in6_addr);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_banlist_v6 SEC(".maps");

/*
 * Filled by the filter itself, at a rate a spoofed flood controls, so they are kept apart from the
 * bans an operator or an L7 rule wrote: a full table then evicts only other auto-bans.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BAN_MAX_ENTRIES);
	__type(key, __u32);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_autoban_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BAN_MAX_ENTRIES);
	__type(key, struct in6_addr);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_autoban_v6 SEC(".maps");

#define CIDR_TRIE(key_type, entries)                    \
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);            \
	__uint(max_entries, entries);                   \
	__type(key, key_type);                          \
	__type(value, struct cidr_rule);                \
	__uint(map_flags, BPF_F_NO_PREALLOC)

struct cidr_trie_v4 {
	CIDR_TRIE(struct cidr_key_v4, CIDR_V4_MAX_ENTRIES);
};

struct cidr_trie_v6 {
	CIDR_TRIE(struct cidr_key_v6, CIDR_V6_MAX_ENTRIES);
};

/*
 * Two tries per family, so that a set can be built off to the side and swapped in whole. The filter
 * reads the one its *_active map points at, and so must every writer.
 */
#define CIDR_TRIE_PINNED(name, key_type, entries)       \
	struct {                                        \
		CIDR_TRIE(key_type, entries);           \
		__uint(pinning, LIBBPF_PIN_BY_NAME);    \
	} name SEC(".maps")

CIDR_TRIE_PINNED(xdp_cidr_v4, struct cidr_key_v4, CIDR_V4_MAX_ENTRIES);
CIDR_TRIE_PINNED(xdp_cidr_v4_alt, struct cidr_key_v4, CIDR_V4_MAX_ENTRIES);
CIDR_TRIE_PINNED(xdp_cidr_v6, struct cidr_key_v6, CIDR_V6_MAX_ENTRIES);
CIDR_TRIE_PINNED(xdp_cidr_v6_alt, struct cidr_key_v6, CIDR_V6_MAX_ENTRIES);

/* libbpf fills the slot only when it creates the map, so a reload keeps the trie in use. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__array(values, struct cidr_trie_v4);
} xdp_cidr_v4_active SEC(".maps") = {
	.values = { (void *)&xdp_cidr_v4 },
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__array(values, struct cidr_trie_v6);
} xdp_cidr_v6_active SEC(".maps") = {
	.values = { (void *)&xdp_cidr_v6 },
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CIDR_V4_HINT_WORDS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_v4_hint SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, CIDR_V6_HINT_WORDS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_v6_hint SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cidr_hint_state);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_hint_state SEC(".maps");

/* Read and written only by attach, which removes the entries it trusted once they are gone. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, CIDR_LOCAL_MAX_ENTRIES);
	__type(key, struct cidr_local_key);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_local SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PRESET_SLOTS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_presets_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PRESET_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_limits);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_limits SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_source_guard);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_source_guard SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, AMP_PORT_SLOTS);
	__type(key, __u32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_amp_ports SEC(".maps");

/*
 * Spoofed floods insert a new key per packet, and BPF_F_NO_COMMON_LRU keeps that from contending on
 * one global list. Separate maps keep a SYN flood from evicting the byte budgets of real clients.
 */
#define BUCKET_MAP(name, entries)                         \
	struct {                                          \
		__uint(type, BPF_MAP_TYPE_LRU_HASH);      \
		__uint(max_entries, entries);             \
		__type(key, struct bucket_key);           \
		__type(value, struct bucket);             \
		__uint(map_flags, BPF_F_NO_COMMON_LRU);   \
		__uint(pinning, LIBBPF_PIN_BY_NAME);      \
	} name SEC(".maps")

/* Byte and packet budgets share a key, so they share one entry and one refill. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BUCKET_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, struct rate_bucket);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_bucket_rate SEC(".maps");
/* Limit drops per source group: only a sustained flood empties one and earns a ban. */
BUCKET_MAP(xdp_strikes, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_syn, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_icmp, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_frag, FRAGMENT_BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_quic, QUIC_BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_quic_vn, QUIC_VN_BUCKET_MAX_ENTRIES);
/* Keyed by exact address and inserted only for validated sources. */
BUCKET_MAP(xdp_bucket_validated, SYN_VALIDATED_MAX_ENTRIES);
/* A source's share of the SYN-ACK budget, touched only while the budget runs short. */
BUCKET_MAP(xdp_bucket_synproxy, BUCKET_MAX_ENTRIES);

/* Inserted only for tags this server issued, which a flood cannot forge. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, QUIC_BUCKET_MAX_ENTRIES);
	__type(key, struct quic_cid_key);
	__type(value, struct bucket);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_bucket_quic_cid SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PORT_SLOTS);
	__type(key, __u32);
	__type(value, __u8);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_synproxy_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_synproxy_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_synproxy_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct siphash_key);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_synproxy_keys SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, SYNPROXY_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_synproxy_stats SEC(".maps");

/*
 * Inserted only by a completed handshake. IPv6 sources, of which one /64 holds many, have their
 * own table and a count per /64, so that they cannot evict IPv4 validations or each other's.
 */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, SYN_VALIDATED_V6_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_syn_validated SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, SYN_VALIDATED_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_syn_validated_v4 SEC(".maps");

struct validated_net {
	__u64 count;
	__u64 until_ns;
};

/* Keyed by the masked address, whose last byte holds the prefix length so that both sizes fit. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, SYN_VALIDATED_NET_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, struct validated_net);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_syn_validated_nets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct synack_budget);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_synack_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct synack_budget);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_icmp_budget SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_quic_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_quic_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, struct siphash_key);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_quic_keys SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_fw_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_fw_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PORT_SLOTS);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_fw_ports SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, FW_SRC_MAX_ENTRIES);
	__type(key, struct fw_src_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_fw_src_rules SEC(".maps");

/* Written by TC egress for the host's own outbound flows, read by XDP for their replies. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, FW_FLOW_MAX_ENTRIES);
	__type(key, struct fw_flow_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_fw_flows SEC(".maps");

/* The same for connections this host only forwards, whose number a spoofed flood controls. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, FW_FLOW_MAX_ENTRIES);
	__type(key, struct fw_flow_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_fw_forwards SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, PROTO_KINDS);
	__type(key, __u32);
	__type(value, struct xdp_proto_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_proto_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, PROTO_STAT_SLOTS);
	__type(key, __u32);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_proto_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BUCKET_MAX_ENTRIES);
	__type(key, struct proto_bucket_key);
	__type(value, struct bucket);
	__uint(map_flags, BPF_F_NO_COMMON_LRU);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_bucket_proto SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct xdp_capture_config);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_capture_config SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, CAPTURE_RING_BYTES);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_capture SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct synack_budget);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_capture_budget SEC(".maps");

/* The last counter a verdict went to on this CPU, which the capture labels a packet with. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_capture_scratch SEC(".maps");

static __always_inline void count(__u32 slot)
{
	__u64 *counter = bpf_map_lookup_elem(&xdp_stats, &slot);
	__u32 zero = 0, *last = bpf_map_lookup_elem(&xdp_capture_scratch, &zero);

	if (counter)
		(*counter)++;
	if (last)
		*last = slot;
}

static __always_inline void synproxy_count(__u32 slot)
{
	__u64 *counter = bpf_map_lookup_elem(&xdp_synproxy_stats, &slot);

	if (counter)
		(*counter)++;
}

static __always_inline int port_listed(void *map, __be16 port)
{
	__u32 key = bpf_ntohs(port);
	__u8 *listed = bpf_map_lookup_elem(map, &key);

	return listed && *listed;
}

static __always_inline int key_is_set(const struct siphash_key *key)
{
	return key && (key->k0 || key->k1);
}

static __always_inline int preset_on(__u32 id)
{
	__u32 *enabled = bpf_map_lookup_elem(&xdp_presets_config, &id);

	return enabled && *enabled;
}

#include "stage_maps.bpf.h"

#define JUDGE_V4 0x100

static __always_inline int preset_for(__u32 profile, __u32 id)
{
	return has_profile(profile) ? profile_preset(id, profile) : preset_on(id);
}

static __always_inline struct cidr_rule *cidr_lookup(void *active, const void *key)
{
	__u32 zero = 0;
	void *trie = bpf_map_lookup_elem(active, &zero);

	return trie ? bpf_map_lookup_elem(trie, key) : NULL;
}

static __always_inline int cidr_verdict(const struct cidr_rule *rule, struct parsed *p)
{
	__u32 id, *cell;

	if (!rule)
		return NO_VERDICT;
	if (rule->action == CIDR_ACTION_PASS) {
		count(STAT_WHITELISTED);
		return XDP_PASS;
	}
	if (rule->action == CIDR_ACTION_TRUST) {
		p->trusted = (rule->set_id < CIDR_SET_MANAGED && rule->set_id != CIDR_SET_LOCAL_LISTS) ||
					     rule->set_id == CIDR_SET_TRUSTED ?
				     EXEMPT_ALL :
				     EXEMPT_LISTS;
		return NO_VERDICT;
	}
	id = rule->preset_id;
	cell = bpf_map_lookup_elem(&xdp_presets_config, &id);
	if (rule->action != CIDR_ACTION_DROP || !cell || !*cell)
		return NO_VERDICT;
	/* A manual block is the operator's word, which no profile takes back. */
	if (id != PRESET_MANUAL_BLOCK) {
		if (p->profile_flags & PROFILE_IGNORE_LISTS)
			return NO_VERDICT;
		if (*cell == PRESET_OBSERVE || (p->profile_flags & PROFILE_OBSERVE)) {
			observed(id);
			return NO_VERDICT;
		}
	}
	count(id);
	return XDP_DROP;
}

static __always_inline int hint_leased(__u64 now, int v6)
{
	__u32 zero = 0;
	struct cidr_hint_state *state = bpf_map_lookup_elem(&xdp_cidr_hint_state, &zero);
	__u64 until;

	if (!state)
		return 0;
	until = v6 ? state->v6_valid_until_ns : state->valid_until_ns;
	return until && now < until;
}

/* The trie is the dearest lookup here, and most sources sit in a /24 that no rule touches. */
static __always_inline int cidr_v4_unlisted(__be32 saddr, __u64 now)
{
	__u32 host = bpf_ntohl(saddr), word = host >> 14;
	__u64 *bits;

	if (!hint_leased(now, 0))
		return 0;
	bits = bpf_map_lookup_elem(&xdp_cidr_v4_hint, &word);
	return bits && !((*bits >> ((host >> 8) & 63)) & 1);
}

static __always_inline int cidr_v6_unlisted(const __u8 *addr, __u64 now)
{
	__u32 top = ((__u32)addr[0] << 24) | ((__u32)addr[1] << 16) | ((__u32)addr[2] << 8) | addr[3];
	__u32 index = (top >> 5) & 0xffffff, word = index >> 6;
	__u64 *bits;

	if ((top >> 29) != 1 || !hint_leased(now, 1))
		return 0;
	bits = bpf_map_lookup_elem(&xdp_cidr_v6_hint, &word);
	return bits && !((*bits >> (index & 63)) & 1);
}

/*
 * The per-ban counter is best effort, and xdp_stats counts the drops exactly. Any store needs the
 * line exclusive, so a flood from one address spread over many cores would bounce it on every
 * packet: past the first drops, only a sample writes it.
 */
static __always_inline int banned(struct ban_entry *ban, __u64 now)
{
	if (!ban)
		return 0;
	if (ban->expires_at_ns && now >= ban->expires_at_ns)
		return 0;
	if (ban->preset_id != PRESET_MANUAL && !preset_on(ban->preset_id))
		return 0;
	if (ban->dropped_packets < BAN_COUNT_EXACT)
		ban->dropped_packets++;
	else if (!(bpf_get_prandom_u32() % BAN_COUNT_SAMPLE))
		ban->dropped_packets += BAN_COUNT_SAMPLE;
	count(ban->preset_id);
	return 1;
}

static __always_inline __u64 refill(__u64 elapsed_ns, __u64 per_second)
{
	__u64 seconds = elapsed_ns / NSEC_PER_SEC;
	__u64 rest = elapsed_ns - seconds * NSEC_PER_SEC;

	if (seconds >= MAX_REFILL_SECS)
		return MAX_REFILL_SECS * per_second;
	return seconds * per_second + rest * per_second / NSEC_PER_SEC;
}

/*
 * Lock-free, since an LRU map cannot hold a bpf_spin_lock. Only the CPU that wins last_refill_ns
 * adds tokens, and a clock that another CPU moved past `now` counts as no time at all: read as
 * unsigned, it would look like a minute and hand the source a full burst. CPUs racing past the last
 * token overdraw it by at most one cost each, which the next refill pays back.
 */
static __always_inline int over_limit(void *map, const void *key, __u64 per_second,
				      __u64 burst, __u64 cost, __u64 now)
{
	struct bucket *bucket = bpf_map_lookup_elem(map, key);
	__s64 tokens, elapsed, limit = (__s64)burst, price = (__s64)cost;
	__u64 last;

	if (!bucket) {
		struct bucket fresh = { .tokens = limit > price ? limit - price : 0,
					.last_refill_ns = now };

		/* Overwriting a bucket another CPU created since the lookup would refill its burst. */
		if (!bpf_map_update_elem(map, key, &fresh, BPF_NOEXIST))
			return 0;
		bucket = bpf_map_lookup_elem(map, key);
		if (!bucket)
			return 0;
	}

	last = *(volatile __u64 *)&bucket->last_refill_ns;
	elapsed = (__s64)(now - last);
	tokens = *(volatile __s64 *)&bucket->tokens;
	if (elapsed > 0 && (elapsed >= BUCKET_REFILL_NS || tokens < price)) {
		__s64 added = (__s64)refill((__u64)elapsed, per_second);

		if (added &&
		    __sync_val_compare_and_swap(&bucket->last_refill_ns, last, now) == last) {
			if (tokens > limit)
				added = limit - tokens;
			else if (added > limit - tokens)
				added = limit - tokens;
			tokens = __sync_fetch_and_add(&bucket->tokens, added) + added;
		}
	}
	if (tokens < price)
		return 1;
	return __sync_fetch_and_add(&bucket->tokens, -price) < price;
}

static __always_inline int over_packet_limit(void *map, const void *key, __u64 pps,
					     __u64 burst, __u64 now)
{
	return over_limit(map, key, pps * MILLI_TOKENS, burst * MILLI_TOKENS, MILLI_TOKENS, now);
}

static __always_inline __s64 top_up(__s64 *slot, __s64 tokens, __s64 added, __s64 limit)
{
	if (tokens > limit)
		added = limit - tokens;
	else if (added > limit - tokens)
		added = limit - tokens;
	return __sync_fetch_and_add(slot, added) + added;
}

static __always_inline int take(__s64 *slot, __s64 tokens, __s64 price)
{
	if (tokens < price)
		return 1;
	return __sync_fetch_and_add(slot, -price) < price;
}

/*
 * over_limit for the byte and packet budgets of one source at once: one lookup per packet and one
 * insert per new source. A budget at rate 0 is off. Both refill under the one clock, so a byte rate
 * below a byte per millisecond can lose its fraction to a packet refill. Not inlined, so that its
 * frame stays off the deepest call chain, whose stack the verifier limits.
 */
static __noinline int over_rate(const struct bucket_key *key, const struct xdp_limits *limits,
				const struct xdp_source_guard *guard, __u64 bytes, __u64 now)
{
	struct rate_bucket *bucket = bpf_map_lookup_elem(&xdp_bucket_rate, key);
	__u64 byte_rate = limits->rate_bytes, pps = guard ? guard->pps : 0;
	__s64 byte_limit = (__s64)limits->rate_burst, byte_price = (__s64)bytes;
	__s64 packet_limit = (__s64)((guard ? guard->pps_burst : 0) * MILLI_TOKENS);
	__s64 packet_price = MILLI_TOKENS;
	__s64 byte_tokens, packet_tokens, elapsed;
	__u64 last;

	if (!bucket) {
		struct rate_bucket fresh = {
			.byte_tokens = byte_limit > byte_price ? byte_limit - byte_price : 0,
			.packet_tokens = packet_limit > packet_price ? packet_limit - packet_price : 0,
			.last_refill_ns = now,
		};

		if (!bpf_map_update_elem(&xdp_bucket_rate, key, &fresh, BPF_NOEXIST))
			return 0;
		bucket = bpf_map_lookup_elem(&xdp_bucket_rate, key);
		if (!bucket)
			return 0;
	}

	last = *(volatile __u64 *)&bucket->last_refill_ns;
	elapsed = (__s64)(now - last);
	byte_tokens = *(volatile __s64 *)&bucket->byte_tokens;
	packet_tokens = *(volatile __s64 *)&bucket->packet_tokens;
	if (elapsed > 0 && (elapsed >= BUCKET_REFILL_NS || (byte_rate && byte_tokens < byte_price) ||
			    (pps && packet_tokens < packet_price))) {
		__s64 byte_added = byte_rate ? (__s64)refill((__u64)elapsed, byte_rate) : 0;
		__s64 packet_added = pps ? (__s64)refill((__u64)elapsed, pps * MILLI_TOKENS) : 0;

		if ((byte_added || packet_added) &&
		    __sync_val_compare_and_swap(&bucket->last_refill_ns, last, now) == last) {
			if (byte_rate)
				byte_tokens = top_up(&bucket->byte_tokens, byte_tokens, byte_added,
						     byte_limit);
			if (pps)
				packet_tokens = top_up(&bucket->packet_tokens, packet_tokens,
						       packet_added, packet_limit);
		}
	}
	if (byte_rate && take(&bucket->byte_tokens, byte_tokens, byte_price))
		return 1;
	return pps && take(&bucket->packet_tokens, packet_tokens, packet_price);
}

static __always_inline void mask_address(__u8 *addr, __u64 prefix)
{
	__u64 high, low, high_mask, low_mask;

	if (prefix > 128)
		prefix = 128;
	if (prefix >= 64) {
		high_mask = ~0ULL;
		low_mask = prefix >= 128 ? ~0ULL : ~(~0ULL >> (prefix - 64));
	} else {
		high_mask = prefix ? ~(~0ULL >> prefix) : 0;
		low_mask = 0;
	}

	__builtin_memcpy(&high, addr, sizeof(high));
	__builtin_memcpy(&low, addr + 8, sizeof(low));
	high &= __builtin_bswap64(high_mask);
	low &= __builtin_bswap64(low_mask);
	__builtin_memcpy(addr, &high, sizeof(high));
	__builtin_memcpy(addr + 8, &low, sizeof(low));
}

/* One allocation is the unit an attacker pays for: per-address IPv6 buckets are free to rotate. */
static __always_inline void mask_source(struct bucket_key *key, const struct xdp_limits *limits,
					int is_v4)
{
	mask_address(key->addr, is_v4 ? limits->v4_prefix + 96 : limits->v6_prefix);
}

/* An entry stored under the bare network address of a /128 ban is no prefix ban. */
static __always_inline int prefix_banned(const __u8 *source, const struct xdp_limits *limits,
					 __u64 now);

/* After the stateless checks: a reflection flood is dropped by them without a ban lookup. */
static __always_inline int source_banned(const struct parsed *p, const struct xdp_limits *limits,
					 int is_v4, __u64 now)
{
	__u64 prefix = limits->v6_ban_prefix;

	if (p->trusted)
		return 0;
	if (is_v4)
		return banned(bpf_map_lookup_elem(&xdp_banlist_v4, &p->source.addr[12]), now) ||
		       banned(bpf_map_lookup_elem(&xdp_autoban_v4, &p->source.addr[12]), now);
	if (!(limits->v6_prefix_bans_only && prefix && prefix < 128) &&
	    banned(bpf_map_lookup_elem(&xdp_banlist_v6, p->source.addr), now))
		return 1;
	if ((!prefix || prefix >= 128) &&
	    banned(bpf_map_lookup_elem(&xdp_autoban_v6, p->source.addr), now))
		return 1;
	return prefix_banned(p->source.addr, limits, now);
}

static __always_inline int prefix_banned(const __u8 *source, const struct xdp_limits *limits,
					 __u64 now)
{
	__u64 prefix = limits->v6_ban_prefix;
	struct ban_entry *ban;
	__u8 network[16];

	if (!prefix || prefix >= 128)
		return 0;
	__builtin_memcpy(network, source, sizeof(network));
	mask_address(network, prefix);
	ban = bpf_map_lookup_elem(&xdp_banlist_v6, network);
	if (ban && (ban->flags & BAN_FLAG_PREFIX) && ban->prefixlen == prefix && banned(ban, now))
		return 1;
	ban = bpf_map_lookup_elem(&xdp_autoban_v6, network);
	return ban && (ban->flags & BAN_FLAG_PREFIX) && ban->prefixlen == prefix && banned(ban, now);
}

/*
 * Past the handshake a segment can start with any bytes, and dropping one stalls its connection
 * because the retransmission matches again, so a packet is only judged once four bytes agree with a
 * ClientHello. A hello legally spans segments and records, so its length is bounded by the protocol
 * and never by this packet.
 */
static __always_inline int tls_anomaly(const struct tcphdr *th, const struct l4_at *p,
				       void *data_end)
{
	__u32 header = (__u32)th->doff * 4;
	__u8 *payload = (__u8 *)th + header;
	__u32 record;

	if (p->l4_length < header + 11 || (void *)(payload + 11) > data_end)
		return 0;
	if (payload[0] != TLS_CONTENT_HANDSHAKE || payload[5] != TLS_HANDSHAKE_CLIENT_HELLO ||
	    payload[6] != 0 || payload[9] != 3)
		return 0;

	if (payload[1] != 3 || payload[2] < 1 || payload[2] > 3)
		return 1;
	record = ((__u32)payload[3] << 8) | payload[4];
	return record > TLS_MAX_RECORD;
}

/*
 * The fixed bit stays unchecked, because RFC 9287 lets an endpoint clear it. The datagram size comes
 * from the UDP header, since data_end only covers the linear part of a multi-buffer frame.
 */
static __always_inline int quic_anomaly(const struct udphdr *uh, void *data_end)
{
	__u8 *p = (__u8 *)(uh + 1);
	__u32 version;
	__u8 type;

	if ((void *)(p + 6) > data_end || !(p[0] & 0x80))
		return 0;

	version = ((__u32)p[1] << 24) | ((__u32)p[2] << 16) | ((__u32)p[3] << 8) | p[4];
	type = (p[0] & 0x30) >> 4;
	if (!((version == QUIC_V1 && type == 0) || (version == QUIC_V2 && type == 1)))
		return 0;

	return p[5] > QUIC_MAX_CID ||
	       bpf_ntohs(uh->len) < sizeof(struct udphdr) + QUIC_MIN_DATAGRAM;
}

static __always_inline int quic_port(const struct xdp_quic_config *config, __u16 port)
{
	int listed = 0;

#pragma clang loop unroll(full)
	for (int i = 0; i < QUIC_PORTS; i++) {
		if (config->ports[i] && config->ports[i] == port)
			return 1;
		listed |= config->ports[i] != 0;
	}
	return !listed && port == HTTPS_PORT;
}

/* With both slots empty, L7 has not issued a connection ID yet and nothing can be checked. */
static __always_inline int quic_keys(struct siphash_key **slot0, struct siphash_key **slot1)
{
	__u32 zero = 0, one = 1;

	*slot0 = bpf_map_lookup_elem(&xdp_quic_keys, &zero);
	*slot1 = bpf_map_lookup_elem(&xdp_quic_keys, &one);
	return key_is_set(*slot0) || key_is_set(*slot1);
}

static __always_inline int quic_cid_valid(const struct siphash_key *slot0,
					  const struct siphash_key *slot1, const __u8 *cid,
					  void *data_end)
{
	const struct siphash_key *key;
	__u32 wire;

	if ((void *)(cid + QUIC_CID_LEN) > data_end)
		return 0;
	key = cid[0] & QUIC_CID_SLOT_BIT ? slot1 : slot0;
	if (!key_is_set(key))
		return 0;
	wire = (__u32)cid[4] | ((__u32)cid[5] << 8) | ((__u32)cid[6] << 16) | ((__u32)cid[7] << 24);
	return quic_cid_tag(key->k0, key->k1, cid) == wire;
}

/*
 * Connection IDs this server issues carry a tag, so a packet addressed to one can be checked without
 * state. The client picks the DCID of its first Initials and of 0-RTT, so those are only metered.
 */
#define QUIC_VERDICT(slot, bucket) ((slot) | ((bucket) << 8))

/* Global, so that the tag checks are verified once and not on every path into judge_udp. */
__noinline int judge_quic(struct xdp_md *ctx, __u32 udp_offset)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct udphdr *uh = data + (udp_offset & 1023);
	__u8 *p = (__u8 *)(uh + 1);
	struct siphash_key *slot0, *slot1;
	struct xdp_quic_config *config;
	__u32 version, type, dcid_length, zero = 0;
	int keyed;

	config = bpf_map_lookup_elem(&xdp_quic_config, &zero);
	if (!config || (void *)p > data_end)
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_NONE);
	keyed = quic_keys(&slot0, &slot1);

	if ((void *)(p + 1) > data_end)
		return QUIC_VERDICT(keyed ? PRESET_QUIC_ANOMALY : NOT_DROPPED, BUCKET_NONE);
	if (!(p[0] & 0x80)) {
		if (!keyed)
			return QUIC_VERDICT(NOT_DROPPED, BUCKET_NONE);
		if (!quic_cid_valid(slot0, slot1, p + 1, data_end))
			return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_CID_SHORT);
	}

	if ((void *)(p + 6) > data_end)
		return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
	version = ((__u32)p[1] << 24) | ((__u32)p[2] << 16) | ((__u32)p[3] << 8) | p[4];
	/* Version Negotiation only ever travels to a client. */
	if (!version)
		return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
	if (version != QUIC_V1 && version != QUIC_V2) {
		if (!config->unknown_version_pps)
			return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_VN);
	}

	type = (p[0] >> 4) & 3;
	if (version == QUIC_V2)
		type = (type + 3) & 3;
	dcid_length = p[5];
	if (dcid_length > QUIC_MAX_CID)
		return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);

	switch (type) {
	case QUIC_TYPE_INITIAL:
		if (bpf_ntohs(uh->len) < sizeof(struct udphdr) + QUIC_MIN_DATAGRAM)
			return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
		/* A DCID under 8 bytes is only legal after a Retry, and then it is one of ours. */
		if (keyed && dcid_length < QUIC_CID_LEN)
			return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
		if (keyed && dcid_length == QUIC_CID_LEN &&
		    quic_cid_valid(slot0, slot1, p + 6, data_end))
			return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_CID_LONG);
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_INITIAL);
	case QUIC_TYPE_0RTT:
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_INITIAL);
	case QUIC_TYPE_HANDSHAKE:
		if (!keyed)
			return QUIC_VERDICT(NOT_DROPPED, BUCKET_NONE);
		if (dcid_length != QUIC_CID_LEN || !quic_cid_valid(slot0, slot1, p + 6, data_end))
			return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
		return QUIC_VERDICT(NOT_DROPPED, BUCKET_QUIC_CID_LONG);
	default: /* Retry, which only a server sends */
		return QUIC_VERDICT(PRESET_QUIC_ANOMALY, BUCKET_NONE);
	}
}

/* A reply to this host's own query lands on the ephemeral port it was sent from. */
static __always_inline int amp_anomaly(const struct udphdr *uh, __u64 ephemeral)
{
	__u32 source = bpf_ntohs(uh->source);
	__u8 *reflector = bpf_map_lookup_elem(&xdp_amp_ports, &source);

	if (!reflector || !*reflector)
		return 0;
	return !ephemeral || bpf_ntohs(uh->dest) < ephemeral;
}

static __always_inline int tcp_flags_anomaly(const struct tcphdr *th)
{
	__u8 fin = th->fin, syn = th->syn, rst = th->rst, psh = th->psh, ack = th->ack, urg = th->urg;

	if (!fin && !syn && !rst && !psh && !ack && !urg && !th->ece && !th->cwr)
		return 1;
	if (fin && psh && urg)
		return 1;
	if ((syn && fin) || (syn && rst) || (fin && rst))
		return 1;
	return (fin || psh || urg) && !ack && !syn && !rst;
}

static __always_inline __u32 judge_tcp(struct l4_at *p, void *data_end,
				       const struct xdp_limits *limits, enum bucket_kind *bucket)
{
	const struct tcphdr *th = p->l4;
	__u32 slot;

	if ((void *)(th + 1) > data_end)
		return preset_for(p->profile, PRESET_L4_ANOMALY) ? PRESET_L4_ANOMALY : NOT_DROPPED;
	if (preset_for(p->profile, PRESET_L4_ANOMALY) && (th->doff < 5 || tcp_flags_anomaly(th))) {
		slot = settle(PRESET_L4_ANOMALY, p->profile);
		if (slot != NOT_DROPPED)
			return slot;
	}
	p->bare_syn = th->syn && !th->ack && th->doff >= 5;

	if (th->syn && preset_for(p->profile, PRESET_SYNFLOOD)) {
		/* Nothing here opens connections from a port it listens on, so this answers a spoof. */
		if (th->ack) {
			if (limits->amp_ephemeral && bpf_ntohs(th->dest) < limits->amp_ephemeral) {
				slot = settle(PRESET_SYNFLOOD, p->profile);
				if (slot != NOT_DROPPED)
					return slot;
			}
		} else {
			*bucket = BUCKET_SYN;
		}
	}

	/* The port is looked up last: few packets get past the byte checks. */
	if (th->doff >= 5 && preset_for(p->profile, PRESET_TLS_ANOMALY) && tls_anomaly(th, p, data_end) &&
	    port_listed(&xdp_synproxy_ports, th->dest))
		return PRESET_TLS_ANOMALY;
	return NOT_DROPPED;
}

static __always_inline __u32 judge_udp(struct xdp_md *ctx, struct l4_at *p, void *data_end,
				       const struct xdp_limits *limits, enum bucket_kind *bucket)
{
	const struct udphdr *uh = p->l4;
	struct stage_scratch *scratch;
	struct xdp_quic_config *quic;
	__u32 zero = 0, slot;
	__u16 port;

	if ((void *)(uh + 1) > data_end)
		return preset_for(p->profile, PRESET_L4_ANOMALY) ? PRESET_L4_ANOMALY : NOT_DROPPED;
	if (preset_for(p->profile, PRESET_L4_ANOMALY) && bpf_ntohs(uh->len) < sizeof(*uh)) {
		slot = settle(PRESET_L4_ANOMALY, p->profile);
		if (slot != NOT_DROPPED)
			return slot;
	}

	if (preset_for(p->profile, PRESET_ANTI_AMP) && amp_anomaly(uh, limits->amp_ephemeral)) {
		slot = settle(PRESET_ANTI_AMP, p->profile);
		if (slot != NOT_DROPPED)
			return slot;
	}
	if (!preset_for(p->profile, PRESET_QUIC_ANOMALY))
		return NOT_DROPPED;

	port = bpf_ntohs(uh->dest);
	quic = bpf_map_lookup_elem(&xdp_quic_config, &zero);
	if (quic && quic->enabled) {
		int verdict;

		if (!quic_port(quic, port))
			return NOT_DROPPED;
		verdict = judge_quic(ctx, p->l4_offset);
		*bucket = (verdict >> 8) & 0xff;
		if (*bucket == BUCKET_QUIC_CID_SHORT || *bucket == BUCKET_QUIC_CID_LONG) {
			const __u8 *cid = (const __u8 *)(uh + 1) +
					  (*bucket == BUCKET_QUIC_CID_SHORT ? 1 : 6);

			if ((void *)(cid + QUIC_CID_LEN) > data_end)
				return PRESET_QUIC_ANOMALY;
			scratch = stage_scratch();
			if (!scratch)
				return NOT_DROPPED;
			__builtin_memcpy(scratch->cid.cid, cid, QUIC_CID_LEN);
			*bucket = BUCKET_QUIC_CID;
		}
		return verdict & 0xff;
	}
	if (quic_anomaly(uh, data_end) &&
	    ((quic && quic_port(quic, port)) || port_listed(&xdp_synproxy_ports, uh->dest)))
		return PRESET_QUIC_ANOMALY;
	return NOT_DROPPED;
}

/* Dropping PMTUD or neighbour discovery shows up as hangs, so those are only ever metered. */
static __always_inline enum icmp_class icmp_class_v4(__u8 type)
{
	switch (type) {
	case ICMP_DEST_UNREACH:
	case ICMP_TIME_EXCEEDED:
	case ICMP_PARAMETERPROB:
		return ICMP_PASS;
	case ICMP_REDIRECT:
	case 9: /* router advertisement */
	case 10: /* router solicitation */
	case ICMP_TIMESTAMP:
	case ICMP_TIMESTAMPREPLY:
	case ICMP_INFO_REQUEST:
	case ICMP_INFO_REPLY:
	case ICMP_ADDRESS:
	case ICMP_ADDRESSREPLY:
		return ICMP_DROP;
	default:
		return ICMP_LIMIT;
	}
}

static __always_inline enum icmp_class icmp_class_v6(__u8 type)
{
	switch (type) {
	case ICMPV6_DEST_UNREACH:
	case ICMPV6_PKT_TOOBIG:
	case ICMPV6_TIME_EXCEED:
	case ICMPV6_PARAMPROB:
	case 133: /* router solicitation */
	case 134: /* router advertisement */
	case 135: /* neighbour solicitation */
	case 136: /* neighbour advertisement */
		return ICMP_PASS;
	default:
		return ICMP_LIMIT;
	}
}

static __always_inline int bogus_pmtu(const __u8 *icmp, void *data_end, int is_v4)
{
	if ((void *)(icmp + 8) > data_end)
		return 0;
	if (is_v4) {
		__u32 mtu = ((__u32)icmp[6] << 8) | icmp[7];

		return icmp[0] == ICMP_DEST_UNREACH && icmp[1] == ICMP_FRAG_NEEDED && mtu &&
		       mtu < PMTU_MIN_V4;
	}
	return icmp[0] == ICMPV6_PKT_TOOBIG &&
	       (((__u32)icmp[4] << 24) | ((__u32)icmp[5] << 16) | ((__u32)icmp[6] << 8) | icmp[7]) <
		       PMTU_MIN_V6;
}

static __always_inline __u32 judge_icmp(const struct l4_at *p, void *data_end,
					const struct xdp_limits *limits, int is_v4,
					enum bucket_kind *bucket)
{
	const __u8 *icmp = p->l4;
	enum icmp_class class;

	if ((void *)(icmp + 1) > data_end || bogus_pmtu(icmp, data_end, is_v4))
		return PRESET_ICMP;

	class = is_v4 ? icmp_class_v4(icmp[0]) : icmp_class_v6(icmp[0]);
	if (class == ICMP_DROP)
		return PRESET_ICMP;
	if (class == ICMP_LIMIT || limits->icmp_errors)
		*bucket = BUCKET_ICMP;
	if ((is_v4 && icmp[0] == ICMP_ECHO) || (!is_v4 && icmp[0] == ICMPV6_ECHO_REQUEST))
		*bucket = BUCKET_ICMP_ECHO;
	return NOT_DROPPED;
}

static __always_inline struct xdp_limits *limits_of(__u32 profile)
{
	struct xdp_profile *own;
	__u32 zero = 0;

	if (!has_profile(profile))
		return bpf_map_lookup_elem(&xdp_limits, &zero);
	own = profile_of(profile);
	/* Without this clang joins both lookups in one call, which the kernel then cannot inline. */
	asm volatile("" : "+r"(own));
	return own ? &own->limits : NULL;
}

#define JUDGED_BUCKET_SHIFT 8
#define JUDGED_SYN 0x10000

/*
 * The checks of the transport header: the drop counter in the low byte, the bucket to meter the
 * packet in and whether it opens a connection. A hit that only observes is settled where it is
 * found, so that it hides no later check; the last one is left to the caller. Global and with a
 * scalar result, because each path through it would otherwise verify the rest of the filter again.
 */
__noinline int judge_headers(struct xdp_md *ctx, __u32 l4_offset, __u32 l4_length, __u32 meta,
			     __u32 profile)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	enum bucket_kind bucket = BUCKET_NONE;
	struct l4_at at = {};
	struct xdp_limits *limits;
	__u32 slot = NOT_DROPPED, proto = meta & 0xff;
	int is_v4 = !!(meta & JUDGE_V4);

	if (!ctx)
		return NOT_DROPPED;
	limits = limits_of(profile);
	if (!limits)
		return NOT_DROPPED;
	at.l4_offset = l4_offset & L4_OFFSET_MASK;
	at.l4 = data + at.l4_offset;
	at.l4_length = l4_length;
	at.profile = profile;
	if (proto == IPPROTO_TCP)
		slot = judge_tcp(&at, data_end, limits, &bucket);
	else if (proto == IPPROTO_UDP)
		slot = judge_udp(ctx, &at, data_end, limits, &bucket);
	else if (preset_for(profile, PRESET_ICMP))
		slot = judge_icmp(&at, data_end, limits, is_v4, &bucket);
	return (slot & 0xff) | (bucket << JUDGED_BUCKET_SHIFT) | (at.bare_syn ? JUDGED_SYN : 0);
}

static __always_inline void parse_tcp_options(const struct tcphdr *th, void *data_end,
					      struct tcp_options *options)
{
	const __u8 *start = (const __u8 *)(th + 1);
	__u32 length = ((__u32)th->doff * 4 - sizeof(*th)) & 63;
	__u32 offset = 0;

	options->wscale = TS_OPT_WSCALE_NONE;
	if (length > TCP_MAX_OPTIONS)
		return;

#pragma clang loop unroll(disable)
	for (int i = 0; i < TCP_OPTION_STEPS; i++) {
		const __u8 *at;
		__u8 kind, size;

		if (offset >= length)
			break;
		at = start + (offset & 63);
		if ((void *)(at + 2) > data_end)
			break;
		kind = at[0];
		if (kind == TCP_OPT_EOL)
			break;
		if (kind == TCP_OPT_NOP) {
			offset++;
			continue;
		}
		size = at[1];
		if (size < 2 || offset + size > length)
			break;

		if (kind == TCP_OPT_MSS && size == 4 && (void *)(at + 4) <= data_end) {
			options->mss = ((__u16)at[2] << 8) | at[3];
		} else if (kind == TCP_OPT_WSCALE && size == 3 && (void *)(at + 3) <= data_end) {
			options->wscale = at[2] > TCP_MAX_WSCALE ? TCP_MAX_WSCALE : at[2];
		} else if (kind == TCP_OPT_SACK_PERM && size == 2) {
			options->sack_ok = 1;
		} else if (kind == TCP_OPT_TIMESTAMP && size == 10 &&
			   (void *)(at + 10) <= data_end) {
			options->ts_ok = 1;
			options->tsval = ((__u32)at[2] << 24) | ((__u32)at[3] << 16) |
					 ((__u32)at[4] << 8) | at[5];
			options->tsecr = ((__u32)at[6] << 24) | ((__u32)at[7] << 16) |
					 ((__u32)at[8] << 8) | at[9];
		}
		offset += size;
	}
}

/* Global, so that the walk is verified once, not once per state its callers arrive in. */
__noinline int xdp_tcp_options(struct xdp_md *ctx, __u32 tcp_offset, struct tcp_options *options)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct tcphdr *th = data + (tcp_offset & 127);

	if (!options)
		return 0;
	options->wscale = TS_OPT_WSCALE_NONE;
	if ((void *)(th + 1) > data_end)
		return 0;
	parse_tcp_options(th, data_end, options);
	return 1;
}

__noinline int tc_tcp_options(struct __sk_buff *skb, __u32 tcp_offset, struct tcp_options *options)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct tcphdr *th = data + (tcp_offset & 127);

	if (!options)
		return 0;
	options->wscale = TS_OPT_WSCALE_NONE;
	if ((void *)(th + 1) > data_end)
		return 0;
	parse_tcp_options(th, data_end, options);
	return 1;
}

/* Each branch checks its own bound: Linux 6.1 loses which header a recomputed is_v4 belongs to. */
static __always_inline int address_key(struct bucket_key *key, const void *l3, int is_v4,
				       int source, const void *data_end)
{
	__builtin_memset(key, 0, sizeof(*key));
	if (is_v4) {
		const struct iphdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		key->addr[10] = key->addr[11] = 0xff;
		__builtin_memcpy(&key->addr[12], source ? &ip->saddr : &ip->daddr, 4);
	} else {
		const struct ipv6hdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		__builtin_memcpy(key->addr, source ? &ip->saddr : &ip->daddr, 16);
	}
	return 0;
}

/* The kernel's msstab: a cookie has room for an index, not for the MSS itself. */
static __always_inline __u32 mss_index(__u16 mss, int is_v4)
{
	if (is_v4)
		return mss >= 1460 ? 3 : mss >= 1440 ? 2 : mss >= 1300 ? 1 : 0;
	return mss >= 8940 ? 3 : mss >= 1440 ? 2 : mss >= 1420 ? 1 : 0;
}

static __always_inline __u16 mss_value(__u32 index, int is_v4)
{
	switch (index & 3) {
	case 0:
		return is_v4 ? 536 : 1220;
	case 1:
		return is_v4 ? 1300 : 1420;
	case 2:
		return 1440;
	default:
		return is_v4 ? 1460 : 8940;
	}
}

/* Each branch checks its own bound: Linux 6.1 loses which header a recomputed is_v4 belongs to. */
static __always_inline int flow_addresses(struct syn_flow *flow, const void *l3, int is_v4,
					  const void *data_end)
{
	if (is_v4) {
		const struct iphdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		flow->saddr[10] = flow->saddr[11] = 0xff;
		flow->daddr[10] = flow->daddr[11] = 0xff;
		__builtin_memcpy(&flow->saddr[12], &ip->saddr, 4);
		__builtin_memcpy(&flow->daddr[12], &ip->daddr, 4);
	} else {
		const struct ipv6hdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		__builtin_memcpy(flow->saddr, &ip->saddr, 16);
		__builtin_memcpy(flow->daddr, &ip->daddr, 16);
	}
	return 0;
}

static __always_inline __u32 syn_cookie(const struct siphash_key *key, const struct syn_flow *flow,
					__u64 counter, __u32 low, __u64 *m)
{
	__builtin_memcpy(&m[0], flow->saddr, 16);
	__builtin_memcpy(&m[2], flow->daddr, 16);
	m[4] = ((__u64)flow->sport << 48) | ((__u64)flow->dport << 32) | flow->isn;
	m[5] = (counter << 8) | low;
	return ((__u32)syn_cookie_hash(key->k0, key->k1, m) & ~COOKIE_LOW_BITS) | low;
}

/* Valid for the counter step it was issued in and the next one, which its parity bit tells apart. */
static __always_inline int cookie_valid(const struct syn_flow *flow, __u32 cookie, __u64 now)
{
	__u32 low = cookie & COOKIE_LOW_BITS, slot = (low >> 3) & 1;
	__u64 counter = now / SYN_COOKIE_PERIOD_NS;
	struct siphash_key *key;
	__u64 m[SYN_COOKIE_WORDS];

	if ((counter & 1) != ((low >> 2) & 1))
		counter--;
	key = bpf_map_lookup_elem(&xdp_synproxy_keys, &slot);
	if (!key_is_set(key))
		return 0;
	return syn_cookie(key, flow, counter, low, m) == cookie;
}

/* Keyed by exact address: a validation must not cover a /64 that anyone in it can spoof from. */
static __always_inline int is_mapped_v4(const struct bucket_key *key)
{
	return key->addr[10] == 0xff && key->addr[11] == 0xff;
}

static __always_inline int source_validated(const struct bucket_key *source, __u64 now)
{
	__u64 *expires;

	if (is_mapped_v4(source))
		expires = bpf_map_lookup_elem(&xdp_syn_validated_v4, source);
	else
		expires = bpf_map_lookup_elem(&xdp_syn_validated, source);
	return expires && *expires > now;
}

/* Whoever spoofs a validated address gains this many SYNs past the proxy, whatever the presets. */
static __always_inline int validated_within_cap(const struct xdp_synproxy_config *config,
						const struct bucket_key *source, __u64 now)
{
	return !over_packet_limit(&xdp_bucket_validated, source,
				  config->validated_syn_pps ?: SYNPROXY_VALIDATED_SYN_PPS,
				  config->validated_syn_burst ?: SYNPROXY_VALIDATED_SYN_BURST, now);
}

/*
 * One bucket for the whole host, since backscatter fills one uplink. Under a flood the hot path only
 * reads it: the line is written at the budget's rate, not the flood's.
 */
static __always_inline int host_budget_take(struct synack_budget *budget, __u64 pps, __u64 burst_pps,
					    __u64 now)
{
	__u64 last;
	__s64 burst, tokens;

	last = *(volatile __u64 *)&budget->last_refill_ns;
	/* Signed: behind a clock that another CPU just advanced, no time has passed. */
	if ((__s64)(now - last) >= (__s64)BUDGET_REFILL_NS &&
	    __sync_val_compare_and_swap(&budget->last_refill_ns, last, now) == last) {
		__s64 added = (__s64)refill(now - last, pps * MILLI_TOKENS);

		burst = (__s64)(burst_pps * MILLI_TOKENS);
		if (!last)
			added = burst;
		tokens = *(volatile __s64 *)&budget->tokens;
		/* Clamping down as well makes a lowered burst count at once. */
		if (tokens > burst)
			__sync_fetch_and_add(&budget->tokens, burst - tokens);
		else if (tokens < burst)
			__sync_fetch_and_add(&budget->tokens,
					     added < burst - tokens ? added : burst - tokens);
	}

	if (*(volatile __s64 *)&budget->tokens < MILLI_TOKENS)
		return 0;
	return __sync_fetch_and_add(&budget->tokens, -MILLI_TOKENS) >= MILLI_TOKENS;
}

static __always_inline int budget_take(const struct xdp_synproxy_config *config, __u64 now)
{
	__u32 zero = 0;
	struct synack_budget *budget;

	if (!config->synack_max_pps)
		return 1;
	budget = bpf_map_lookup_elem(&xdp_synack_budget, &zero);
	if (!budget)
		return 1;
	return host_budget_take(budget, config->synack_max_pps, config->synack_burst, now);
}

/* A second's worth of burst: echo is no traffic that needs more. */
static __noinline int echo_budget_take(__u64 pps, __u64 now)
{
	__u32 zero = 0;
	struct synack_budget *budget = bpf_map_lookup_elem(&xdp_icmp_budget, &zero);

	if (!budget)
		return 1;
	return host_budget_take(budget, pps, pps, now);
}

/*
 * Below half its burst the budget is contended: only then is a source's share of it metered. An
 * empty budget is left to budget_take, which drops the SYN (or refills) without touching the
 * per-source LRU, so a spoofed flood inserts at most at the budget's rate, not at its own.
 */
static __always_inline int budget_short(const struct xdp_synproxy_config *config)
{
	__u32 zero = 0;
	struct synack_budget *budget;
	__s64 tokens;

	if (!config->synack_max_pps)
		return 0;
	budget = bpf_map_lookup_elem(&xdp_synack_budget, &zero);
	if (!budget)
		return 0;
	tokens = *(volatile __s64 *)&budget->tokens;
	return tokens >= MILLI_TOKENS && tokens < (__s64)(config->synack_burst * MILLI_TOKENS / 2);
}

static __always_inline __u32 csum_words(const void *buffer, __u32 bytes)
{
	const __u16 *word = buffer;
	__u32 sum = 0;

#pragma clang loop unroll(full)
	for (__u32 i = 0; i < SYNACK_TCP_LONG / 2; i++)
		if (i < bytes / 2)
			sum += word[i];
	return sum;
}

static __always_inline __u16 csum_fold(__u32 sum)
{
	sum = (sum & 0xffff) + (sum >> 16);
	sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)~sum;
}

struct synack_tcp {
	struct tcphdr th;
	__u8 options[SYNACK_TCP_LONG - sizeof(struct tcphdr)];
};

/* Off the stack, which the XDP call chain would otherwise overrun. */
struct synproxy_scratch {
	struct synack_tcp reply;
	struct syn_flow flow;
	struct tcp_options options;
	__u64 words[SYN_COOKIE_WORDS];
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct synproxy_scratch);
} xdp_synproxy_scratch SEC(".maps");

static __always_inline void put_be32(__u8 *at, __u32 value)
{
	at[0] = value >> 24;
	at[1] = value >> 16;
	at[2] = value >> 8;
	at[3] = value;
}

/* Options follow Linux's own SYN-ACK layout, so the reply fingerprints like the kernel's. */
static __always_inline __u32 build_synack(struct synack_tcp *reply, const struct tcphdr *syn,
					  const struct tcp_options *options, __u32 cookie,
					  __u16 mss, const struct xdp_synproxy_config *config,
					  const struct siphash_key *key, __u64 now)
{
	int ecn = syn->ece && syn->cwr && options->ts_ok;
	__u8 *o = reply->options;

	reply->th.source = syn->dest;
	reply->th.dest = syn->source;
	reply->th.seq = bpf_htonl(cookie);
	reply->th.ack_seq = bpf_htonl(bpf_ntohl(syn->seq) + 1);
	reply->th.syn = 1;
	reply->th.ack = 1;
	reply->th.ece = ecn;
	reply->th.window = bpf_htons(65535 / mss * mss);

	o[0] = TCP_OPT_MSS;
	o[1] = 4;
	o[2] = mss >> 8;
	o[3] = mss;
	if (!options->ts_ok) {
		reply->th.doff = SYNACK_TCP_SHORT / 4;
		return SYNACK_TCP_SHORT;
	}

	/* An offset from the key keeps the host's uptime out of the reply. */
	__u32 clock = (__u32)(now / 1000000) + (__u32)key->k1;
	__u32 encoded = options->wscale | (options->sack_ok ? TS_OPT_SACK : 0) |
			(ecn ? TS_OPT_ECN : 0);
	__u32 tsval = (clock & ~TS_OPT_MASK) | encoded;

	if ((__s32)(tsval - clock) > 0)
		tsval -= TS_OPT_MASK + 1;
	o[4] = options->sack_ok ? TCP_OPT_SACK_PERM : TCP_OPT_NOP;
	o[5] = options->sack_ok ? 2 : TCP_OPT_NOP;
	o[6] = TCP_OPT_TIMESTAMP;
	o[7] = 10;
	put_be32(&o[8], tsval);
	put_be32(&o[12], options->tsval);
	o[16] = TCP_OPT_NOP;
	if (options->wscale != TS_OPT_WSCALE_NONE) {
		o[17] = TCP_OPT_WSCALE;
		o[18] = 3;
		o[19] = (__u8)config->rcv_wscale;
	} else {
		o[17] = o[18] = o[19] = TCP_OPT_NOP;
	}
	reply->th.doff = SYNACK_TCP_LONG / 4;
	return SYNACK_TCP_LONG;
}

/*
 * Turns the SYN into its SYN-ACK in place. Shapes this does not rebuild, such as IPv4 options or
 * IPv6 extension headers, go to the kernel, whose own SYN-ACKs the egress budget meters.
 */
/* Where a SYN's headers sit: what the proxy needs of struct parsed, in a third of its stack. */
struct syn_at {
	void *l3;
	void *l4;
	__u32 l3_offset;
	__u32 l4_offset;
};

static __always_inline int synproxy_answer(struct xdp_md *ctx, struct syn_at *p, int is_v4,
					   const struct xdp_synproxy_config *config, __u64 now)
{
	void *data_end = (void *)(long)ctx->data_end;
	void *data;
	struct tcphdr *th = p->l4;
	struct synproxy_scratch *scratch;
	struct siphash_key *key;
	__u32 slot = config->key_slot & 1, l3_offset, tcp_size, mtu = 0, mss, cookie, low, sum, zero = 0;
	__u64 counter;
	__u8 mac[ETH_ALEN];
	struct ethhdr *eth;
	void *l3, *l4;
	long frame, length, padding = 0;

	if ((void *)(th + 1) > data_end)
		return NO_VERDICT;
	if (is_v4) {
		struct iphdr *ip = p->l3;

		if ((void *)(ip + 1) > data_end || ip->ihl != 5)
			return NO_VERDICT;
	} else {
		struct ipv6hdr *ip = p->l3;

		if ((void *)(ip + 1) > data_end || ip->nexthdr != IPPROTO_TCP)
			return NO_VERDICT;
	}
	key = bpf_map_lookup_elem(&xdp_synproxy_keys, &slot);
	scratch = bpf_map_lookup_elem(&xdp_synproxy_scratch, &zero);
	if (!key_is_set(key) || !scratch)
		return NO_VERDICT;

	/* Over the budget, nearly every SYN of a flood: refused before any reply is prepared. */
	if (!budget_take(config, now)) {
		synproxy_count(SYNPROXY_STAT_BUDGET_DROP);
		count(PRESET_SYNPROXY);
		return XDP_DROP;
	}

	/* The options and the hash words are written whole below. */
	__builtin_memset(&scratch->reply, 0, sizeof(scratch->reply));
	__builtin_memset(&scratch->flow, 0, sizeof(scratch->flow));
	{
		struct tcp_options options = {};

		xdp_tcp_options(ctx, p->l4_offset, &options);
		if (config->features & SYNPROXY_NO_TIMESTAMPS)
			options.ts_ok = 0;
		if (config->features & SYNPROXY_NO_SACK)
			options.sack_ok = 0;
		if (config->features & SYNPROXY_NO_WSCALE)
			options.wscale = TS_OPT_WSCALE_NONE;
		scratch->options = options;
	}
	data_end = (void *)(long)ctx->data_end;
	if ((void *)(th + 1) > data_end || flow_addresses(&scratch->flow, p->l3, is_v4, data_end))
		return NO_VERDICT;
	scratch->flow.sport = th->source;
	scratch->flow.dport = th->dest;
	scratch->flow.isn = bpf_ntohl(th->seq);

	counter = now / SYN_COOKIE_PERIOD_NS;
	low = mss_index(scratch->options.mss ? scratch->options.mss : mss_value(0, is_v4), is_v4) |
	      ((__u32)(counter & 1) << 2) | (slot << 3);
	cookie = syn_cookie(key, &scratch->flow, counter, low, scratch->words);

	if (bpf_check_mtu(ctx, 0, &mtu, 0, 0) < 0 || mtu < 576)
		mtu = 1500;
	mss = mtu - (is_v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr)) - sizeof(struct tcphdr);
	if (mss > 65535)
		mss = 65535;
	tcp_size = build_synack(&scratch->reply, th, &scratch->options, cookie, (__u16)mss, config,
				key, now);

	/*
	 * The pseudo-header comes from the flow copy, not the packet: Linux 6.1 loses the packet range
	 * once clang merges the IPv4 and IPv6 sums into one loop with a variable length.
	 */
	sum = csum_words(&scratch->reply, SYNACK_TCP_LONG) + bpf_htons(IPPROTO_TCP) + bpf_htons(tcp_size);
	if (is_v4)
		sum += csum_words(&scratch->flow.saddr[12], 4) + csum_words(&scratch->flow.daddr[12], 4);
	else
		sum += csum_words(scratch->flow.saddr, 32);
	scratch->reply.th.check = csum_fold(sum);

	l3_offset = p->l3_offset;
	frame = (long)l3_offset + (is_v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr)) + tcp_size;
	/* Not every XDP_TX path pads a runt, and only the short untagged IPv4 reply is one. */
	if (frame < ETH_ZLEN) {
		padding = ETH_ZLEN - frame;
		frame = ETH_ZLEN;
	}
	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	/* In C clang subtracts the 32-bit context fields, which the verifier refuses for pointers. */
	asm volatile("%[length] = %[end]; %[length] -= %[start]"
		     : [length] "=&r"(length)
		     : [end] "r"(data_end), [start] "r"(data));
	if (bpf_xdp_adjust_tail(ctx, (int)(frame - length)))
		return NO_VERDICT;

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	eth = data;
	l3 = data + (l3_offset & 31);
	if ((void *)(eth + 1) > data_end)
		return XDP_DROP;
	__builtin_memcpy(mac, eth->h_source, ETH_ALEN);
	__builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, mac, ETH_ALEN);

	if (is_v4) {
		struct iphdr *ip = l3;
		__be32 client;

		l4 = ip + 1;
		if (l4 + SYNACK_TCP_SHORT > data_end)
			return XDP_DROP;
		client = ip->saddr;
		ip->saddr = ip->daddr;
		ip->daddr = client;
		ip->tos = 0;
		ip->tot_len = bpf_htons(sizeof(*ip) + tcp_size);
		ip->id = 0;
		ip->frag_off = bpf_htons(0x4000);
		ip->ttl = SYNACK_TTL;
		ip->check = 0;
		ip->check = csum_fold(csum_words(ip, sizeof(*ip)));
	} else {
		struct ipv6hdr *ip = l3;
		struct in6_addr client;

		l4 = ip + 1;
		if (l4 + SYNACK_TCP_SHORT > data_end)
			return XDP_DROP;
		client = ip->saddr;
		ip->saddr = ip->daddr;
		ip->daddr = client;
		ip->priority = 0;
		ip->flow_lbl[0] = ip->flow_lbl[1] = ip->flow_lbl[2] = 0;
		ip->payload_len = bpf_htons(tcp_size);
		ip->hop_limit = SYNACK_TTL;
	}

	__builtin_memcpy(l4, &scratch->reply, SYNACK_TCP_SHORT);
	if (padding) {
		__u8 *pad = l4 + SYNACK_TCP_SHORT;

		if ((void *)(pad + SYNACK_PADDING) > data_end)
			return XDP_DROP;
		__builtin_memset(pad, 0, SYNACK_PADDING);
	}
	if (tcp_size == SYNACK_TCP_LONG) {
		if (l4 + SYNACK_TCP_LONG > data_end)
			return XDP_DROP;
		__builtin_memcpy(l4 + SYNACK_TCP_SHORT, (__u8 *)&scratch->reply + SYNACK_TCP_SHORT,
				 SYNACK_TCP_LONG - SYNACK_TCP_SHORT);
	}
	synproxy_count(SYNPROXY_STAT_SYNACK_SENT);
	return XDP_TX;
}

static __always_inline void validated_net_key(const struct bucket_key *source,
					      struct bucket_key *key, __u8 prefix)
{
	*key = *source;
	mask_address(key->addr, prefix);
	key->addr[15] = prefix;
}

/*
 * Takes one of the `cap` slots of a network, or refuses. The add claims the slot, so CPUs racing
 * for the last one cannot both win. A window runs until the last validation it counted expires, so
 * at most `cap` are ever live; an expired one is restarted by whichever CPU wins its until_ns.
 */
static __always_inline int claim_validation(const struct bucket_key *key, __u64 cap, __u64 until,
					    __u64 now)
{
	struct validated_net fresh = { .count = 1, .until_ns = until };
	struct validated_net *net = bpf_map_lookup_elem(&xdp_syn_validated_nets, key);
	__u64 seen_until, seen_count;

	if (!net)
		return !bpf_map_update_elem(&xdp_syn_validated_nets, key, &fresh, BPF_NOEXIST);
	seen_until = *(volatile __u64 *)&net->until_ns;
	if (seen_until <= now) {
		seen_count = *(volatile __u64 *)&net->count;
		if (__sync_val_compare_and_swap(&net->until_ns, seen_until, until) != seen_until)
			return 0;
		__sync_fetch_and_add(&net->count, 1 - seen_count);
		return 1;
	}
	if (__sync_fetch_and_add(&net->count, 1) >= cap) {
		__sync_fetch_and_add(&net->count, -1);
		return 0;
	}
	if (until > seen_until)
		*(volatile __u64 *)&net->until_ns = until;
	return 1;
}

static __always_inline void release_validation(const struct bucket_key *key)
{
	struct validated_net *net = bpf_map_lookup_elem(&xdp_syn_validated_nets, key);

	if (net)
		__sync_fetch_and_add(&net->count, -1);
}

/* A refusal costs the client nothing it had: its handshake is complete, only not remembered. */
static __always_inline int net_may_validate(const struct bucket_key *source, __u64 until,
					    __u64 now)
{
	struct bucket_key net_key, site_key;

	validated_net_key(source, &net_key, 64);
	validated_net_key(source, &site_key, 48);
	if (!claim_validation(&net_key, SYN_VALIDATED_PER_NET, until, now))
		return 0;
	if (!claim_validation(&site_key, SYN_VALIDATED_PER_SITE, until, now)) {
		release_validation(&net_key);
		return 0;
	}
	return 1;
}

static __always_inline void mark_validated(const void *l3, int is_v4, const void *data_end,
					   const struct xdp_synproxy_config *config, __u64 now)
{
	struct bucket_key key;
	__u64 expires = now + config->validated_ttl_secs * NSEC_PER_SEC;

	if (address_key(&key, l3, is_v4, 1, data_end))
		return;
	if (is_v4) {
		bpf_map_update_elem(&xdp_syn_validated_v4, &key, &expires, BPF_ANY);
		return;
	}
	if (!net_may_validate(&key, expires, now))
		return;
	bpf_map_update_elem(&xdp_syn_validated, &key, &expires, BPF_ANY);
}

/*
 * Real clients never send these, and the kernel's SYN queue would take them while the proxy shields
 * it from every other SYN. TC ingress refuses to complete such a handshake anyway.
 */
static __always_inline int synproxy_refuse(struct xdp_md *ctx, __u32 l4_offset, __u32 shape)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct tcphdr *th = data + (l4_offset & L4_OFFSET_MASK);
	struct xdp_synproxy_config *config;
	__u32 zero = 0;

	if (!(shape & SYN_NO_TRANSPORT)) {
		if ((void *)(th + 1) > data_end ||
		    (!(shape & SYN_BY_RESET) && !port_listed(&xdp_synproxy_ports, th->dest)))
			return NO_VERDICT;
		synproxy_count(SYNPROXY_STAT_SYN);
	}
	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	if (!config || !config->active || (!config->handshake_ready && !(shape & SYN_BY_RESET)))
		return NO_VERDICT;
	synproxy_count(SYNPROXY_STAT_SHAPE_DROP);
	count(PRESET_SYNPROXY);
	return XDP_DROP;
}

/*
 * Runs after bans and before every per-source bucket: a spoofed flood is answered without state, so
 * it must not fill the LRU maps that hold the budgets of real clients. A global function is
 * verified once on its own, where a static one would be verified again for every state its callers
 * reach it in, so it takes no packet pointers and reads the headers again.
 */
__noinline int synproxy_syn(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 shape,
			    __u64 now)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct xdp_synproxy_config *config;
	struct syn_at p = {};
	struct bucket_key source;
	struct tcphdr *th;
	__u32 zero = 0, is_v4 = shape & SYN_V4;

	if (!ctx)
		return NO_VERDICT;
	if (shape & (SYN_UNANSWERABLE | SYN_NO_TRANSPORT))
		return synproxy_refuse(ctx, l4_offset, shape);
	p.l3_offset = l3_offset & 31;
	p.l3 = data + p.l3_offset;
	if (is_v4) {
		struct iphdr *ip = p.l3;

		if ((void *)(ip + 1) > data_end)
			return NO_VERDICT;
		p.l4_offset = p.l3_offset + (((__u32)ip->ihl * 4) & 63);
	} else {
		struct ipv6hdr *ip = p.l3;

		if ((void *)(ip + 1) > data_end || ip->nexthdr != IPPROTO_TCP)
			return NO_VERDICT;
		p.l4_offset = p.l3_offset + sizeof(*ip);
	}
	p.l4 = data + p.l4_offset;
	th = p.l4;
	if ((void *)(th + 1) > data_end ||
	    (!(shape & SYN_BY_RESET) && !port_listed(&xdp_synproxy_ports, th->dest)))
		return NO_VERDICT;
	synproxy_count(SYNPROXY_STAT_SYN);

	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	if (!config || !config->active || (!config->handshake_ready && !(shape & SYN_BY_RESET)))
		return NO_VERDICT;
	/* The proxy ends in a socket of this host, which a forwarded connection has none of. */
	if (!(shape & SYN_BY_RESET) &&
	    (address_key(&source, p.l3, is_v4, 0, data_end) || !address_is_local(&source)))
		return NO_VERDICT;
	if (address_key(&source, p.l3, is_v4, 1, data_end))
		return NO_VERDICT;
	if (source_validated(&source, now)) {
		if (validated_within_cap(config, &source, now)) {
			synproxy_count(SYNPROXY_STAT_VALIDATED_PASS);
			return NO_VERDICT;
		}
		synproxy_count(SYNPROXY_STAT_VALIDATED_CAPPED);
	}
	/*
	 * A real source that floods would otherwise keep the one budget empty without ever being
	 * metered. Spoofed SYNs churn only this map, so the buckets of real clients stay as they were.
	 */
	if (budget_short(config)) {
		struct xdp_limits *limits = bpf_map_lookup_elem(&xdp_limits, &zero);

		if (limits && limits->syn_pps) {
			mask_source(&source, limits, is_v4);
			if (over_packet_limit(&xdp_bucket_synproxy, &source, limits->syn_pps,
					      limits->syn_burst, now)) {
				synproxy_count(SYNPROXY_STAT_BUDGET_DROP);
				count(PRESET_SYNPROXY);
				return XDP_DROP;
			}
		}
	}
	return synproxy_answer(ctx, &p, is_v4, config, now);
}

/* A tag says this server issued the CID, not to whom, so one handshake's CID is metered as a whole. */
static __always_inline int quic_over_limit(enum bucket_kind bucket, const struct bucket_key *source,
					   __u64 now)
{
	__u32 zero = 0;
	struct xdp_quic_config *quic = bpf_map_lookup_elem(&xdp_quic_config, &zero);
	struct stage_scratch *scratch = stage_scratch();

	if (!quic)
		return 0;
	if (bucket == BUCKET_QUIC_CID)
		return scratch &&
		       over_packet_limit(&xdp_bucket_quic_cid, &scratch->cid, quic->cid_pps ?: QUIC_CID_PPS,
					 quic->cid_burst ?: QUIC_CID_BURST, now);
	if (bucket == BUCKET_QUIC_INITIAL)
		return quic->initial_pps &&
		       over_packet_limit(&xdp_bucket_quic, source, quic->initial_pps,
					 quic->initial_burst, now);
	return over_packet_limit(&xdp_bucket_quic_vn, source, quic->unknown_version_pps,
				 quic->unknown_version_burst, now);
}

struct guard_scratch {
	struct ban_entry ban;
	struct bucket_key source; /* before mask_source, as bucket keys are */
};

/* Off the stack, which the XDP call chain would otherwise overrun. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct guard_scratch);
} xdp_guard_scratch SEC(".maps");

/*
 * A live auto-ban keeps its length; an expired one is a leftover, overwritten with BPF_ANY so that
 * the LRU evicting it in the meantime cannot make the write fail after the strikes are spent.
 */
static __always_inline void put_auto_ban(void *map, const void *key, const struct ban_entry *ban,
					 __u64 now)
{
	struct ban_entry *old = bpf_map_lookup_elem(map, key);

	if (old && (!old->expires_at_ns || now < old->expires_at_ns))
		return;
	bpf_map_update_elem(map, key, ban, old ? BPF_ANY : BPF_NOEXIST);
}

/* Bans scratch->source, which it masks, in the form source_banned looks the family up in. */
static __always_inline void auto_ban(const struct xdp_limits *limits, struct guard_scratch *scratch,
				     int is_v4, __u32 cause, __u64 expires_at_ns, __u64 now)
{
	__u64 prefix = limits->v6_ban_prefix;

	__builtin_memset(&scratch->ban, 0, sizeof(scratch->ban));
	scratch->ban.expires_at_ns = expires_at_ns;
	scratch->ban.preset_id = PRESET_DITCHDDOS;
	scratch->ban.flags = BAN_FLAG_AUTO;
	scratch->ban.cause = (__u8)cause;
	if (is_v4) {
		put_auto_ban(&xdp_autoban_v4, &scratch->source.addr[12], &scratch->ban, now);
		return;
	}
	if (prefix && prefix < 128) {
		mask_address(scratch->source.addr, prefix);
		scratch->ban.flags |= BAN_FLAG_PREFIX;
		scratch->ban.prefixlen = (__u8)prefix;
	}
	put_auto_ban(&xdp_autoban_v6, scratch->source.addr, &scratch->ban, now);
}

/*
 * The strike bucket holds ban_after drops and refills over ban_window_secs, so drops the limit sheds
 * now and then never ban, and a source that floods past it is banned within ban_after packets.
 */
static __always_inline void escalate(const struct xdp_source_guard *guard,
				     const struct xdp_limits *limits, const struct bucket_key *group,
				     struct guard_scratch *scratch, int is_v4, __u32 slot, __u64 now)
{
	__u64 window, ban_secs = guard->ban_secs, after = guard->ban_after;

	if (!ban_secs || !preset_on(PRESET_DITCHDDOS))
		return;
	window = guard->ban_window_secs ?: 1;
	if (ban_secs > GUARD_MAX_BAN_SECS)
		ban_secs = GUARD_MAX_BAN_SECS;
	if (after > LIMIT_MAX_PPS)
		after = LIMIT_MAX_PPS;
	if (!over_limit(&xdp_strikes, group, after * MILLI_TOKENS / window ?: 1,
			after * MILLI_TOKENS, MILLI_TOKENS, now))
		return;

	auto_ban(limits, scratch, is_v4, slot, now + ban_secs * NSEC_PER_SEC, now);
	bpf_map_delete_elem(&xdp_strikes, group);
}

/* A driver without metadata room leaves the packet unmarked, and TC then judges it whole. */
static __always_inline int mark_ack(struct xdp_md *ctx, __u32 mark)
{
	__u32 *meta;

	if (!ctx || bpf_xdp_adjust_meta(ctx, -(int)sizeof(*meta)))
		return NO_VERDICT;
	meta = (void *)(long)ctx->data_meta;
	if ((void *)(meta + 1) > (void *)(long)ctx->data)
		return NO_VERDICT;
	*meta = mark;
	return NO_VERDICT;
}

/* Turns a TCP segment into the reset that answers it, and sends it back. */
__noinline int synproxy_reset(struct xdp_md *ctx, __u32 l3_offset, __u32 is_v4)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	__u8 mac[ETH_ALEN];
	struct ethhdr *eth;
	struct tcphdr *th;
	long frame, length;
	__u32 sum;
	__be16 port;
	void *l3;

	if (!ctx)
		return XDP_DROP;
	l3_offset &= 31;
	frame = (long)l3_offset + (is_v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr)) + sizeof(*th);
	if (frame < ETH_ZLEN)
		frame = ETH_ZLEN;
	asm volatile("%[length] = %[end]; %[length] -= %[start]"
		     : [length] "=&r"(length)
		     : [end] "r"(data_end), [start] "r"(data));
	if (bpf_xdp_adjust_tail(ctx, (int)(frame - length)))
		return XDP_DROP;
	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	eth = data;
	l3 = data + l3_offset;
	if ((void *)(eth + 1) > data_end)
		return XDP_DROP;
	__builtin_memcpy(mac, eth->h_source, ETH_ALEN);
	__builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	__builtin_memcpy(eth->h_dest, mac, ETH_ALEN);

	sum = bpf_htons(IPPROTO_TCP) + bpf_htons(sizeof(*th));
	if (is_v4) {
		struct iphdr *ip = l3;
		__be32 address;

		th = (void *)(ip + 1);
		if ((void *)(th + 1) > data_end || ip->ihl != 5)
			return XDP_DROP;
		address = ip->saddr;
		ip->saddr = ip->daddr;
		ip->daddr = address;
		ip->tot_len = bpf_htons(sizeof(*ip) + sizeof(*th));
		ip->ttl = SYNACK_TTL;
		ip->check = 0;
		ip->check = csum_fold(csum_words(ip, sizeof(*ip)));
		sum += csum_words(&ip->saddr, 8);
	} else {
		struct ipv6hdr *ip = l3;
		struct in6_addr address;

		th = (void *)(ip + 1);
		if ((void *)(th + 1) > data_end)
			return XDP_DROP;
		address = ip->saddr;
		ip->saddr = ip->daddr;
		ip->daddr = address;
		ip->payload_len = bpf_htons(sizeof(*th));
		ip->hop_limit = SYNACK_TTL;
		sum += csum_words(&ip->saddr, 32);
	}
	port = th->source;
	th->source = th->dest;
	th->dest = port;
	th->seq = th->ack_seq;
	th->ack_seq = 0;
	((__u8 *)th)[12] = sizeof(*th) / 4 << 4;
	((__u8 *)th)[13] = 0x04; /* RST */
	th->window = 0;
	th->urg_ptr = 0;
	th->check = 0;
	th->check = csum_fold(sum + csum_words(th, sizeof(*th)));
	return XDP_TX;
}

/*
 * The ACK of a source proving itself to a forwarded target. Nothing here can finish its handshake
 * with the server, so it is reset, and its next SYN goes through as a validated one. Any other ACK
 * may belong to a connection from before the flood and is left alone.
 */
__noinline int synproxy_prove(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 is_v4,
			      __u64 now)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct xdp_synproxy_config *config;
	struct synproxy_scratch *scratch;
	struct bucket_key key;
	struct tcphdr *th;
	__u32 zero = 0;
	void *l3;

	if (!ctx)
		return NO_VERDICT;
	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	scratch = bpf_map_lookup_elem(&xdp_synproxy_scratch, &zero);
	if (!config || !scratch || (!config->active && now >= config->ack_until_ns))
		return NO_VERDICT;
	l3 = data + (l3_offset & 31);
	th = data + (l4_offset & 127);
	if ((void *)(th + 1) > data_end || !th->ack || th->syn || th->rst || th->fin)
		return NO_VERDICT;
	if (address_key(&key, l3, is_v4, 1, data_end) || source_validated(&key, now))
		return NO_VERDICT;
	__builtin_memset(&scratch->flow, 0, sizeof(scratch->flow));
	if (flow_addresses(&scratch->flow, l3, is_v4, data_end))
		return NO_VERDICT;
	scratch->flow.sport = th->source;
	scratch->flow.dport = th->dest;
	scratch->flow.isn = bpf_ntohl(th->seq) - 1;
	if (!cookie_valid(&scratch->flow, bpf_ntohl(th->ack_seq) - 1, now))
		return NO_VERDICT;
	mark_validated(l3, is_v4, data_end, config, now);
	synproxy_count(SYNPROXY_STAT_COOKIE_OK);
	count(PRESET_SYNPROXY);
	return XDP_TX;
}

/*
 * The ACK that completes a cookie handshake, judged before the kernel builds an skb for it, so that a
 * spoofed ACK flood is dropped here. The verdict reaches TC in the metadata: TC repeats the socket
 * lookup only for a valid cookie, which it needs the listener for, and judges a packet that carries
 * no verdict itself. Like synproxy_syn, it takes no packet pointers, and its caller
 * carries no state past it for the verifier to split on.
 */
__noinline int synproxy_ack(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 is_v4,
			    __u64 now)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct xdp_synproxy_config *config;
	struct bpf_sock_tuple tuple = {};
	struct syn_flow flow = {};
	struct bucket_key key;
	struct bpf_sock *skc;
	struct tcphdr *th;
	void *l3;
	__u32 zero = 0, state;

	if (!ctx)
		return NO_VERDICT;
	l3 = data + (l3_offset & 31);
	th = data + (l4_offset & L4_OFFSET_MASK);
	if ((void *)(th + 1) > data_end)
		return NO_VERDICT;
	if (!th->ack || th->syn || th->rst || !port_listed(&xdp_synproxy_ports, th->dest))
		return NO_VERDICT;
	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	if (!config || !config->handshake_ready || (!config->active && now >= config->ack_until_ns))
		return NO_VERDICT;

	if (is_v4) {
		struct iphdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return NO_VERDICT;
		tuple.ipv4.saddr = ip->saddr;
		tuple.ipv4.daddr = ip->daddr;
		tuple.ipv4.sport = th->source;
		tuple.ipv4.dport = th->dest;
		skc = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	} else {
		struct ipv6hdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return NO_VERDICT;
		__builtin_memcpy(tuple.ipv6.saddr, &ip->saddr, 16);
		__builtin_memcpy(tuple.ipv6.daddr, &ip->daddr, 16);
		tuple.ipv6.sport = th->source;
		tuple.ipv6.dport = th->dest;
		skc = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
	}
	if (!skc)
		return mark_ack(ctx, ACK_META_PASS);
	state = skc->state;
	bpf_sk_release(skc);
	if (state != BPF_TCP_LISTEN)
		return mark_ack(ctx, ACK_META_SOCKET);
	/* A listener on every address also matches connections this host only forwards. */
	if (address_key(&key, l3, is_v4, 0, data_end))
		return NO_VERDICT;
	if (!address_is_local(&key))
		return mark_ack(ctx, ACK_META_PASS);

	if (flow_addresses(&flow, l3, is_v4, data_end))
		return NO_VERDICT;
	flow.sport = th->source;
	flow.dport = th->dest;
	flow.isn = bpf_ntohl(th->seq) - 1;
	if (cookie_valid(&flow, bpf_ntohl(th->ack_seq) - 1, now))
		return mark_ack(ctx, ACK_META_ASSIGN);
	/* A validated source may be completing one of the kernel's own cookies. */
	if (!address_key(&key, l3, is_v4, 1, data_end) && source_validated(&key, now))
		return mark_ack(ctx, ACK_META_PASS);
	synproxy_count(SYNPROXY_STAT_COOKIE_BAD);
	count(PRESET_SYNPROXY);
	return XDP_DROP;
}

#define FW_META_V4 0x100
#define FW_META_SYN 0x200
#define FW_META_LATER 0x400 /* a later fragment, or no transport header */
#define FW_META_EXEMPT 0x800 /* counted as whitelisted, not as passed */
#define FW_META_KIND_SHIFT 16
#define FW_META_PROFILE_SHIFT 24
#define DNS_HEADER 12
#define DNS_MAX_LABELS 64
#define DNS_TYPE_ANY 255
#define WG_HEADER 4

static __always_inline void proto_count(__u32 kind, __u32 reason)
{
	__u32 slot = PROTO_STAT(kind & (PROTO_KINDS - 1), reason);
	__u64 *counter = bpf_map_lookup_elem(&xdp_proto_stats, &slot);

	if (counter)
		(*counter)++;
}

/* Fills addr with the source as bucket keys hold it; -1 when the header is cut short. */
static __always_inline int packet_source(__u8 *addr, void *data, void *data_end, __u32 l3_offset,
					 int is_v4)
{
	__u8 *l3 = data + (l3_offset & 63);

	__builtin_memset(addr, 0, 16);
	if (is_v4) {
		struct iphdr *ip = (void *)l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		addr[10] = addr[11] = 0xff;
		__builtin_memcpy(addr + 12, &ip->saddr, 4);
	} else {
		struct ipv6hdr *ip = (void *)l3;

		if ((void *)(ip + 1) > data_end)
			return -1;
		__builtin_memcpy(addr, &ip->saddr, 16);
	}
	return 0;
}

static __always_inline int fw_source_listed(const __u8 *addr, __u8 kind, __u16 port)
{
	struct fw_src_key key = { .prefixlen = FW_SRC_KEY_FIXED_BITS + 128, .kind = kind,
				  .port = port };

	__builtin_memcpy(key.addr, addr, 16);
	return bpf_map_lookup_elem(&xdp_fw_src_rules, &key) != NULL;
}

/* Groups a source as the other buckets do: per-address IPv6 budgets are free to rotate. */
static __always_inline void mask_rate_key(struct proto_bucket_key *key, int is_v4)
{
	__u32 zero = 0;
	struct xdp_limits *limits = bpf_map_lookup_elem(&xdp_limits, &zero);

	if (limits)
		mask_source((struct bucket_key *)key->addr, limits, is_v4);
}

/* The source broke a protocol's rate ban_after times within the window: banned like escalate does. */
static __always_inline void proto_strike(struct xdp_md *ctx, const struct xdp_proto_config *config,
					 struct proto_bucket_key *key, __u32 l3_offset, int is_v4,
					 __u32 kind, __u64 now)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	__u64 after = config->ban_after, window = config->ban_window_secs ?: 1;
	__u64 ban_secs = config->ban_secs;
	struct guard_scratch *scratch;
	struct xdp_limits *limits;
	__u32 zero = 0;

	if (!after || !ban_secs)
		return;
	if (after > LIMIT_MAX_PPS)
		after = LIMIT_MAX_PPS;
	if (ban_secs > GUARD_MAX_BAN_SECS)
		ban_secs = GUARD_MAX_BAN_SECS;
	key->kind = kind | PROTO_STRIKE;
	if (!over_limit(&xdp_bucket_proto, key, after * MILLI_TOKENS / window ?: 1,
			after * MILLI_TOKENS, MILLI_TOKENS, now))
		return;
	scratch = bpf_map_lookup_elem(&xdp_guard_scratch, &zero);
	limits = bpf_map_lookup_elem(&xdp_limits, &zero);
	/* The key is masked for its bucket, which can be a wider network than a ban may cover. */
	if (!scratch || !limits ||
	    packet_source(scratch->source.addr, data, data_end, l3_offset, is_v4))
		return;
	auto_ban(limits, scratch, is_v4, PRESET_PROTOCOL, now + ban_secs * NSEC_PER_SEC, now);
	bpf_map_delete_elem(&xdp_bucket_proto, key);
}

static __always_inline int proto_over_rate(const struct xdp_proto_config *config,
					   struct proto_bucket_key *key, __u32 kind, __u64 now)
{
	__u64 burst = config->burst;

	if (!config->rate_milli)
		return 0;
	if (burst > LIMIT_MAX_BURST / MILLI_TOKENS)
		burst = LIMIT_MAX_BURST / MILLI_TOKENS;
	key->kind = kind;
	return over_limit(&xdp_bucket_proto, key, config->rate_milli, burst * MILLI_TOKENS,
			  MILLI_TOKENS, now);
}

static __always_inline int wireguard_shape_ok(const __u8 *payload, __u32 length, void *data_end)
{
	if (length < WG_HEADER || (void *)(payload + WG_HEADER) > data_end)
		return 0;
	if (payload[1] || payload[2] || payload[3])
		return 0;
	switch (payload[0]) {
	case 1:
		return length == 148;
	case 2:
		return length == 92;
	case 3:
		return length == 64;
	case 4:
		return length >= 32 && !((length - 16) & 15);
	default:
		return 0;
	}
}

/* 0 for a query of another type, 1 for ANY, -1 for a name that does not parse. */
static __always_inline int dns_query_any(const __u8 *dns, void *data_end)
{
	__u32 offset = DNS_HEADER;

#pragma clang loop unroll(disable)
	for (int i = 0; i < DNS_MAX_LABELS; i++) {
		const __u8 *label = dns + (offset & 511);
		__u8 length;

		if ((void *)(label + 1) > data_end)
			return -1;
		length = *label;
		if (!length)
			break;
		if (length & 0xc0)
			return -1;
		offset += length + 1;
		if (offset > DNS_HEADER + 255)
			return -1;
	}
	/*
	 * Both bytes are read through the pointer whose bound was checked: clang 14 (Ubuntu 22.04, which
	 * builds the release) recomputed dns + offset + 1 in another register, and the 6.1 verifier then
	 * refused the read as outside the packet.
	 */
	const __u8 *qtype = dns + ((offset + 1) & 511);

	if ((void *)(qtype + 2) > data_end)
		return -1;
	return qtype[0] == 0 && qtype[1] == DNS_TYPE_ANY;
}

/*
 * The filters of services declared on a port. Global, so that they are verified once and cost the
 * web path nothing but the port lookup that the firewall pays anyway.
 */
__noinline int judge_protocol(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 meta)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u8 *l4 = data + (l4_offset & L4_OFFSET_MASK);
	__u32 kind = (meta >> FW_META_KIND_SHIFT) & (PROTO_KINDS - 1);
	struct xdp_proto_config *config;
	struct proto_bucket_key key = {};
	int is_v4 = !!(meta & FW_META_V4);
	__u64 now = bpf_ktime_get_coarse_ns();
	__u16 port;

	config = bpf_map_lookup_elem(&xdp_proto_config, &kind);
	if (!config || (void *)(l4 + 8) > data_end)
		return NOT_DROPPED;
	if (packet_source(key.addr, data, data_end, l3_offset, is_v4))
		return NOT_DROPPED;
	port = ((__u16)l4[2] << 8) | l4[3];

	if (kind == PROTO_WIREGUARD) {
		__u32 length = (((__u32)l4[4] << 8) | l4[5]);
		__u8 *payload = l4 + 8;

		length = length >= 8 ? length - 8 : 0;
		if (!wireguard_shape_ok(payload, length, data_end)) {
			proto_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		if (payload[0] != 1)
			return NOT_DROPPED;
		if ((config->flags & PROTO_FLAG_PEERS) &&
		    !fw_source_listed(key.addr, FW_SRC_WG_PEER, port)) {
			proto_count(kind, PROTO_REASON_SOURCE);
			return PRESET_PROTOCOL;
		}
		mask_rate_key(&key, is_v4);
		if (proto_over_rate(config, &key, kind, now)) {
			proto_count(kind, PROTO_REASON_RATE);
			return PRESET_PROTOCOL;
		}
		return NOT_DROPPED;
	}

	if (kind == PROTO_DNS || kind == PROTO_DNS_RESOLVER) {
		__u8 *dns = l4 + 8;

		if ((void *)(dns + DNS_HEADER) > data_end) {
			proto_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		/* A response at a server port answers nobody here: reflection. */
		if (dns[2] & 0x80) {
			proto_count(kind, PROTO_REASON_REFLECTION);
			return PRESET_PROTOCOL;
		}
		if (((dns[2] >> 3) & 0xf) || dns[4] || dns[5] != 1 || dns[6] || dns[7]) {
			proto_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		if (kind == PROTO_DNS_RESOLVER &&
		    !fw_source_listed(key.addr, FW_SRC_DNS_CLIENT, port)) {
			proto_count(kind, PROTO_REASON_SOURCE);
			return PRESET_PROTOCOL;
		}
		if ((config->flags & PROTO_FLAG_DROP_ANY) && dns_query_any(dns, data_end)) {
			proto_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		mask_rate_key(&key, is_v4);
		if (proto_over_rate(config, &key, kind, now)) {
			proto_count(kind, PROTO_REASON_RATE);
			return PRESET_PROTOCOL;
		}
		return NOT_DROPPED;
	}

	/* FTP control and SSH: only new connections are metered, and a lasting excess bans. */
	if (!(meta & FW_META_SYN))
		return NOT_DROPPED;
	mask_rate_key(&key, is_v4);
	if (proto_over_rate(config, &key, kind, now)) {
		proto_count(kind, PROTO_REASON_RATE);
		proto_strike(ctx, config, &key, l3_offset, is_v4, kind, now);
		return PRESET_PROTOCOL;
	}
	return NOT_DROPPED;
}

static __always_inline int fw_enforced(const struct xdp_fw_config *config)
{
	return config->state == FW_STATE_ENFORCED && config->mode != FW_MODE_NO_BLOCK;
}

static __always_inline int v6_is_extension(__u8 header)
{
	return header == IPPROTO_HOPOPTS || header == IPPROTO_ROUTING_ ||
	       header == IPPROTO_DSTOPTS_ || header == IPPROTO_FRAGMENT_ ||
	       header == IPPROTO_AH || header == IPPROTO_MH_;
}

/* A reply to a flow this host opened, which TC egress recorded. */
static __always_inline int fw_reply(const struct xdp_fw_config *config, const __u8 *addr,
				    __u8 proto, __u16 sport, __u16 dport, __u64 now)
{
	struct fw_flow_key key = { .remote_port = sport, .local_port = dport, .proto = proto };
	__u64 *seen, ttl = config->flow_ttl_secs ?: 300;

	if (!config->flows_ready) {
		if (dport < config->ephemeral_low || dport > config->ephemeral_high)
			return 0;
		return proto == IPPROTO_TCP || sport == 53 || sport == 123;
	}
	__builtin_memcpy(key.remote, addr, 16);
	seen = bpf_map_lookup_elem(&xdp_fw_flows, &key);
	if (!seen)
		seen = bpf_map_lookup_elem(&xdp_fw_forwards, &key);
	if (!seen)
		return 0;
	return proto == IPPROTO_TCP || now - *seen < ttl * NSEC_PER_SEC;
}

/*
 * The host firewall and the protocol filters behind it. Global like judge_quic; administrators and
 * later fragments, which carry no ports, never get here.
 */
__noinline int judge_ports(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 meta)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u8 *l4 = data + (l4_offset & L4_OFFSET_MASK);
	__u8 proto = meta & 0xff, addr[16];
	struct xdp_fw_config *config;
	__u32 zero = 0, port, cell = 0, kind, *found;
	__u16 sport;
	int is_v4 = !!(meta & FW_META_V4), listed;

	config = bpf_map_lookup_elem(&xdp_fw_config, &zero);
	if (!config || (!fw_enforced(config) && !config->protocols))
		return NOT_DROPPED;

	if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6_) {
		if (!fw_enforced(config) || config->icmp != FW_ICMP_DENY || (void *)(l4 + 1) > data_end)
			return NOT_DROPPED;
		if (!(is_v4 ? l4[0] == ICMP_ECHO : l4[0] == ICMPV6_ECHO_REQUEST))
			return NOT_DROPPED;
		goto refuse;
	}
	if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) {
		/* A chain that ends in an extension header hides a port, maybe one that is closed. */
		if (!fw_enforced(config) || (config->mode != FW_MODE_ALLOW_SELECTED &&
					     (is_v4 || !v6_is_extension(proto))))
			return NOT_DROPPED;
		goto refuse;
	}
	if ((void *)(l4 + 4) > data_end)
		return NOT_DROPPED;
	sport = ((__u16)l4[0] << 8) | l4[1];
	port = ((__u32)l4[2] << 8) | l4[3];
	found = bpf_map_lookup_elem(&xdp_fw_ports, &port);
	if (found)
		cell = *found;

	kind = (cell >> (proto == IPPROTO_TCP ? FW_PORT_TCP_KIND_SHIFT : FW_PORT_UDP_KIND_SHIFT)) &
	       0xff;
	if (kind && kind < PROTO_KINDS) {
		int slot = judge_protocol(ctx, l3_offset, l4_offset,
					  (meta & 0xffff) | (kind << FW_META_KIND_SHIFT));

		/* A filter that only observes leaves the port to the firewall. */
		slot = settle(slot, meta >> FW_META_PROFILE_SHIFT);
		if (slot != NOT_DROPPED)
			return slot;
	}
	if (!fw_enforced(config))
		return NOT_DROPPED;
	if (proto == IPPROTO_UDP)
		cell >>= 1;
	if (cell & FW_PORT_TCP_ALWAYS)
		return NOT_DROPPED;
	if (packet_source(addr, data, data_end, l3_offset, is_v4))
		return NOT_DROPPED;

	listed = (cell & FW_PORT_TCP) ||
		 ((cell & FW_PORT_TCP_SCOPED) && fw_source_listed(addr, proto, (__u16)port));
	if (config->mode == FW_MODE_ALLOW_SELECTED) {
		if (listed)
			return NOT_DROPPED;
		if (!(meta & FW_META_SYN) &&
		    fw_reply(config, addr, proto, sport, (__u16)port, bpf_ktime_get_coarse_ns()))
			return NOT_DROPPED;
	} else if (!listed) {
		return NOT_DROPPED;
	}
	if (fw_source_listed(addr, FW_SRC_ADMIN, 0))
		return NOT_DROPPED;
	return PRESET_FIREWALL;

refuse:
	if (!packet_source(addr, data, data_end, l3_offset, is_v4) &&
	    fw_source_listed(addr, FW_SRC_ADMIN, 0))
		return NOT_DROPPED;
	return PRESET_FIREWALL;
}

/*
 * Whether judge_ports and synproxy_ack have anything to do. They ask again themselves; asked here,
 * a packet they would wave through is spared the call, which costs about 10 ns on CPUs that need
 * return thunks.
 */
static __always_inline int ports_judged(void)
{
	__u32 zero = 0;
	struct xdp_fw_config *config = bpf_map_lookup_elem(&xdp_fw_config, &zero);

	return config && (fw_enforced(config) || config->protocols);
}

static __always_inline int acks_judged(__u64 now)
{
	__u32 zero = 0;
	struct xdp_synproxy_config *config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);

	return config && config->handshake_ready && (config->active || now < config->ack_until_ns);
}

/* Out of the limits, which are the start of the profile: one pointer less for Linux 6.1 to follow. */
static __always_inline struct xdp_source_guard *guard_of(struct xdp_limits *limits, __u32 profile)
{
	__u32 zero = 0;

	if (has_profile(profile))
		return &((struct xdp_profile *)limits)->guard;
	return bpf_map_lookup_elem(&xdp_source_guard, &zero);
}

_Static_assert(offsetof(struct xdp_profile, limits) == 0, "guard_of casts the limits back");

static __always_inline void read_profile(struct parsed *p, __u32 profile)
{
	struct xdp_profile *own;

	if (!has_profile(profile))
		return;
	own = profile_of(profile);
	if (!own)
		return;
	p->profile = profile;
	p->profile_flags = own->flags;
}

/* Gives a source buckets of its own at each target, in bytes that its masked address leaves 0. */
static __always_inline void bucket_for_profile(struct bucket_key *key, __u32 profile, int is_v4)
{
	if (is_v4)
		key->addr[0] = (__u8)(profile & (PROFILE_SLOTS - 1));
	else
		key->addr[15] ^= (__u8)(profile & (PROFILE_SLOTS - 1));
}

/* Everything stateless runs first, so that a dropped packet costs no bucket insert. */
static __always_inline int filter_transport(struct xdp_md *ctx, struct parsed *p, int is_v4,
					    __u64 now, __u32 profile)
{
	__u32 zero = 0;
	struct xdp_limits *limits = limits_of(profile);
	struct xdp_source_guard *guard;
	struct guard_scratch *scratch = NULL;
	enum bucket_kind bucket = BUCKET_NONE;
	__u32 slot = NOT_DROPPED;
	int fragmented = p->fragment != FRAGMENT_NONE;
	__u32 min_l4;

	if (!limits)
		return XDP_PASS;

	/* Each hit is settled where it is found: one that only observes must not hide a later check. */
	if (p->chain_anomaly && preset_for(p->profile, PRESET_L4_ANOMALY)) {
		slot = settle(PRESET_L4_ANOMALY, profile);
		if (slot != NOT_DROPPED)
			goto drop;
	}
	if (fragmented && preset_for(p->profile, PRESET_FRAGMENT) &&
	    (p->fragment == FRAGMENT_ATOMIC || p->tiny_first_fragment || p->overlapping_fragment)) {
		slot = settle(PRESET_FRAGMENT, profile);
		if (slot != NOT_DROPPED)
			goto drop;
	}

	if (p->fragment != FRAGMENT_LATER) {
		min_l4 = p->proto == IPPROTO_TCP ? sizeof(struct tcphdr) :
			 p->proto == IPPROTO_UDP ? sizeof(struct udphdr) : 0;
		if (p->l4_length && p->l4_length < min_l4)
			slot = STAT_MALFORMED;
		else if (p->proto == IPPROTO_TCP || p->proto == IPPROTO_UDP ||
			 p->proto == (is_v4 ? IPPROTO_ICMP : IPPROTO_ICMPV6_)) {
			__u32 judged = judge_headers(ctx, p->l4_offset, p->l4_length,
						     p->proto | (is_v4 ? JUDGE_V4 : 0), profile);

			slot = judged & 0xff;
			bucket = (judged >> JUDGED_BUCKET_SHIFT) & 0xff;
			p->bare_syn = !!(judged & JUDGED_SYN);
		}
	}

	slot = settle(slot, profile);
	if (slot == NOT_DROPPED && !(p->trusted & EXEMPT_FIREWALL) && p->fragment != FRAGMENT_LATER &&
	    ports_judged())
		slot = settle(judge_ports(ctx, p->l3_offset, p->l4_offset,
					  p->proto | (is_v4 ? FW_META_V4 : 0) |
						  (p->bare_syn ? FW_META_SYN : 0) |
						  ((profile & (PROFILE_SLOTS - 1)) << FW_META_PROFILE_SHIFT)),
			      profile);
	if (slot != NOT_DROPPED)
		goto drop;
	if (source_banned(p, limits, is_v4, now))
		return XDP_DROP;

	/* Only a SYN the proxy leaves alone, such as one from a validated source, is metered. */
	if (p->bare_syn && p->proto == IPPROTO_TCP && p->fragment != FRAGMENT_LATER) {
		__u32 shape = (is_v4 ? SYN_V4 : 0) |
			      ((p->profile_flags & PROFILE_SYN_RESET) >> 1);
		int verdict;

		if (fragmented || p->l4_offset - p->l3_offset != (is_v4 ? sizeof(struct iphdr) :
										sizeof(struct ipv6hdr)))
			shape |= SYN_UNANSWERABLE;
		verdict = synproxy_syn(ctx, p->l3_offset, p->l4_offset, shape, now);
		if (verdict != NO_VERDICT)
			return verdict;
	} else if (p->no_transport) {
		int verdict = synproxy_syn(ctx, p->l3_offset, 0,
					   SYN_NO_TRANSPORT |
						   ((p->profile_flags & PROFILE_SYN_RESET) >> 1),
					   now);

		if (verdict != NO_VERDICT)
			return verdict;
	} else if (p->proto == IPPROTO_TCP &&
		   (p->fragment == FRAGMENT_NONE || p->fragment == FRAGMENT_ATOMIC)) {
		int verdict = NO_VERDICT;

		if (p->profile_flags & PROFILE_SYN_RESET) {
			/* No SYN behind extension headers got a cookie, so no such ACK can prove one. */
			if (is_v4 || p->l4_offset - p->l3_offset == sizeof(struct ipv6hdr))
				verdict = synproxy_prove(ctx, p->l3_offset, p->l4_offset, is_v4, now);
			if (verdict == XDP_TX)
				return synproxy_reset(ctx, p->l3_offset, is_v4);
		} else if (acks_judged(now)) {
			verdict = synproxy_ack(ctx, p->l3_offset, p->l4_offset, is_v4, now);
		}
		if (verdict != NO_VERDICT)
			return verdict;
	}

	guard = guard_of(limits, profile);
	if (guard && guard->ban_after && !p->trusted) {
		scratch = bpf_map_lookup_elem(&xdp_guard_scratch, &zero);
		if (scratch)
			scratch->source = p->source;
	}
	mask_source(&p->source, limits, is_v4);
	bucket_for_profile(&p->source, profile, is_v4);
	if ((limits->rate_bytes || (guard && guard->pps)) && preset_for(p->profile, PRESET_BYTE_RATE) &&
	    over_rate(&p->source, limits, guard, p->length, now)) {
		slot = settle(PRESET_BYTE_RATE, profile);
		if (slot != NOT_DROPPED)
			goto over;
	}
	if (fragmented && limits->frag_pps && preset_for(p->profile, PRESET_FRAGMENT) &&
	    over_packet_limit(&xdp_bucket_frag, &p->source, limits->frag_pps, limits->frag_burst,
			      now)) {
		slot = settle(PRESET_FRAGMENT, profile);
		if (slot != NOT_DROPPED)
			goto drop;
	}
	if (bucket == BUCKET_SYN && limits->syn_pps &&
	    over_packet_limit(&xdp_bucket_syn, &p->source, limits->syn_pps, limits->syn_burst,
			      now)) {
		slot = settle(PRESET_SYNFLOOD, profile);
		if (slot != NOT_DROPPED)
			goto over;
	} else if (((bucket == BUCKET_ICMP || bucket == BUCKET_ICMP_ECHO) && limits->icmp_pps &&
		    over_packet_limit(&xdp_bucket_icmp, &p->source, limits->icmp_pps,
				      limits->icmp_burst, now)) ||
		   (bucket == BUCKET_ICMP_ECHO && limits->icmp_echo_total_pps &&
		    !echo_budget_take(limits->icmp_echo_total_pps, now))) {
		slot = settle(PRESET_ICMP, profile);
		if (slot != NOT_DROPPED)
			goto drop;
	} else if ((bucket == BUCKET_QUIC_INITIAL || bucket == BUCKET_QUIC_VN ||
		    bucket == BUCKET_QUIC_CID) &&
		   quic_over_limit(bucket, &p->source, now)) {
		/* Not escalated: a CID bucket is shared by every source of the connection. */
		slot = settle(PRESET_QUIC_ANOMALY, profile);
		if (slot != NOT_DROPPED)
			goto drop;
	}
	count(p->trusted ? STAT_WHITELISTED : STAT_PASSED);
	if (!(p->trusted & EXEMPT_FIREWALL)) {
		struct stage_scratch *stage = stage_scratch();

		if (stage) {
			stage->l3_offset = p->l3_offset;
			stage->l4_offset = p->l4_offset;
			stage->meta = p->proto | (is_v4 ? FW_META_V4 : 0) |
				      (p->fragment == FRAGMENT_LATER || p->no_transport ?
					       FW_META_LATER : 0) |
				      (p->trusted ? FW_META_EXEMPT : 0);
			stage->parsed = 1;
		}
	}
	return XDP_PASS;

over:
	/* Echo requests and fragments never come here: without a handshake their source proves nothing. */
	if (scratch)
		escalate(guard, limits, &p->source, scratch, is_v4, slot, now);
drop:
	count(slot);
	return XDP_DROP;
}

static __noinline int filter_v4(struct xdp_md *ctx, struct iphdr *ip, void *data_end,
				__u32 l3_offset, __u32 profile)
{
	struct cidr_key_v4 key = { .prefixlen = 32 };
	struct parsed p = {};
	__u32 header, total, offset;
	__u16 fragment;
	__u64 now = bpf_ktime_get_coarse_ns();
	int verdict;

	if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
		goto malformed;
	header = (__u32)ip->ihl * 4;
	total = bpf_ntohs(ip->tot_len);
	p.l3 = ip;
	p.l3_offset = l3_offset;
	p.l4_offset = l3_offset + (header & 63);
	p.l4 = (void *)ip + header;
	if (p.l4 > data_end || (total && total < header))
		goto malformed;
	/* A header cut short is refused before any map is read. Fragments keep their own checks. */
	if (total && !(ip->frag_off & bpf_htons(0x3fff)) &&
	    total - header < (ip->protocol == IPPROTO_TCP ? sizeof(struct tcphdr) :
			      ip->protocol == IPPROTO_UDP ? sizeof(struct udphdr) : 0))
		goto malformed;

	read_profile(&p, profile);
	key.addr = ip->saddr;
	if (!cidr_v4_unlisted(key.addr, now)) {
		verdict = cidr_verdict(cidr_lookup(&xdp_cidr_v4_active, &key), &p);
		if (verdict != NO_VERDICT)
			return verdict;
	}

	/* An offload path can leave tot_len at zero, which says nothing about the packet. */
	p.length = total ? total : (__u32)((long)data_end - (long)ip);
	p.l4_length = total ? total - header : 0;
	p.proto = ip->protocol;
	p.source.addr[10] = 0xff;
	p.source.addr[11] = 0xff;
	__builtin_memcpy(&p.source.addr[12], &key.addr, sizeof(key.addr));

	fragment = bpf_ntohs(ip->frag_off);
	offset = fragment & 0x1fff;
	if (offset || (fragment & 0x2000)) {
		p.fragment = offset ? FRAGMENT_LATER : FRAGMENT_FIRST;
		p.tiny_first_fragment = !offset && total && total - header < 16; /* RFC 1858 3.1 */
		p.overlapping_fragment = offset == 1; /* RFC 1858 3.2 */
	}
	return filter_transport(ctx, &p, 1, now, profile);

malformed:
	count(STAT_MALFORMED);
	return XDP_DROP;
}

#define CHAIN_PROTO_SHIFT 16
#define CHAIN_FRAGMENT_SHIFT 24
#define CHAIN_ANOMALY 0x10000000
#define CHAIN_NO_TRANSPORT 0x20000000

/*
 * Stops a hop-by-hop header from hiding the transport header from every filter. Returns where the
 * chain ends, the protocol there and what was wrong on the way, all in one scalar: inlined, every
 * number of headers verified the whole filter behind it again.
 */
__noinline int walk_v6_chain(struct xdp_md *ctx, __u32 l3_offset, __u32 max_ext)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct ipv6hdr *ip = data + (l3_offset & 31);
	__u32 offset = 0, found = 0, fragment = FRAGMENT_NONE;
	__u8 next;

	if (!ctx || (void *)(ip + 1) > data_end)
		return CHAIN_ANOMALY | CHAIN_NO_TRANSPORT;
	next = ip->nexthdr;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < V6_MAX_EXTHDR; i++) {
		__u8 *header = (__u8 *)(ip + 1) + offset;
		__u32 length;

		if (!v6_is_extension(next))
			break;
		if ((max_ext && i >= max_ext) || (void *)(header + 8) > data_end) {
			found |= CHAIN_ANOMALY;
			break;
		}

		if (next == IPPROTO_FRAGMENT_) {
			__u16 field = ((__u16)header[2] << 8) | header[3];
			__u16 fragment_offset = field & 0xfff8;

			if (!fragment_offset && !(field & 1))
				fragment = FRAGMENT_ATOMIC;
			else
				fragment = fragment_offset ? FRAGMENT_LATER : FRAGMENT_FIRST;
			length = 8;
		} else if (next == IPPROTO_ROUTING_ && header[2] == 0 && header[3] > 0) {
			found |= CHAIN_ANOMALY; /* RH0 source routing, RFC 5095 */
			break;
		} else if (next == IPPROTO_AH) {
			length = ((__u32)header[1] + 2) * 4;
		} else {
			length = ((__u32)header[1] + 1) * 8;
		}

		offset += length;
		if (offset >= V6_MAX_CHAIN) {
			/* What follows is out of reach, so the chain ends at this header, unresolved. */
			offset = V6_MAX_CHAIN - 1;
			break;
		}
		next = header[0];
		if (next == IPPROTO_NONE_)
			break;
	}
	if (v6_is_extension(next))
		found |= CHAIN_ANOMALY | CHAIN_NO_TRANSPORT;
	return found | (fragment << CHAIN_FRAGMENT_SHIFT) | ((__u32)next << CHAIN_PROTO_SHIFT) |
	       (offset & (V6_MAX_CHAIN - 1));
}

static __noinline int filter_v6(struct xdp_md *ctx, struct ipv6hdr *ip, void *data_end,
				__u32 l3_offset, __u32 profile)
{
	struct cidr_key_v6 key = { .prefixlen = 128 };
	struct parsed p = {};
	struct xdp_limits *limits;
	__u64 now = bpf_ktime_get_coarse_ns();
	__u32 chain, offset, payload;
	int verdict;

	if ((void *)(ip + 1) > data_end || ip->version != 6) {
		count(STAT_MALFORMED);
		return XDP_DROP;
	}

	read_profile(&p, profile);
	__builtin_memcpy(key.addr, &ip->saddr, sizeof(key.addr));
	if (!cidr_v6_unlisted(key.addr, now)) {
		verdict = cidr_verdict(cidr_lookup(&xdp_cidr_v6_active, &key), &p);
		if (verdict != NO_VERDICT)
			return verdict;
	}

	limits = limits_of(profile);
	if (!limits)
		return XDP_PASS;

	p.l3 = ip;
	p.l3_offset = l3_offset;
	__builtin_memcpy(p.source.addr, key.addr, sizeof(key.addr));
	/* Linux takes a length of zero before a hop-by-hop header and keeps the whole frame. */
	payload = ip->payload_len ? bpf_ntohs(ip->payload_len) : (__u32)((long)data_end - (long)(ip + 1));
	p.length = payload + sizeof(*ip);
	chain = walk_v6_chain(ctx, l3_offset,
			      limits->v6_max_ext > V6_MAX_EXTHDR ? 0 : (__u32)limits->v6_max_ext);
	offset = chain & (V6_MAX_CHAIN - 1);
	p.l4 = (__u8 *)(ip + 1) + offset;
	p.l4_offset = l3_offset + sizeof(*ip) + offset;
	p.proto = (chain >> CHAIN_PROTO_SHIFT) & 0xff;
	p.fragment = (chain >> CHAIN_FRAGMENT_SHIFT) & 3;
	p.chain_anomaly = !!(chain & CHAIN_ANOMALY);
	p.no_transport = !!(chain & CHAIN_NO_TRANSPORT);
	if (payload) {
		if (payload > offset)
			p.l4_length = payload - offset;
		else
			p.chain_anomaly = 1;
	}
	return filter_transport(ctx, &p, 0, now, profile);
}

/* Only the first header of each layer: enough to pick packets for a capture. */
static __always_inline int capture_matches(void *data, void *data_end,
					   const struct xdp_capture_config *config)
{
	struct ethhdr *eth = data;
	__u8 *l4, proto;
	__u16 type;

	if ((void *)(eth + 1) > data_end)
		return 0;
	type = eth->h_proto;
	if (type == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);

		if ((void *)(ip + 1) > data_end)
			return 0;
		proto = ip->protocol;
		l4 = (__u8 *)ip + (((__u32)ip->ihl * 4) & 63);
	} else if (type == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = (void *)(eth + 1);

		if ((void *)(ip + 1) > data_end)
			return 0;
		proto = ip->nexthdr;
		l4 = (__u8 *)(ip + 1);
	} else {
		return !config->proto && !config->port;
	}
	if (config->proto && proto != config->proto)
		return 0;
	if (!config->port)
		return 1;
	if ((proto != IPPROTO_TCP && proto != IPPROTO_UDP) || (void *)(l4 + 4) > data_end)
		return 0;
	return (((__u16)l4[2] << 8) | l4[3]) == config->port;
}

/* Global, so that a node without a capture running pays one array lookup per packet for it. */
__noinline int capture_packet(struct xdp_md *ctx, int verdict)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 zero = 0, one = 1, slot = 0, len, caplen, *last, *seen;
	struct xdp_capture_config *config = bpf_map_lookup_elem(&xdp_capture_config, &zero);
	struct capture_record *record;
	struct synack_budget *budget;
	int dropped = verdict == XDP_DROP;
	__u64 now = bpf_ktime_get_ns();

	if (!config || !config->enabled || (config->until_ns && now >= config->until_ns))
		return 0;
	if ((verdict != XDP_DROP && verdict != XDP_PASS) ||
	    !(config->which & (dropped ? CAPTURE_DROPPED : CAPTURE_PASSED)))
		return 0;
	last = bpf_map_lookup_elem(&xdp_capture_scratch, &zero);
	if (last)
		slot = *last;
	if (config->preset && config->preset != slot)
		return 0;
	if ((config->proto || config->port) && !capture_matches(data, data_end, config))
		return 0;
	if (config->sample_one_in > 1) {
		seen = bpf_map_lookup_elem(&xdp_capture_scratch, &one);
		if (!seen)
			return 0;
		*seen += 1;
		if (*seen % config->sample_one_in)
			return 0;
	}
	if (config->max_pps) {
		budget = bpf_map_lookup_elem(&xdp_capture_budget, &zero);
		if (!budget || !host_budget_take(budget, config->max_pps, config->max_pps, now))
			return 0;
	}

	len = (__u32)(data_end - data);
	if (!len)
		return 0;
	/* 1 to CAPTURE_BYTES in a form 6.1's verifier can bound from below as well. */
	caplen = ((len < CAPTURE_BYTES ? len : CAPTURE_BYTES) - 1) & (CAPTURE_BYTES - 1);
	caplen += 1;
	record = bpf_ringbuf_reserve(&xdp_capture, sizeof(*record), 0);
	if (!record)
		return 0;
	record->ts_ns = now;
	record->len = len;
	record->caplen = caplen;
	record->ifindex = ctx->ingress_ifindex;
	record->slot = (__u16)slot;
	record->dropped = (__u8)dropped;
	record->reserved = 0;
	if (bpf_xdp_load_bytes(ctx, 0, record->data, caplen)) {
		bpf_ringbuf_discard(record, 0);
		return 0;
	}
	bpf_ringbuf_submit(record, 0);
	return 1;
}

static __always_inline int filter_frame(struct xdp_md *ctx, __u32 profile)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *next = eth + 1;
	__u32 l3_offset = sizeof(*eth);
	__u16 proto;

	if (next > data_end) {
		count(STAT_MALFORMED);
		return XDP_DROP;
	}
	proto = eth->h_proto;

	/* Unparsed tags would pass tagged traffic unfiltered. */
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		struct vlan_tag *tag = next;

		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD) &&
		    proto != bpf_htons(ETH_P_QINQ1))
			break;
		if ((void *)(tag + 1) > data_end) {
			count(STAT_MALFORMED);
			return XDP_DROP;
		}
		proto = tag->encapsulated_proto;
		next = tag + 1;
		l3_offset += sizeof(*tag);
	}

	switch (proto) {
	case bpf_htons(ETH_P_8021Q):
	case bpf_htons(ETH_P_8021AD):
	case bpf_htons(ETH_P_QINQ1):
		/* A third tag, behind which nothing would be filtered. */
		count(STAT_MALFORMED);
		return XDP_DROP;
	case bpf_htons(ETH_P_IP):
		return filter_v4(ctx, next, data_end, l3_offset, profile);
	case bpf_htons(ETH_P_IPV6):
		return filter_v6(ctx, next, data_end, l3_offset, profile);
	default:
		count(STAT_NON_IP);
		return XDP_PASS;
	}
}

struct tc_tcp {
	void *l3;
	struct tcphdr *th;
	__u32 l4_offset;
	int is_v4;
};

/* The outer VLAN tag is already in skb->vlan_tci at TC, but a second one stays in the data. */
static __always_inline int tc_parse_tcp(struct __sk_buff *skb, struct tc_tcp *out)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	void *next = eth + 1;
	__u32 offset = sizeof(*eth);
	__u16 proto;

	if (next > data_end)
		return 0;
	proto = eth->h_proto;
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		struct vlan_tag *tag = next;

		if (proto != bpf_htons(ETH_P_8021Q) && proto != bpf_htons(ETH_P_8021AD) &&
		    proto != bpf_htons(ETH_P_QINQ1))
			break;
		if ((void *)(tag + 1) > data_end)
			return 0;
		proto = tag->encapsulated_proto;
		next = tag + 1;
		offset += sizeof(*tag);
	}

	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = next;

		if ((void *)(ip + 1) > data_end || ip->protocol != IPPROTO_TCP || ip->ihl < 5 ||
		    (ip->frag_off & bpf_htons(0x3fff)))
			return 0;
		out->th = (void *)ip + ((__u32)ip->ihl * 4 & 63);
		out->l4_offset = offset + ((__u32)ip->ihl * 4 & 63);
		out->is_v4 = 1;
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = next;

		if ((void *)(ip + 1) > data_end || ip->nexthdr != IPPROTO_TCP)
			return 0;
		out->th = (void *)(ip + 1);
		out->l4_offset = offset + sizeof(*ip);
		out->is_v4 = 0;
	} else {
		return 0;
	}
	out->l3 = next;
	return (void *)(out->th + 1) <= data_end && out->th->doff >= 5;
}

#include "stages.bpf.h"

static __always_inline struct bpf_sock *lookup_tcp(struct __sk_buff *skb, const struct tc_tcp *t)
{
	struct bpf_sock_tuple tuple = {};

	if (t->is_v4) {
		const struct iphdr *ip = t->l3;

		tuple.ipv4.saddr = ip->saddr;
		tuple.ipv4.daddr = ip->daddr;
		tuple.ipv4.sport = t->th->source;
		tuple.ipv4.dport = t->th->dest;
		return bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	}

	const struct ipv6hdr *ip = t->l3;

	__builtin_memcpy(tuple.ipv6.saddr, &ip->saddr, 16);
	__builtin_memcpy(tuple.ipv6.daddr, &ip->daddr, 16);
	tuple.ipv6.sport = t->th->source;
	tuple.ipv6.dport = t->th->dest;
	return bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
}

static __always_inline void cookie_attrs(struct bpf_tcp_req_attrs *attrs,
					 const struct tcp_options *options, __u32 cookie, int is_v4,
					 const struct xdp_synproxy_config *config)
{
	__u32 encoded = options->tsecr & TS_OPT_MASK;

	attrs->mss = mss_value(cookie & 3, is_v4);
	if (!options->ts_ok)
		return;
	attrs->tstamp_ok = 1;
	attrs->rcv_tsval = options->tsval;
	attrs->rcv_tsecr = options->tsecr;
	attrs->sack_ok = !!(encoded & TS_OPT_SACK);
	attrs->ecn_ok = !!(encoded & TS_OPT_ECN);
	if ((encoded & TS_OPT_WSCALE_NONE) != TS_OPT_WSCALE_NONE) {
		attrs->wscale_ok = 1;
		attrs->snd_wscale = encoded & TS_OPT_WSCALE_NONE;
		attrs->rcv_wscale = (__u8)config->rcv_wscale;
	}
}

static __always_inline __u32 xdp_ack_mark(struct __sk_buff *skb)
{
	__u32 *meta = (void *)(long)skb->data_meta;

	if ((void *)(meta + 1) > (void *)(long)skb->data)
		return 0;
	return *meta;
}

/*
 * An ACK that answers one of our cookies finds only the listener, since XDP kept no state. A valid
 * cookie gets the request socket the kernel would have made, after which accept() works as usual.
 */
SEC("tc")
int tc_synproxy_ingress(struct __sk_buff *skb)
{
	struct bpf_tcp_req_attrs attrs = {};
	struct tcp_options options = {};
	struct xdp_synproxy_config *config;
	struct syn_flow flow = {};
	struct bucket_key key;
	struct bpf_sock *skc;
	struct tcp_sock *listener;
	struct tc_tcp t;
	__u32 zero = 0, cookie;
	__u64 now;
	__u32 mark;
	int assigned;

	/* Every ingress packet of the host comes here, so the clock is read only while it matters. */
	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	if (!config || (!config->active && bpf_ktime_get_coarse_ns() >= config->ack_until_ns))
		return TC_ACT_OK;
	mark = xdp_ack_mark(skb);
	if (mark == ACK_META_PASS || mark == ACK_META_SOCKET)
		return TC_ACT_OK;
	if (!bpf_ksym_exists(bpf_sk_assign_tcp_reqsk))
		return TC_ACT_OK;
	if (!tc_parse_tcp(skb, &t))
		return TC_ACT_OK;
	if (!t.th->ack || t.th->syn || t.th->rst || !port_listed(&xdp_synproxy_ports, t.th->dest))
		return TC_ACT_OK;

	skc = lookup_tcp(skb, &t);
	if (!skc)
		return TC_ACT_OK;
	now = bpf_ktime_get_coarse_ns();
	if (skc->state != BPF_TCP_LISTEN ||
	    address_key(&key, t.l3, t.is_v4, 0, (void *)(long)skb->data_end) ||
	    !address_is_local(&key)) {
		bpf_sk_release(skc);
		return TC_ACT_OK;
	}
	listener = bpf_skc_to_tcp_sock(skc);
	if (!listener) {
		bpf_sk_release(skc);
		return TC_ACT_OK;
	}

	void *data_end = (void *)(long)skb->data_end;

	if ((void *)(t.th + 1) > data_end) {
		bpf_sk_release(skc);
		return TC_ACT_OK;
	}
	cookie = bpf_ntohl(t.th->ack_seq) - 1;
	if (flow_addresses(&flow, t.l3, t.is_v4, data_end)) {
		bpf_sk_release(skc);
		return TC_ACT_OK;
	}
	flow.sport = t.th->source;
	flow.dport = t.th->dest;
	flow.isn = bpf_ntohl(t.th->seq) - 1;
	tc_tcp_options(skb, t.l4_offset, &options);
	data_end = (void *)(long)skb->data_end;
	if ((void *)(t.th + 1) > data_end) {
		bpf_sk_release(skc);
		return TC_ACT_OK;
	}

	if (!cookie_valid(&flow, cookie, now)) {
		bpf_sk_release(skc);
		/* A validated source may be completing one of the kernel's own cookies. */
		if (!address_key(&key, t.l3, t.is_v4, 1, (void *)(long)skb->data_end) &&
		    source_validated(&key, now))
			return TC_ACT_OK;
		synproxy_count(SYNPROXY_STAT_COOKIE_BAD);
		count(PRESET_SYNPROXY);
		return TC_ACT_SHOT;
	}

	cookie_attrs(&attrs, &options, cookie, t.is_v4, config);
	assigned = bpf_sk_assign_tcp_reqsk(skb, (struct sock *)listener, &attrs, sizeof(attrs));
	bpf_sk_release(skc);
	if (assigned) {
		/* The kernel answers with a reset, which fails faster than a silent drop. */
		synproxy_count(SYNPROXY_STAT_ASSIGN_FAILED);
		return TC_ACT_OK;
	}
	synproxy_count(SYNPROXY_STAT_COOKIE_OK);

	mark_validated(t.l3, t.is_v4, (void *)(long)skb->data_end, config, now);
	return TC_ACT_OK;
}

#define FW_FLOW_REFRESH_NS NSEC_PER_SEC

/*
 * Records a flow the host opens from a port the firewall keeps closed, so that allow_selected lets
 * its replies in. Flows from open ports, such as every web response, are left out: they need no
 * entry, and writing one per packet would cost the busiest path a map update.
 */
static __noinline void fw_record(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;
	struct ethhdr *eth = data;
	struct fw_flow_key key = {};
	struct xdp_fw_config *config;
	__u32 zero = 0, port, *cell, open_bits;
	__u8 *l4, *dest_port;
	__u64 now, *seen;
	__u16 proto;

	config = bpf_map_lookup_elem(&xdp_fw_config, &zero);
	if (!config || config->mode != FW_MODE_ALLOW_SELECTED || (void *)(eth + 1) > data_end)
		return;
	proto = eth->h_proto;
	if (proto == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = (void *)(eth + 1);

		if ((void *)(ip + 1) > data_end || ip->ihl < 5 || (ip->frag_off & bpf_htons(0x1fff)))
			return;
		key.proto = ip->protocol;
		key.remote[10] = key.remote[11] = 0xff;
		__builtin_memcpy(&key.remote[12], &ip->daddr, 4);
		l4 = (__u8 *)ip + (((__u32)ip->ihl * 4) & 63);
	} else if (proto == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = (void *)(eth + 1);

		if ((void *)(ip + 1) > data_end)
			return;
		key.proto = ip->nexthdr;
		__builtin_memcpy(key.remote, &ip->daddr, 16);
		l4 = (__u8 *)(ip + 1);
	} else {
		return;
	}
	if ((key.proto != IPPROTO_TCP && key.proto != IPPROTO_UDP) || (void *)(l4 + 4) > data_end)
		return;
	dest_port = l4 + 2;
	port = ((__u32)l4[0] << 8) | l4[1];
	cell = bpf_map_lookup_elem(&xdp_fw_ports, &port);
	open_bits = key.proto == IPPROTO_TCP ? FW_PORT_TCP | FW_PORT_TCP_ALWAYS :
					    FW_PORT_UDP | FW_PORT_UDP_ALWAYS;
	if (cell && (*cell & open_bits))
		return;
	key.local_port = (__u16)port;
	key.remote_port = ((__u16)dest_port[0] << 8) | dest_port[1];
	now = bpf_ktime_get_coarse_ns();
	if (skb->ingress_ifindex) {
		seen = bpf_map_lookup_elem(&xdp_fw_forwards, &key);
		if (!seen || now - *seen >= FW_FLOW_REFRESH_NS)
			bpf_map_update_elem(&xdp_fw_forwards, &key, &now, BPF_ANY);
		return;
	}
	seen = bpf_map_lookup_elem(&xdp_fw_flows, &key);
	if (seen && now - *seen < FW_FLOW_REFRESH_NS)
		return;
	bpf_map_update_elem(&xdp_fw_flows, &key, &now, BPF_ANY);
}

/* Meters the kernel's own SYN-ACKs, which XDP never sees: in mode off, budget_only and auto idle. */
SEC("tc")
int tc_synproxy_egress(struct __sk_buff *skb)
{
	fw_record(skb);
	tcp_record(skb);
	struct xdp_synproxy_config *config;
	struct bucket_key key;
	struct tc_tcp t;
	__u32 zero = 0;
	__u64 now;

	config = bpf_map_lookup_elem(&xdp_synproxy_config, &zero);
	if (!config || !config->synack_max_pps)
		return TC_ACT_OK;
	if (!tc_parse_tcp(skb, &t))
		return TC_ACT_OK;
	if (!t.th->syn || !t.th->ack || !port_listed(&xdp_synproxy_ports, t.th->source))
		return TC_ACT_OK;
	now = bpf_ktime_get_coarse_ns();
	if (address_key(&key, t.l3, t.is_v4, 0, (void *)(long)skb->data_end))
		return TC_ACT_OK;
	/* While XDP answers, it has already held these SYNs to the cap. */
	if (source_validated(&key, now) &&
	    ((config->active && config->handshake_ready) || validated_within_cap(config, &key, now)))
		return TC_ACT_OK;
	if (budget_take(config, now))
		return TC_ACT_OK;
	synproxy_count(SYNPROXY_STAT_EGRESS_DROP);
	count(PRESET_SYNPROXY);
	return TC_ACT_SHOT;
}
