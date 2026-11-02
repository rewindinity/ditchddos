#include <linux/bpf.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "ditchddos_maps.h"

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

#define PMTU_MIN_V4 552
#define PMTU_MIN_V6 1280

#define V6_MAX_EXTHDR 4
#define V6_MAX_CHAIN 512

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
enum bucket_kind { BUCKET_NONE, BUCKET_SYN, BUCKET_ICMP };

struct parsed {
	void *l4;
	struct bucket_key source;
	__u32 length;
	__u32 l4_length; /* 0 when the header does not say */
	__u8 proto;
	__u8 fragment;
	__u8 tiny_first_fragment;
	__u8 overlapping_fragment;
	__u8 chain_anomaly;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BAN_MAX_ENTRIES);
	__type(key, __u32);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_banlist_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, BAN_MAX_ENTRIES);
	__type(key, struct in6_addr);
	__type(value, struct ban_entry);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_banlist_v6 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, CIDR_V4_MAX_ENTRIES);
	__type(key, struct cidr_key_v4);
	__type(value, struct cidr_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_v4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, CIDR_V6_MAX_ENTRIES);
	__type(key, struct cidr_key_v6);
	__type(value, struct cidr_rule);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_cidr_v6 SEC(".maps");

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

BUCKET_MAP(xdp_bucket_bytes, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_syn, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_icmp, BUCKET_MAX_ENTRIES);
BUCKET_MAP(xdp_bucket_frag, FRAGMENT_BUCKET_MAX_ENTRIES);

static __always_inline void count(__u32 slot)
{
	__u64 *counter = bpf_map_lookup_elem(&xdp_stats, &slot);

	if (counter)
		(*counter)++;
}

static __always_inline int preset_on(__u32 id)
{
	__u32 *enabled = bpf_map_lookup_elem(&xdp_presets_config, &id);

	return enabled && *enabled;
}

static __always_inline int cidr_verdict(const struct cidr_rule *rule)
{
	if (!rule)
		return NO_VERDICT;
	if (rule->action == CIDR_ACTION_PASS) {
		count(STAT_WHITELISTED);
		return XDP_PASS;
	}
	if (rule->action != CIDR_ACTION_DROP || !preset_on(rule->preset_id))
		return NO_VERDICT;
	count(rule->preset_id);
	return XDP_DROP;
}

static __always_inline int banned(struct ban_entry *ban)
{
	if (!ban)
		return 0;
	if (ban->expires_at_ns && bpf_ktime_get_ns() >= ban->expires_at_ns)
		return 0;
	if (ban->preset_id != PRESET_MANUAL && !preset_on(ban->preset_id))
		return 0;
	__sync_fetch_and_add(&ban->dropped_packets, 1);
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

static __always_inline int over_limit(void *map, const struct bucket_key *key, __u64 per_second,
				      __u64 burst, __u64 cost)
{
	__u64 now = bpf_ktime_get_ns();
	struct bucket *bucket = bpf_map_lookup_elem(map, key);
	__u64 added;

	if (!bucket) {
		struct bucket fresh = { .tokens = burst > cost ? burst - cost : 0,
					.last_refill_ns = now };

		bpf_map_update_elem(map, key, &fresh, BPF_ANY);
		return 0;
	}

	added = refill(now - bucket->last_refill_ns, per_second);
	if (added) {
		bucket->tokens = bucket->tokens + added > burst ? burst : bucket->tokens + added;
		bucket->last_refill_ns = now;
	}
	if (bucket->tokens < cost)
		return 1;
	bucket->tokens -= cost;
	return 0;
}

static __always_inline int over_packet_limit(void *map, const struct bucket_key *key, __u64 pps,
					     __u64 burst)
{
	return over_limit(map, key, pps * MILLI_TOKENS, burst * MILLI_TOKENS, MILLI_TOKENS);
}

/* One allocation is the unit an attacker pays for: per-address IPv6 buckets are free to rotate. */
static __always_inline void mask_source(struct bucket_key *key, const struct xdp_limits *limits,
					int is_v4)
{
	__u64 prefix = is_v4 ? limits->v4_prefix + 96 : limits->v6_prefix;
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

	__builtin_memcpy(&high, key->addr, sizeof(high));
	__builtin_memcpy(&low, key->addr + 8, sizeof(low));
	high &= __builtin_bswap64(high_mask);
	low &= __builtin_bswap64(low_mask);
	__builtin_memcpy(key->addr, &high, sizeof(high));
	__builtin_memcpy(key->addr + 8, &low, sizeof(low));
}

/*
 * Past the handshake a segment can start with any bytes, and dropping one stalls its connection
 * because the retransmission matches again, so a packet is only judged once four bytes agree with a
 * ClientHello. A hello legally spans segments and records, so its length is bounded by the protocol
 * and never by this packet.
 */
static __always_inline int tls_anomaly(const struct tcphdr *th, const struct parsed *p,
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

static __always_inline __u32 judge_tcp(const struct parsed *p, void *data_end,
				       const struct xdp_limits *limits, enum bucket_kind *bucket)
{
	const struct tcphdr *th = p->l4;

	if ((void *)(th + 1) > data_end)
		return preset_on(PRESET_L4_ANOMALY) ? PRESET_L4_ANOMALY : NOT_DROPPED;
	if (preset_on(PRESET_L4_ANOMALY) && (th->doff < 5 || tcp_flags_anomaly(th)))
		return PRESET_L4_ANOMALY;

	if (th->syn && preset_on(PRESET_SYNFLOOD)) {
		/* Nothing here opens connections from a port it listens on, so this answers a spoof. */
		if (th->ack) {
			if (limits->amp_ephemeral && bpf_ntohs(th->dest) < limits->amp_ephemeral)
				return PRESET_SYNFLOOD;
		} else {
			*bucket = BUCKET_SYN;
		}
	}

	if (bpf_ntohs(th->dest) == HTTPS_PORT && th->doff >= 5 && preset_on(PRESET_TLS_ANOMALY) &&
	    tls_anomaly(th, p, data_end))
		return PRESET_TLS_ANOMALY;
	return NOT_DROPPED;
}

static __always_inline __u32 judge_udp(const struct parsed *p, void *data_end,
				       const struct xdp_limits *limits)
{
	const struct udphdr *uh = p->l4;

	if ((void *)(uh + 1) > data_end)
		return preset_on(PRESET_L4_ANOMALY) ? PRESET_L4_ANOMALY : NOT_DROPPED;
	if (preset_on(PRESET_L4_ANOMALY) && bpf_ntohs(uh->len) < sizeof(*uh))
		return PRESET_L4_ANOMALY;

	if (preset_on(PRESET_ANTI_AMP) && amp_anomaly(uh, limits->amp_ephemeral))
		return PRESET_ANTI_AMP;
	if (bpf_ntohs(uh->dest) == HTTPS_PORT && preset_on(PRESET_QUIC_ANOMALY) &&
	    quic_anomaly(uh, data_end))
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

static __always_inline __u32 judge_icmp(const struct parsed *p, void *data_end,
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
	return NOT_DROPPED;
}

/* Everything stateless runs first, so that a dropped packet costs no bucket insert. */
static __always_inline int filter_transport(struct parsed *p, void *data_end, int is_v4)
{
	__u32 zero = 0;
	struct xdp_limits *limits = bpf_map_lookup_elem(&xdp_limits, &zero);
	enum bucket_kind bucket = BUCKET_NONE;
	__u32 slot = NOT_DROPPED;
	int fragmented = p->fragment != FRAGMENT_NONE;
	__u32 min_l4;

	if (!limits)
		return XDP_PASS;

	if (p->chain_anomaly && preset_on(PRESET_L4_ANOMALY))
		slot = PRESET_L4_ANOMALY;
	else if (fragmented && preset_on(PRESET_FRAGMENT) &&
		 (p->fragment == FRAGMENT_ATOMIC || p->tiny_first_fragment ||
		  p->overlapping_fragment))
		slot = PRESET_FRAGMENT;

	if (slot == NOT_DROPPED && p->fragment != FRAGMENT_LATER) {
		min_l4 = p->proto == IPPROTO_TCP ? sizeof(struct tcphdr) :
			 p->proto == IPPROTO_UDP ? sizeof(struct udphdr) : 0;
		if (p->l4_length && p->l4_length < min_l4)
			slot = STAT_MALFORMED;
		else if (p->proto == IPPROTO_TCP)
			slot = judge_tcp(p, data_end, limits, &bucket);
		else if (p->proto == IPPROTO_UDP)
			slot = judge_udp(p, data_end, limits);
		else if ((p->proto == IPPROTO_ICMP && is_v4) ||
			 (p->proto == IPPROTO_ICMPV6_ && !is_v4)) {
			if (preset_on(PRESET_ICMP))
				slot = judge_icmp(p, data_end, limits, is_v4, &bucket);
		}
	}

	if (slot != NOT_DROPPED)
		goto drop;

	mask_source(&p->source, limits, is_v4);
	if (limits->rate_bytes && preset_on(PRESET_BYTE_RATE) &&
	    over_limit(&xdp_bucket_bytes, &p->source, limits->rate_bytes, limits->rate_burst,
		       p->length)) {
		slot = PRESET_BYTE_RATE;
	} else if (fragmented && limits->frag_pps && preset_on(PRESET_FRAGMENT) &&
		   over_packet_limit(&xdp_bucket_frag, &p->source, limits->frag_pps,
				     limits->frag_burst)) {
		slot = PRESET_FRAGMENT;
	} else if (bucket == BUCKET_SYN && limits->syn_pps &&
		   over_packet_limit(&xdp_bucket_syn, &p->source, limits->syn_pps,
				     limits->syn_burst)) {
		slot = PRESET_SYNFLOOD;
	} else if (bucket == BUCKET_ICMP && limits->icmp_pps &&
		   over_packet_limit(&xdp_bucket_icmp, &p->source, limits->icmp_pps,
				     limits->icmp_burst)) {
		slot = PRESET_ICMP;
	}

	if (slot != NOT_DROPPED)
		goto drop;
	count(STAT_PASSED);
	return XDP_PASS;

drop:
	count(slot);
	return XDP_DROP;
}

static __always_inline int filter_v4(struct iphdr *ip, void *data_end)
{
	struct cidr_key_v4 key = { .prefixlen = 32 };
	struct parsed p = {};
	__u32 header, total, offset;
	__u16 fragment;
	int verdict;

	if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5)
		goto malformed;
	header = (__u32)ip->ihl * 4;
	total = bpf_ntohs(ip->tot_len);
	p.l4 = (void *)ip + header;
	if (p.l4 > data_end || (total && total < header))
		goto malformed;

	key.addr = ip->saddr;
	verdict = cidr_verdict(bpf_map_lookup_elem(&xdp_cidr_v4, &key));
	if (verdict != NO_VERDICT)
		return verdict;
	if (banned(bpf_map_lookup_elem(&xdp_banlist_v4, &key.addr)))
		return XDP_DROP;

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
	return filter_transport(&p, data_end, 1);

malformed:
	count(STAT_MALFORMED);
	return XDP_DROP;
}

static __always_inline int v6_is_extension(__u8 header)
{
	return header == IPPROTO_HOPOPTS || header == IPPROTO_ROUTING_ ||
	       header == IPPROTO_DSTOPTS_ || header == IPPROTO_FRAGMENT_ ||
	       header == IPPROTO_AH || header == IPPROTO_MH_;
}

/*
 * Stops a hop-by-hop header from hiding the transport header from every filter. The loop must stay
 * rolled and the offset masked: unrolled, each iteration multiplies the states that re-verify the
 * whole L4 tree, which ran past the verifier's budget on some kernels.
 */
static __always_inline void walk_v6_chain(struct ipv6hdr *ip, void *data_end, __u64 max_ext,
					  struct parsed *p)
{
	__u8 next = ip->nexthdr;
	__u32 offset = 0;

#pragma clang loop unroll(disable)
	for (int i = 0; i < V6_MAX_EXTHDR; i++) {
		__u8 *header = (__u8 *)(ip + 1) + offset;
		__u32 length;

		if (!v6_is_extension(next))
			break;
		if ((max_ext && (__u64)i >= max_ext) || (void *)(header + 8) > data_end) {
			p->chain_anomaly = 1;
			break;
		}

		if (next == IPPROTO_FRAGMENT_) {
			__u16 field = ((__u16)header[2] << 8) | header[3];
			__u16 fragment_offset = field & 0xfff8;

			if (!fragment_offset && !(field & 1))
				p->fragment = FRAGMENT_ATOMIC;
			else
				p->fragment = fragment_offset ? FRAGMENT_LATER : FRAGMENT_FIRST;
			length = 8;
		} else if (next == IPPROTO_ROUTING_ && header[2] == 0 && header[3] > 0) {
			p->chain_anomaly = 1; /* RH0 source routing, RFC 5095 */
			break;
		} else if (next == IPPROTO_AH) {
			length = ((__u32)header[1] + 2) * 4;
		} else {
			length = ((__u32)header[1] + 1) * 8;
		}

		next = header[0];
		offset += length;
		if (offset >= V6_MAX_CHAIN) {
			p->chain_anomaly = 1;
			offset = V6_MAX_CHAIN - 1;
			break;
		}
		if (next == IPPROTO_NONE_)
			break;
	}

	offset &= V6_MAX_CHAIN - 1;
	if (v6_is_extension(next))
		p->chain_anomaly = 1;

	p->l4 = (__u8 *)(ip + 1) + offset;
	p->proto = next;
	if (ip->payload_len) {
		__u32 payload = bpf_ntohs(ip->payload_len);

		if (payload > offset)
			p->l4_length = payload - offset;
		else
			p->chain_anomaly = 1;
	}
}

static __always_inline int filter_v6(struct ipv6hdr *ip, void *data_end)
{
	struct cidr_key_v6 key = { .prefixlen = 128 };
	struct parsed p = {};
	__u32 zero = 0;
	struct xdp_limits *limits;
	int verdict;

	if ((void *)(ip + 1) > data_end || ip->version != 6) {
		count(STAT_MALFORMED);
		return XDP_DROP;
	}

	__builtin_memcpy(key.addr, &ip->saddr, sizeof(key.addr));
	verdict = cidr_verdict(bpf_map_lookup_elem(&xdp_cidr_v6, &key));
	if (verdict != NO_VERDICT)
		return verdict;
	if (banned(bpf_map_lookup_elem(&xdp_banlist_v6, key.addr)))
		return XDP_DROP;

	limits = bpf_map_lookup_elem(&xdp_limits, &zero);
	if (!limits)
		return XDP_PASS;

	__builtin_memcpy(p.source.addr, key.addr, sizeof(key.addr));
	p.length = (__u32)bpf_ntohs(ip->payload_len) + sizeof(*ip);
	walk_v6_chain(ip, data_end, limits->v6_max_ext, &p);
	return filter_transport(&p, data_end, 0);
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *next = eth + 1;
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
	}

	switch (proto) {
	case bpf_htons(ETH_P_IP):
		return filter_v4(next, data_end);
	case bpf_htons(ETH_P_IPV6):
		return filter_v6(next, data_end);
	default:
		count(STAT_NON_IP);
		return XDP_PASS;
	}
}
