#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

#include "ditchddos_maps.h"

char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define NO_VERDICT (-1)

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

static __always_inline int filter_v4(struct iphdr *ip, void *data_end)
{
	struct cidr_key_v4 key = { .prefixlen = 32 };
	int verdict;

	if ((void *)(ip + 1) > data_end || ip->version != 4 || ip->ihl < 5) {
		count(STAT_MALFORMED);
		return XDP_DROP;
	}

	key.addr = ip->saddr;
	verdict = cidr_verdict(bpf_map_lookup_elem(&xdp_cidr_v4, &key));
	if (verdict != NO_VERDICT)
		return verdict;

	if (banned(bpf_map_lookup_elem(&xdp_banlist_v4, &key.addr)))
		return XDP_DROP;

	count(STAT_PASSED);
	return XDP_PASS;
}

static __always_inline int filter_v6(struct ipv6hdr *ip, void *data_end)
{
	struct cidr_key_v6 key = { .prefixlen = 128 };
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

	count(STAT_PASSED);
	return XDP_PASS;
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;

	if ((void *)(eth + 1) > data_end) {
		count(STAT_MALFORMED);
		return XDP_DROP;
	}

	switch (eth->h_proto) {
	case bpf_htons(ETH_P_IP):
		return filter_v4((void *)(eth + 1), data_end);
	case bpf_htons(ETH_P_IPV6):
		return filter_v6((void *)(eth + 1), data_end);
	default:
		count(STAT_NON_IP);
		return XDP_PASS;
	}
}
