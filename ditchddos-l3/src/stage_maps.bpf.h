/* Maps and helpers of the programs xdp_filter tail-calls. Included by ditchddos_kern.bpf.c alone. */

#define PINNED_ARRAY(name, kind, entries, value_type)     \
	struct {                                          \
		__uint(type, kind);                       \
		__uint(max_entries, entries);             \
		__type(key, __u32);                       \
		__type(value, value_type);                \
		__uint(pinning, LIBBPF_PIN_BY_NAME);      \
	} name SEC(".maps")

PINNED_ARRAY(xdp_stage_config, BPF_MAP_TYPE_ARRAY, 1, struct xdp_stage_config);
PINNED_ARRAY(xdp_observed, BPF_MAP_TYPE_PERCPU_ARRAY, PRESET_SLOTS, __u64);
PINNED_ARRAY(xdp_profiles, BPF_MAP_TYPE_ARRAY, PROFILE_SLOTS, struct xdp_profile);
PINNED_ARRAY(xdp_target_stats, BPF_MAP_TYPE_PERCPU_ARRAY, PROFILE_SLOTS, struct xdp_target_stats);
PINNED_ARRAY(xdp_service_config, BPF_MAP_TYPE_ARRAY, SERVICE_KINDS, struct xdp_service_config);
PINNED_ARRAY(xdp_service_stats, BPF_MAP_TYPE_PERCPU_ARRAY, SERVICE_STAT_SLOTS, __u64);
PINNED_ARRAY(xdp_service_budget, BPF_MAP_TYPE_ARRAY, SERVICE_KINDS, struct synack_budget);
PINNED_ARRAY(xdp_unknown_budget, BPF_MAP_TYPE_ARRAY, 1, struct synack_budget);
PINNED_ARRAY(xdp_signatures, BPF_MAP_TYPE_ARRAY, SIGNATURE_SLOTS, struct xdp_signature);
PINNED_ARRAY(xdp_signature_stats, BPF_MAP_TYPE_PERCPU_ARRAY, SIGNATURE_SLOTS, __u64);
PINNED_ARRAY(xdp_sample_budget, BPF_MAP_TYPE_ARRAY, 1, struct synack_budget);

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, SAMPLE_RING_BYTES);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_samples SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, TARGET_MAX_ENTRIES);
	__type(key, struct target_key);
	__type(value, struct target_entry);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_targets SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, TARGET_LIST_MAX_ENTRIES);
	__type(key, struct target_list_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_target_lists SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, LOCAL_ADDR_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, __u8);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_local_addrs SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, TCP_FLOW_MAX_ENTRIES);
	__type(key, struct tcp_flow_key);
	__type(value, __u64);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_tcp_flows SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, TCP_HALF_MAX_ENTRIES);
	__type(key, struct tcp_flow_key);
	__type(value, struct tcp_half);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_tcp_half SEC(".maps");

/* Connections to a Minecraft port whose handshake has not come yet, and the byte it starts at. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, TCP_HALF_MAX_ENTRIES);
	__type(key, struct tcp_flow_key);
	__type(value, __u32);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_service_pending SEC(".maps");

/* Per CPU, so that a flood spread over every core adds up without contention. */
struct {
	__uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
	__uint(max_entries, DST_MAX_ENTRIES);
	__type(key, struct bucket_key);
	__type(value, struct dst_traffic);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} xdp_destinations SEC(".maps");

/* New entries of xdp_destinations that one CPU counts exactly in a second, and the share after. */
#define DST_NEW_PER_SEC 128
#define DST_SAMPLE 64

struct dst_newcomers {
	__u64 since_ns;
	__u64 count;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dst_newcomers);
} xdp_dst_newcomers SEC(".maps");

/* What the first program found out about a packet, for the ones after it. */
struct stage_scratch {
	__u32 profile;
	__u32 l3_offset;
	__u32 l4_offset;
	__u32 meta; /* the protocol and FW_META_* bits */
	__u32 parsed;
	struct target_list_key list_key;
	struct tcp_flow_key flow;
	struct quic_cid_key cid;
	__u64 words[SIGNATURE_WORDS];
};

PINNED_ARRAY(xdp_stage_scratch, BPF_MAP_TYPE_PERCPU_ARRAY, 1, struct stage_scratch);

static __always_inline struct xdp_stage_config *stage_config(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&xdp_stage_config, &zero);
}

static __always_inline struct stage_scratch *stage_scratch(void)
{
	__u32 zero = 0;

	return bpf_map_lookup_elem(&xdp_stage_scratch, &zero);
}

/*
 * The filter carries a profile as its id with this bit, 0 for the host, and asks for it with a
 * comparison of size: Linux 6.1 decides an equality only for constants, and would otherwise verify
 * the host's half of every branch once more for a target.
 */
#define PROFILE_SET PROFILE_SLOTS

static __always_inline int has_profile(__u32 profile)
{
	return profile >= PROFILE_SET;
}

static __always_inline struct xdp_profile *profile_of(__u32 profile)
{
	__u32 id = profile & (PROFILE_SLOTS - 1);

	return id ? bpf_map_lookup_elem(&xdp_profiles, &id) : NULL;
}

static __always_inline void observed(__u32 slot)
{
	__u64 *counter = bpf_map_lookup_elem(&xdp_observed, &slot);

	if (counter)
		(*counter)++;
}

/*
 * Turns the counter a filter would drop under into NOT_DROPPED when that preset, or the whole
 * profile, only observes. Global, so that its callers go on with one state whatever it returned.
 */
__noinline int settle_drop(__u32 slot, __u32 profile)
{
	struct xdp_profile *own;
	__u32 *cell;

	if (slot == NOT_DROPPED || slot == STAT_MALFORMED)
		return slot;
	cell = bpf_map_lookup_elem(&xdp_presets_config, &slot);
	own = profile_of(profile);
	/* These have no other place that asks whether they are on. */
	if (slot >= PRESET_TCP_STATE && (!cell || *cell == PRESET_OFF))
		return NOT_DROPPED;
	if (!(own && (own->flags & PROFILE_OBSERVE)) && (!cell || *cell != PRESET_OBSERVE))
		return slot;
	observed(slot);
	return NOT_DROPPED;
}

/* Answers the two common cases itself: a call costs about 10 ns on CPUs that need return thunks. */
static __always_inline __u32 settle(__u32 slot, __u32 profile)
{
	__u32 *cell;

	if (slot == NOT_DROPPED || slot == STAT_MALFORMED)
		return slot;
	/* Not has_profile: xdp_services passes the bare id. */
	if (!(profile & (PROFILE_SLOTS - 1))) {
		cell = bpf_map_lookup_elem(&xdp_presets_config, &slot);
		if (cell && *cell == PRESET_ON)
			return slot;
	}
	return settle_drop(slot, profile);
}

/* preset_on for a packet to a target, whose profile may decide the preset itself. */
__noinline int profile_preset(__u32 id, __u32 profile)
{
	struct xdp_profile *own = profile_of(profile);

	if (own && ((own->preset_override >> (id & 31)) & 1))
		return (own->preset_value >> (id & 31)) & 1;
	return preset_on(id);
}

/* Until the address list is complete, everything counts as local, as before there was one. */
static __always_inline int address_is_local(const struct bucket_key *address)
{
	struct xdp_stage_config *config = stage_config();

	if (!config || !(config->flags & STAGE_FLAG_LOCAL_ADDRS))
		return 1;
	return bpf_map_lookup_elem(&xdp_local_addrs, address) != NULL;
}
