#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ditchddos_maps.h"

#define TEST_PIN_DIR "/sys/fs/bpf/ditchddos_test"
#define XDP_ABORTED_RESULT 0
#define XDP_DROP_RESULT 1
#define XDP_PASS_RESULT 2

static int program, ban4, ban6, cidr4, cidr6, config, stats;
static int failures, checks;

#define CHECK(condition)                                                                   \
	do {                                                                               \
		checks++;                                                                  \
		if (!(condition)) {                                                        \
			failures++;                                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #condition); \
		}                                                                          \
	} while (0)

static int map_fd(struct bpf_object *object, const char *name)
{
	struct bpf_map *map = bpf_object__find_map_by_name(object, name);

	if (!map) {
		fprintf(stderr, "missing map %s\n", name);
		exit(1);
	}
	return bpf_map__fd(map);
}

static __u32 v4(const char *text)
{
	__u32 addr;

	if (inet_pton(AF_INET, text, &addr) != 1)
		abort();
	return addr;
}

static struct in6_addr v6(const char *text)
{
	struct in6_addr addr;

	if (inet_pton(AF_INET6, text, &addr) != 1)
		abort();
	return addr;
}

static int run(void *frame, __u32 size)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = frame, .data_size_in = size, .repeat = 1);

	if (bpf_prog_test_run_opts(program, &opts)) {
		perror("bpf_prog_test_run_opts");
		exit(1);
	}
	return (int)opts.retval;
}

static int packet_v4(__u32 source)
{
	struct {
		struct ethhdr eth;
		struct iphdr ip;
		__u8 payload[32];
	} __attribute__((packed)) frame;

	memset(&frame, 0, sizeof(frame));
	frame.eth.h_proto = htons(ETH_P_IP);
	frame.ip.version = 4;
	frame.ip.ihl = 5;
	frame.ip.ttl = 64;
	frame.ip.protocol = 17;
	frame.ip.tot_len = htons(sizeof(frame.ip) + sizeof(frame.payload));
	frame.ip.saddr = source;
	frame.ip.daddr = v4("198.51.100.1");
	return run(&frame, sizeof(frame));
}

static int packet_v6(struct in6_addr source)
{
	struct {
		struct ethhdr eth;
		struct ipv6hdr ip;
		__u8 payload[32];
	} __attribute__((packed)) frame;

	memset(&frame, 0, sizeof(frame));
	frame.eth.h_proto = htons(ETH_P_IPV6);
	frame.ip.version = 6;
	frame.ip.nexthdr = 17;
	frame.ip.hop_limit = 64;
	frame.ip.payload_len = htons(sizeof(frame.payload));
	frame.ip.saddr = source;
	frame.ip.daddr = v6("2001:db8:ffff::1");
	return run(&frame, sizeof(frame));
}

static void set_preset(__u32 id, __u32 enabled)
{
	if (bpf_map_update_elem(config, &id, &enabled, BPF_ANY))
		abort();
}

static __u64 monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (__u64)now.tv_sec * 1000000000ULL + (__u64)now.tv_nsec;
}

static __u64 stat_total(__u32 slot)
{
	int cpus = libbpf_num_possible_cpus();
	__u64 values[cpus], total = 0;

	if (bpf_map_lookup_elem(stats, &slot, values))
		abort();
	for (int cpu = 0; cpu < cpus; cpu++)
		total += values[cpu];
	return total;
}

static void put_cidr4(const char *addr, __u32 prefixlen, __u8 action, __u8 preset)
{
	struct cidr_key_v4 key = { .prefixlen = prefixlen, .addr = v4(addr) };
	struct cidr_rule rule = { .action = action, .preset_id = preset, .set_id = 7 };

	if (bpf_map_update_elem(cidr4, &key, &rule, BPF_ANY))
		abort();
}

static void del_cidr4(const char *addr, __u32 prefixlen)
{
	struct cidr_key_v4 key = { .prefixlen = prefixlen, .addr = v4(addr) };

	if (bpf_map_delete_elem(cidr4, &key))
		abort();
}

static void put_cidr6(const char *addr, __u32 prefixlen, __u8 action, __u8 preset)
{
	struct cidr_key_v6 key = { .prefixlen = prefixlen };
	struct in6_addr parsed = v6(addr);
	struct cidr_rule rule = { .action = action, .preset_id = preset, .set_id = 8 };

	memcpy(key.addr, &parsed, sizeof(parsed));
	if (bpf_map_update_elem(cidr6, &key, &rule, BPF_ANY))
		abort();
}

static void put_ban4(__u32 addr, __u64 expires_at_ns, __u8 preset)
{
	struct ban_entry ban = { .expires_at_ns = expires_at_ns, .preset_id = preset };

	if (bpf_map_update_elem(ban4, &addr, &ban, BPF_ANY))
		abort();
}

static void put_ban6(struct in6_addr addr, __u64 expires_at_ns, __u8 preset)
{
	struct ban_entry ban = { .expires_at_ns = expires_at_ns, .preset_id = preset };

	if (bpf_map_update_elem(ban6, &addr, &ban, BPF_ANY))
		abort();
}

static void test_clean_traffic_passes(void)
{
	__u64 before = stat_total(STAT_PASSED);

	CHECK(packet_v4(v4("192.0.2.200")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8::200")) == XDP_PASS_RESULT);
	CHECK(stat_total(STAT_PASSED) == before + 2);
}

static void test_malformed_frames_drop(void)
{
	__u8 frame[34];
	__u64 before = stat_total(STAT_MALFORMED);
	struct ethhdr *eth = (struct ethhdr *)frame;
	struct iphdr *ip = (struct iphdr *)(frame + sizeof(*eth));

	memset(frame, 0, sizeof(frame));
	eth->h_proto = htons(ETH_P_IP);
	CHECK(run(frame, 20) == XDP_DROP_RESULT);

	ip->version = 4;
	ip->ihl = 4;
	CHECK(run(frame, sizeof(frame)) == XDP_DROP_RESULT);

	ip->version = 6;
	ip->ihl = 5;
	CHECK(run(frame, sizeof(frame)) == XDP_DROP_RESULT);

	eth->h_proto = htons(ETH_P_IPV6);
	CHECK(run(frame, sizeof(frame)) == XDP_DROP_RESULT);

	CHECK(stat_total(STAT_MALFORMED) == before + 4);
}

static void test_non_ip_passes(void)
{
	__u8 frame[60];
	__u64 before = stat_total(STAT_NON_IP);

	memset(frame, 0, sizeof(frame));
	((struct ethhdr *)frame)->h_proto = htons(ETH_P_ARP);
	CHECK(run(frame, sizeof(frame)) == XDP_PASS_RESULT);
	CHECK(stat_total(STAT_NON_IP) == before + 1);
}

static void test_bans_count_their_own_drops(void)
{
	__u32 addr = v4("192.0.2.1");
	struct in6_addr addr6 = v6("2001:db8::1");
	struct ban_entry ban;
	__u64 before = stat_total(PRESET_DITCHDDOS);

	put_ban4(addr, monotonic_ns() + 60000000000ULL, PRESET_DITCHDDOS);
	put_ban6(addr6, 0, PRESET_DITCHDDOS);

	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	CHECK(packet_v6(addr6) == XDP_DROP_RESULT);

	CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban) && ban.dropped_packets == 2);
	CHECK(!bpf_map_lookup_elem(ban6, &addr6, &ban) && ban.dropped_packets == 1);
	CHECK(stat_total(PRESET_DITCHDDOS) == before + 3);
}

static void test_expired_bans_stop_dropping(void)
{
	__u32 addr = v4("192.0.2.2");
	struct in6_addr addr6 = v6("2001:db8::2");
	struct ban_entry ban;

	put_ban4(addr, monotonic_ns() - 1, PRESET_RATELIMIT);
	put_ban6(addr6, monotonic_ns() - 1, PRESET_RATELIMIT);

	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
	CHECK(packet_v6(addr6) == XDP_PASS_RESULT);
	CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban) && ban.dropped_packets == 0);
}

static void test_a_short_ban_expires_while_it_is_being_enforced(void)
{
	__u32 addr = v4("192.0.2.9");
	struct timespec wait = { .tv_nsec = 300000000 };

	put_ban4(addr, monotonic_ns() + 200000000ULL, PRESET_RATELIMIT);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	nanosleep(&wait, NULL);
	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
}

static void test_permanent_bans_never_expire(void)
{
	__u32 addr = v4("192.0.2.3");

	put_ban4(addr, 0, PRESET_RATELIMIT);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
}

static void test_disabling_a_preset_stops_only_that_preset(void)
{
	__u32 ddos = v4("192.0.2.4"), rate = v4("192.0.2.5"), manual = v4("192.0.2.6");
	struct ban_entry ban;

	put_ban4(ddos, 0, PRESET_DITCHDDOS);
	put_ban4(rate, 0, PRESET_RATELIMIT);
	put_ban4(manual, 0, PRESET_MANUAL);

	set_preset(PRESET_DITCHDDOS, 0);
	CHECK(packet_v4(ddos) == XDP_PASS_RESULT);
	CHECK(packet_v4(rate) == XDP_DROP_RESULT);
	CHECK(!bpf_map_lookup_elem(ban4, &ddos, &ban) && ban.dropped_packets == 0);

	set_preset(PRESET_RATELIMIT, 0);
	CHECK(packet_v4(rate) == XDP_PASS_RESULT);
	CHECK(packet_v4(manual) == XDP_DROP_RESULT);

	set_preset(PRESET_DITCHDDOS, 1);
	set_preset(PRESET_RATELIMIT, 1);
	CHECK(packet_v4(ddos) == XDP_DROP_RESULT);
}

static void test_an_unknown_ban_preset_drops_nothing(void)
{
	__u32 addr = v4("192.0.2.7"), wild = v4("192.0.2.8");

	put_ban4(addr, 0, PRESET_NONE);
	put_ban4(wild, 0, 200);
	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
	CHECK(packet_v4(wild) == XDP_PASS_RESULT);
}

static void test_cidr_presets_gate_their_prefixes(void)
{
	__u64 geo = stat_total(PRESET_GEOBLOCK), bad = stat_total(PRESET_MALICIOUS);

	put_cidr4("203.0.113.0", 24, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr6("2001:db8:1::", 48, CIDR_ACTION_DROP, PRESET_MALICIOUS);

	set_preset(PRESET_GEOBLOCK, 0);
	set_preset(PRESET_MALICIOUS, 0);
	CHECK(packet_v4(v4("203.0.113.5")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:1::5")) == XDP_PASS_RESULT);

	set_preset(PRESET_GEOBLOCK, 1);
	set_preset(PRESET_MALICIOUS, 1);
	CHECK(packet_v4(v4("203.0.113.5")) == XDP_DROP_RESULT);
	CHECK(packet_v4(v4("203.0.114.5")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:1::5")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:2::5")) == XDP_PASS_RESULT);

	CHECK(stat_total(PRESET_GEOBLOCK) == geo + 1);
	CHECK(stat_total(PRESET_MALICIOUS) == bad + 1);
}

static void test_a_longer_whitelist_prefix_beats_a_block(void)
{
	__u64 before = stat_total(STAT_WHITELISTED);

	put_cidr4("100.64.0.0", 10, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr4("100.64.5.0", 24, CIDR_ACTION_PASS, PRESET_NONE);

	CHECK(packet_v4(v4("100.64.5.9")) == XDP_PASS_RESULT);
	CHECK(packet_v4(v4("100.64.6.9")) == XDP_DROP_RESULT);
	CHECK(stat_total(STAT_WHITELISTED) == before + 1);
}

static void test_the_whitelist_is_checked_before_the_banlist(void)
{
	__u32 addr = v4("198.18.0.1");
	struct ban_entry ban;

	put_ban4(addr, 0, PRESET_MANUAL);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);

	put_cidr4("198.18.0.0", 16, CIDR_ACTION_PASS, PRESET_NONE);
	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
	CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban) && ban.dropped_packets == 1);

	del_cidr4("198.18.0.0", 16);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
}

static void test_a_cidr_block_ignores_the_banlist_counter(void)
{
	__u32 addr = v4("198.19.0.1");
	struct ban_entry ban;

	put_ban4(addr, 0, PRESET_DITCHDDOS);
	put_cidr4("198.19.0.0", 16, CIDR_ACTION_DROP, PRESET_MALICIOUS);

	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban) && ban.dropped_packets == 0);
}

int main(int argc, char **argv)
{
	struct bpf_object *object;

	if (argc != 2) {
		fprintf(stderr, "usage: %s ditchddos_kern.o\n", argv[0]);
		return 2;
	}

	if (mkdir(TEST_PIN_DIR, 0700) && errno != EEXIST) {
		perror(TEST_PIN_DIR);
		return 1;
	}
	LIBBPF_OPTS(bpf_object_open_opts, opts, .pin_root_path = TEST_PIN_DIR);
	object = bpf_object__open_file(argv[1], &opts);
	if (!object || bpf_object__load(object)) {
		fprintf(stderr, "cannot load %s\n", argv[1]);
		return 1;
	}

	program = bpf_program__fd(bpf_object__find_program_by_name(object, "xdp_filter"));
	ban4 = map_fd(object, "xdp_banlist_v4");
	ban6 = map_fd(object, "xdp_banlist_v6");
	cidr4 = map_fd(object, "xdp_cidr_v4");
	cidr6 = map_fd(object, "xdp_cidr_v6");
	config = map_fd(object, "xdp_presets_config");
	stats = map_fd(object, "xdp_stats");

	set_preset(PRESET_DITCHDDOS, 1);
	set_preset(PRESET_RATELIMIT, 1);
	set_preset(PRESET_GEOBLOCK, 1);
	set_preset(PRESET_MALICIOUS, 1);

	test_clean_traffic_passes();
	test_malformed_frames_drop();
	test_non_ip_passes();
	test_bans_count_their_own_drops();
	test_expired_bans_stop_dropping();
	test_a_short_ban_expires_while_it_is_being_enforced();
	test_permanent_bans_never_expire();
	test_disabling_a_preset_stops_only_that_preset();
	test_an_unknown_ban_preset_drops_nothing();
	test_cidr_presets_gate_their_prefixes();
	test_a_longer_whitelist_prefix_beats_a_block();
	test_the_whitelist_is_checked_before_the_banlist();
	test_a_cidr_block_ignores_the_banlist_counter();

	bpf_object__unpin_maps(object, NULL);
	bpf_object__close(object);
	rmdir(TEST_PIN_DIR);

	printf("datapath: %d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
