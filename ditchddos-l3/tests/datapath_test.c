#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ditchddos_maps.h"
#include "ditchddos_siphash.h"

/* Expiries are read on the coarse clock, which trails the precise one by up to a tick. */
#define CLOCK_TICK_NS 50000000ULL
#define TEST_PIN_DIR "/sys/fs/bpf/ditchddos_test"
#define XDP_DROP_RESULT 1
#define XDP_PASS_RESULT 2
#define XDP_TX_RESULT 3
#define TC_OK_RESULT 0
#define TC_SHOT_RESULT 2

static int program, ban4, ban6, cidr4, cidr6, config, stats, amp_ports;
static int tc_ingress, tc_egress, synproxy_map, synproxy_keys, synproxy_ports, synproxy_stats;
static int syn_validated, syn_validated_v6, synack_budget, quic_map, quic_keys, icmp_budget;
static int auto4, auto6, bucket_synproxy;
#define AUTOBAN_TEST_ENTRIES 256
static int hint_state, bucket_syn, bucket_bytes, bucket_quic_cid, guard_map, strikes;
static int cidr4_alt, cidr6_alt, cidr4_active, cidr6_active;
static __u64 *hint_words, *hint_words6;
static int failures, checks;

#define CHECK(condition)                                                                   \
	do {                                                                               \
		checks++;                                                                  \
		if (!(condition)) {                                                        \
			failures++;                                                        \
			fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #condition); \
			report_counters();                                                 \
		}                                                                          \
	} while (0)

static void report_counters(void);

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

#define FRAME_MAX 2048
#define CLIENT_PORT 40000
#define SERVICE_PORT 9000
#define NSEC_PER_SEC 1000000000ULL
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10
#define TCP_URG 0x20
#define NEXT_HOPOPTS 0
#define NEXT_ROUTING 43
#define NEXT_FRAGMENT 44
#define NEXT_DSTOPTS 60
#define NEXT_ICMPV6 58
#define NO_FRAGMENT 0x4000
#define IP_MF 0x2000

struct frame {
	__u8 bytes[FRAME_MAX];
	__u32 size;
};

static void frame_ether(struct frame *f, __u16 proto)
{
	struct ethhdr eth = { .h_proto = htons(proto) };

	memset(f->bytes, 0, sizeof(f->bytes));
	memcpy(f->bytes, &eth, sizeof(eth));
	f->size = sizeof(eth);
}

static void frame_put(struct frame *f, const void *data, __u32 size)
{
	if (f->size + size > FRAME_MAX)
		abort();
	memcpy(f->bytes + f->size, data, size);
	f->size += size;
}

static void frame_v4(struct frame *f, __u32 source, __u8 proto, const void *l4, __u32 size,
		     __u16 fragment)
{
	struct iphdr ip = { .version = 4, .ihl = 5, .ttl = 64, .protocol = proto };

	ip.tot_len = htons((__u16)(sizeof(ip) + size));
	ip.saddr = source;
	ip.daddr = v4("198.51.100.1");
	ip.frag_off = htons(fragment);
	frame_put(f, &ip, sizeof(ip));
	frame_put(f, l4, size);
}

static void frame_v6(struct frame *f, struct in6_addr source, __u8 next, const void *extensions,
		     __u32 extension_size, const void *l4, __u32 size)
{
	struct ipv6hdr ip = { .version = 6, .nexthdr = next, .hop_limit = 64 };

	ip.payload_len = htons((__u16)(extension_size + size));
	ip.saddr = source;
	ip.daddr = v6("2001:db8:ffff::1");
	frame_put(f, &ip, sizeof(ip));
	frame_put(f, extensions, extension_size);
	frame_put(f, l4, size);
}

static __u32 l4_udp(__u8 *out, __u16 source, __u16 dest, const void *payload, __u32 size)
{
	struct udphdr udp = { .source = htons(source), .dest = htons(dest) };

	udp.len = htons((__u16)(sizeof(udp) + size));
	memcpy(out, &udp, sizeof(udp));
	if (size)
		memcpy(out + sizeof(udp), payload, size);
	return sizeof(udp) + size;
}

static __u32 l4_tcp(__u8 *out, __u16 dest, __u8 flags, const void *payload, __u32 size)
{
	struct tcphdr tcp = { .source = htons(CLIENT_PORT), .dest = htons(dest), .doff = 5 };

	((__u8 *)&tcp)[13] = flags;
	memcpy(out, &tcp, sizeof(tcp));
	if (size)
		memcpy(out + sizeof(tcp), payload, size);
	return sizeof(tcp) + size;
}

static int send_v4(__u32 source, __u8 proto, const void *l4, __u32 size, __u16 fragment)
{
	struct frame f;

	frame_ether(&f, ETH_P_IP);
	frame_v4(&f, source, proto, l4, size, fragment);
	return run(f.bytes, f.size);
}

static int send_v6(struct in6_addr source, __u8 next, const void *l4, __u32 size)
{
	struct frame f;

	frame_ether(&f, ETH_P_IPV6);
	frame_v6(&f, source, next, NULL, 0, l4, size);
	return run(f.bytes, f.size);
}

static int packet_v4(__u32 source)
{
	__u8 l4[64];
	__u32 size = l4_udp(l4, CLIENT_PORT, SERVICE_PORT, "payload", 7);

	return send_v4(source, 17, l4, size, NO_FRAGMENT);
}

static int packet_v6(struct in6_addr source)
{
	__u8 l4[64];
	__u32 size = l4_udp(l4, CLIENT_PORT, SERVICE_PORT, "payload", 7);

	return send_v6(source, 17, l4, size);
}

static int udp_v4(__u32 source, __u16 sport, __u16 dport, const void *payload, __u32 size)
{
	__u8 l4[FRAME_MAX - 64];

	return send_v4(source, 17, l4, l4_udp(l4, sport, dport, payload, size), NO_FRAGMENT);
}

static int tcp_v4(__u32 source, __u16 dport, __u8 flags, const void *payload, __u32 size)
{
	__u8 l4[FRAME_MAX - 64];

	return send_v4(source, 6, l4, l4_tcp(l4, dport, flags, payload, size), NO_FRAGMENT);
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

static void put_cidr4_set(const char *addr, __u32 prefixlen, __u8 action, __u8 preset,
			  __u16 set_id)
{
	struct cidr_key_v4 key = { .prefixlen = prefixlen, .addr = v4(addr) };
	struct cidr_rule rule = { .action = action, .preset_id = preset, .set_id = set_id };

	if (bpf_map_update_elem(cidr4, &key, &rule, BPF_ANY))
		abort();
}

static void put_cidr4(const char *addr, __u32 prefixlen, __u8 action, __u8 preset)
{
	put_cidr4_set(addr, prefixlen, action, preset, 7);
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

static struct xdp_limits limits;
static int limits_map;

static void push_limits(void)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(limits_map, &zero, &limits, BPF_ANY))
		abort();
}

static void reset_limits(void)
{
	memset(&limits, 0, sizeof(limits));
	limits.amp_ephemeral = 32768;
	limits.v4_prefix = 32;
	limits.v6_prefix = 64;
	push_limits();
}

static __u32 tls_hello(__u8 *out, __u8 record_major, __u8 record_minor, __u16 record_length,
		       __u8 hello_major, __u8 hello_minor, __u32 size)
{
	memset(out, 0, size);
	out[0] = 0x16;
	out[1] = record_major;
	out[2] = record_minor;
	out[3] = (__u8)(record_length >> 8);
	out[4] = (__u8)record_length;
	out[5] = 0x01;
	out[6] = 0;
	out[7] = (__u8)((record_length - 4) >> 8);
	out[8] = (__u8)(record_length - 4);
	out[9] = hello_major;
	out[10] = hello_minor;
	return size;
}

static void list_port(__u32 port, __u8 listed)
{
	if (bpf_map_update_elem(synproxy_ports, &port, &listed, BPF_ANY))
		abort();
}

/* Which drop counters moved since the last check, so that a failure says what dropped. */
static void report_counters(void)
{
	static __u64 seen[PRESET_SLOTS];

	for (__u32 slot = 0; slot < PRESET_SLOTS; slot++) {
		__u64 total = stat_total(slot);

		if (total != seen[slot])
			fprintf(stderr, "     counter %u: %llu -> %llu\n", slot,
				(unsigned long long)seen[slot], (unsigned long long)total);
		seen[slot] = total;
	}
}

static void test_a_real_hello_passes(void)
{
	__u32 src = v4("192.0.2.40");
	__u8 hello[512];
	__u32 size = tls_hello(hello, 3, 1, 508, 3, 3, sizeof(hello));

	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_PASS_RESULT);
	tls_hello(hello, 3, 3, 508, 3, 3, sizeof(hello));
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_PASS_RESULT);
}

static void test_a_post_quantum_hello_spanning_segments_passes(void)
{
	__u32 src = v4("192.0.2.41");
	__u8 hello[1400];
	__u32 size = tls_hello(hello, 3, 1, 1750, 3, 3, sizeof(hello));

	CHECK(tcp_v4(src, 443, TCP_ACK, hello, size) == XDP_PASS_RESULT);
}

static void test_a_hello_with_impossible_fields_drops(void)
{
	__u32 src = v4("192.0.2.42");
	__u8 hello[512];
	__u32 size = sizeof(hello);
	__u64 before = stat_total(PRESET_TLS_ANOMALY);

	tls_hello(hello, 3, 4, 508, 3, 3, size);
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_DROP_RESULT);
	tls_hello(hello, 3, 0, 508, 3, 3, size);
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_DROP_RESULT);
	tls_hello(hello, 2, 1, 508, 3, 3, size);
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_DROP_RESULT);
	tls_hello(hello, 3, 1, 16385, 3, 3, size);
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_TLS_ANOMALY) == before + 4);

	tls_hello(hello, 3, 4, 508, 3, 3, size);
	CHECK(tcp_v4(src, 8443, TCP_PSH | TCP_ACK, hello, size) == XDP_PASS_RESULT);
	list_port(8443, 1);
	CHECK(tcp_v4(src, 8443, TCP_PSH | TCP_ACK, hello, size) == XDP_DROP_RESULT);
	list_port(8443, 0);
	set_preset(PRESET_TLS_ANOMALY, 0);
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, hello, size) == XDP_PASS_RESULT);
	set_preset(PRESET_TLS_ANOMALY, 1);
}

static void test_ciphertext_resembling_a_hello_is_never_judged(void)
{
	__u32 src = v4("192.0.2.43");
	__u8 segment[1400];

	memset(segment, 0xa5, sizeof(segment));
	segment[0] = 0x16;
	segment[5] = 0x01;
	CHECK(tcp_v4(src, 443, TCP_ACK, segment, sizeof(segment)) == XDP_PASS_RESULT);

	/* A TLS 1.2 Finished: valid record header, encrypted body, far shorter than any hello. */
	memset(segment, 0x5a, sizeof(segment));
	segment[0] = 0x16;
	segment[1] = 3;
	segment[2] = 3;
	segment[3] = 0;
	segment[4] = 40;
	segment[5] = 0x01;
	segment[6] = 0;
	segment[9] = 3;
	CHECK(tcp_v4(src, 443, TCP_PSH | TCP_ACK, segment, 45) == XDP_PASS_RESULT);
}

static __u32 quic_long_header(__u8 *out, __u8 first, __u32 version, __u8 dcid_length, __u32 size)
{
	memset(out, 0, size);
	out[0] = first;
	out[1] = (__u8)(version >> 24);
	out[2] = (__u8)(version >> 16);
	out[3] = (__u8)(version >> 8);
	out[4] = (__u8)version;
	out[5] = dcid_length;
	return size;
}

static void test_quic_initials_must_be_padded(void)
{
	__u32 src = v4("192.0.2.44");
	__u8 q[1200];
	__u64 before = stat_total(PRESET_QUIC_ANOMALY);

	quic_long_header(q, 0xc0, 1, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1199) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 200) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 9443, q, 200) == XDP_PASS_RESULT);
	list_port(9443, 1);
	CHECK(udp_v4(src, CLIENT_PORT, 9443, q, 200) == XDP_DROP_RESULT);
	list_port(9443, 0);

	quic_long_header(q, 0xd0, 0x6b3343cf, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 200) == XDP_DROP_RESULT);

	quic_long_header(q, 0xc0, 1, 21, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_QUIC_ANOMALY) == before + 5);

	quic_long_header(q, 0xc0, 1, 8, sizeof(q));
	set_preset(PRESET_QUIC_ANOMALY, 0);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 200) == XDP_PASS_RESULT);
	set_preset(PRESET_QUIC_ANOMALY, 1);
}

static void test_legitimate_quic_is_left_alone(void)
{
	__u32 src = v4("192.0.2.45");
	__u8 q[1200];

	quic_long_header(q, 0x80, 1, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* grease_quic_bit */
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 200) == XDP_DROP_RESULT); /* and no way around */
	quic_long_header(q, 0xc0, 1, 4, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* CID after a Retry */
	quic_long_header(q, 0xe0, 1, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* Handshake */
	quic_long_header(q, 0xc0, 0, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* Version Negotiation */
	quic_long_header(q, 0xc0, 0xfaceb002, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* unknown version */
	quic_long_header(q, 0x40, 1, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* short header */
}

static void test_reflected_floods_drop_but_replies_pass(void)
{
	__u32 src = v4("192.0.2.46");
	__u64 before = stat_total(PRESET_ANTI_AMP);

	for (size_t i = 0; i < 6; i++) {
		static const __u16 ports[] = { 53, 123, 1900, 11211, 389, 161 };
		__u8 on = 1;
		__u32 port = ports[i];

		if (bpf_map_update_elem(amp_ports, &port, &on, BPF_ANY))
			abort();
		CHECK(udp_v4(src, ports[i], 443, "x", 1) == XDP_DROP_RESULT);
		CHECK(udp_v4(src, ports[i], 40000, "x", 1) == XDP_PASS_RESULT);
	}
	CHECK(stat_total(PRESET_ANTI_AMP) == before + 6);
	CHECK(udp_v4(src, 5000, 443, "x", 1) == XDP_PASS_RESULT);

	set_preset(PRESET_ANTI_AMP, 0);
	CHECK(udp_v4(src, 53, 443, "x", 1) == XDP_PASS_RESULT);
	set_preset(PRESET_ANTI_AMP, 1);
}

static void test_strict_anti_amp_trusts_only_whitelisted_servers(void)
{
	__u32 resolver = v4("192.0.2.47"), stranger = v4("192.0.2.48");

	limits.amp_ephemeral = 0;
	push_limits();
	put_cidr4("192.0.2.47", 32, CIDR_ACTION_PASS, PRESET_NONE);

	CHECK(udp_v4(stranger, 53, 40000, "x", 1) == XDP_DROP_RESULT);
	CHECK(udp_v4(resolver, 53, 40000, "x", 1) == XDP_PASS_RESULT);

	del_cidr4("192.0.2.47", 32);
	reset_limits();
}

static void test_impossible_tcp_flags_drop(void)
{
	static const __u8 bad[] = { 0,
				    TCP_FIN | TCP_PSH | TCP_URG,
				    TCP_SYN | TCP_FIN,
				    TCP_SYN | TCP_RST,
				    TCP_FIN | TCP_RST,
				    TCP_FIN,
				    TCP_PSH,
				    TCP_URG };
	static const __u8 good[] = { TCP_SYN,		TCP_ACK,	 TCP_RST,
				     TCP_RST | TCP_ACK, TCP_FIN | TCP_ACK, TCP_PSH | TCP_ACK };
	__u32 src = v4("192.0.2.49");
	__u8 l4[64];

	for (size_t i = 0; i < sizeof(bad); i++)
		CHECK(tcp_v4(src, 80, bad[i], NULL, 0) == XDP_DROP_RESULT);
	for (size_t i = 0; i < sizeof(good); i++)
		CHECK(tcp_v4(src, 80, good[i], NULL, 0) == XDP_PASS_RESULT);

	l4_tcp(l4, 80, TCP_ACK, NULL, 0);
	((struct tcphdr *)l4)->doff = 4;
	CHECK(send_v4(src, 6, l4, 20, NO_FRAGMENT) == XDP_DROP_RESULT);

	set_preset(PRESET_L4_ANOMALY, 0);
	CHECK(tcp_v4(src, 80, 0, NULL, 0) == XDP_PASS_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);
}

static void test_a_transport_header_must_fit_its_ip_length(void)
{
	__u32 src = v4("192.0.2.50");
	__u8 frame_bytes[60];
	struct ethhdr *eth = (struct ethhdr *)frame_bytes;
	struct iphdr *ip = (struct iphdr *)(eth + 1);
	__u64 before = stat_total(STAT_MALFORMED);

	memset(frame_bytes, 0, sizeof(frame_bytes));
	eth->h_proto = htons(ETH_P_IP);
	ip->version = 4;
	ip->ihl = 5;
	ip->protocol = 6;
	ip->tot_len = htons(30);
	ip->saddr = src;
	CHECK(run(frame_bytes, sizeof(frame_bytes)) == XDP_DROP_RESULT);
	ip->protocol = 17;
	ip->tot_len = htons(24);
	CHECK(run(frame_bytes, sizeof(frame_bytes)) == XDP_DROP_RESULT);
	CHECK(stat_total(STAT_MALFORMED) == before + 2);

	/* Refused before the lists are read, so not even a whitelisted source gets it through. */
	put_cidr4("192.0.2.50", 32, CIDR_ACTION_PASS, PRESET_NONE);
	CHECK(run(frame_bytes, sizeof(frame_bytes)) == XDP_DROP_RESULT);
	CHECK(stat_total(STAT_MALFORMED) == before + 3);
	del_cidr4("192.0.2.50", 32);
}

static void test_syn_bucket_meters_bare_syns_per_source(void)
{
	__u32 src = v4("192.0.2.51"), other = v4("192.0.2.52");

	limits.syn_pps = 1;
	limits.syn_burst = 3;
	push_limits();

	for (int i = 0; i < 3; i++)
		CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	CHECK(tcp_v4(src, 443, TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(other, 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);

	set_preset(PRESET_SYNFLOOD, 0);
	CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	set_preset(PRESET_SYNFLOOD, 1);
	reset_limits();
}

static void test_a_bucket_refills_with_time(void)
{
	__u32 src = v4("192.0.2.53");
	struct timespec wait = { .tv_nsec = 150000000 };

	limits.syn_pps = 10;
	limits.syn_burst = 1;
	push_limits();

	CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	nanosleep(&wait, NULL);
	CHECK(tcp_v4(src, 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	reset_limits();
}

struct flood {
	struct frame frame;
	__u32 repeat;
};

static void *flood_thread(void *arg)
{
	struct flood *flood = arg;
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = flood->frame.bytes,
		    .data_size_in = flood->frame.size, .repeat = flood->repeat);

	if (bpf_prog_test_run_opts(program, &opts))
		abort();
	return NULL;
}

/*
 * One source spread over every receive queue. A CPU that read the bucket's clock just before
 * another advanced it used to see a minute pass and refill the whole burst.
 */
static void test_a_bucket_keeps_its_rate_when_cpus_race(void)
{
	enum { THREADS = 4, PPS = 1000, BURST = 50 };
	struct flood flood = { .repeat = 400000 };
	pthread_t threads[THREADS];
	__u8 l4[64];
	__u32 size = l4_tcp(l4, 443, TCP_SYN, NULL, 0);
	__u64 passed, started, allowed;

	limits.syn_pps = PPS;
	limits.syn_burst = BURST;
	push_limits();
	set_preset(PRESET_BYTE_RATE, 0);
	frame_ether(&flood.frame, ETH_P_IP);
	frame_v4(&flood.frame, v4("192.0.2.57"), IPPROTO_TCP, l4, size, NO_FRAGMENT);

	passed = stat_total(STAT_PASSED);
	started = monotonic_ns();
	for (int i = 0; i < THREADS; i++)
		if (pthread_create(&threads[i], NULL, flood_thread, &flood))
			abort();
	for (int i = 0; i < THREADS; i++)
		pthread_join(threads[i], NULL);
	allowed = BURST + (monotonic_ns() - started) * PPS / 1000000000ULL + THREADS;
	passed = stat_total(STAT_PASSED) - passed;

	CHECK(passed >= BURST);
	CHECK(passed <= allowed);
	if (passed > allowed)
		fprintf(stderr, "passed %llu of at most %llu\n", (unsigned long long)passed,
			(unsigned long long)allowed);
	set_preset(PRESET_BYTE_RATE, 1);
	reset_limits();
}

static void test_reflected_syn_acks_drop(void)
{
	__u32 src = v4("192.0.2.54");

	CHECK(tcp_v4(src, 443, TCP_SYN | TCP_ACK, NULL, 0) == XDP_DROP_RESULT);
	CHECK(tcp_v4(src, 40000, TCP_SYN | TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
}

static void test_byte_rate_charges_by_size(void)
{
	__u32 big = v4("192.0.2.55"), small = v4("192.0.2.56");
	__u8 payload[1000];

	memset(payload, 0, sizeof(payload));
	limits.rate_bytes = 1;
	limits.rate_burst = 3000;
	push_limits();

	CHECK(udp_v4(big, CLIENT_PORT, SERVICE_PORT, payload, 1000) == XDP_PASS_RESULT);
	CHECK(udp_v4(big, CLIENT_PORT, SERVICE_PORT, payload, 1000) == XDP_PASS_RESULT);
	CHECK(udp_v4(big, CLIENT_PORT, SERVICE_PORT, payload, 1000) == XDP_DROP_RESULT);
	for (int i = 0; i < 80; i++)
		CHECK(udp_v4(small, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);

	set_preset(PRESET_BYTE_RATE, 0);
	CHECK(udp_v4(big, CLIENT_PORT, SERVICE_PORT, payload, 1000) == XDP_PASS_RESULT);
	set_preset(PRESET_BYTE_RATE, 1);
	reset_limits();
}

static void test_buckets_key_on_the_configured_prefix(void)
{
	limits.syn_pps = 1;
	limits.syn_burst = 1;
	limits.v4_prefix = 24;
	push_limits();

	CHECK(tcp_v4(v4("203.0.0.1"), 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(v4("203.0.0.2"), 443, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	CHECK(tcp_v4(v4("203.0.1.2"), 443, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);

	__u8 l4[64];
	__u32 size = l4_tcp(l4, 443, TCP_SYN, NULL, 0);

	CHECK(send_v6(v6("2001:db8:7:1::a"), 6, l4, size) == XDP_PASS_RESULT);
	CHECK(send_v6(v6("2001:db8:7:1::b"), 6, l4, size) == XDP_DROP_RESULT);
	CHECK(send_v6(v6("2001:db8:7:2::b"), 6, l4, size) == XDP_PASS_RESULT);
	reset_limits();
}

static struct xdp_source_guard guard;

static void push_guard(void)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(guard_map, &zero, &guard, BPF_ANY))
		abort();
}

static void reset_guard(void)
{
	memset(&guard, 0, sizeof(guard));
	push_guard();
}

static void test_the_packet_rate_meters_every_protocol(void)
{
	__u32 src = v4("192.0.2.60"), other = v4("192.0.2.61");
	__u64 dropped = stat_total(PRESET_BYTE_RATE);

	guard.pps = 1;
	guard.pps_burst = 3;
	push_guard();

	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);
	CHECK(tcp_v4(src, 443, TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
	CHECK(packet_v4(src) == XDP_PASS_RESULT);
	CHECK(tcp_v4(src, 443, TCP_ACK, NULL, 0) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_BYTE_RATE) == dropped + 2);
	CHECK(udp_v4(other, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);

	set_preset(PRESET_BYTE_RATE, 0);
	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);
	set_preset(PRESET_BYTE_RATE, 1);
	reset_guard();
}

static void test_a_source_that_keeps_flooding_is_banned(void)
{
	__u32 src = v4("192.0.2.62"), shedding = v4("192.0.2.63");
	struct ban_entry ban;
	__u64 now = monotonic_ns(), banned_drops;

	guard.pps = 1;
	guard.pps_burst = 1;
	guard.ban_after = 5;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();

	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);
	for (int i = 0; i < 5; i++)
		CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &src, &ban) != 0);
	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &src, &ban) == 0);
	CHECK(ban.preset_id == PRESET_DITCHDDOS);
	CHECK(ban.flags == BAN_FLAG_AUTO);
	CHECK(ban.cause == PRESET_BYTE_RATE);
	CHECK(ban.expires_at_ns > now + 50 * NSEC_PER_SEC);
	CHECK(ban.expires_at_ns < now + 70 * NSEC_PER_SEC);

	banned_drops = stat_total(PRESET_DITCHDDOS);
	CHECK(udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_DITCHDDOS) == banned_drops + 1);
	bpf_map_delete_elem(auto4, &src);

	/* A few drops, then a refilled budget: the strikes never run out. */
	CHECK(udp_v4(shedding, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_PASS_RESULT);
	for (int i = 0; i < 3; i++)
		CHECK(udp_v4(shedding, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &shedding, &ban) != 0);

	set_preset(PRESET_DITCHDDOS, 0);
	for (int i = 0; i < 10; i++)
		CHECK(udp_v4(shedding, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &shedding, &ban) != 0);
	set_preset(PRESET_DITCHDDOS, 1);
	bpf_map_delete_elem(strikes, &(struct bucket_key){ .addr = { [10] = 0xff, [11] = 0xff,
		[12] = 192, [13] = 0, [14] = 2, [15] = 63 } });
	reset_guard();
}

static void test_an_auto_ban_keeps_an_existing_ban_and_spares_trusted_sources(void)
{
	__u32 manual = v4("192.0.2.64"), trusted = v4("198.18.71.7");
	struct ban_entry ban;

	guard.pps = 1;
	guard.pps_burst = 1;
	guard.ban_after = 1;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();

	put_cidr4("198.18.71.7", 32, CIDR_ACTION_TRUST, PRESET_NONE);
	for (int i = 0; i < 20; i++)
		udp_v4(trusted, CLIENT_PORT, SERVICE_PORT, "x", 1);
	CHECK(bpf_map_lookup_elem(auto4, &trusted, &ban) != 0);
	del_cidr4("198.18.71.7", 32);

	put_ban4(manual, 0, PRESET_MANUAL);
	set_preset(PRESET_MANUAL, 0);
	for (int i = 0; i < 20; i++)
		udp_v4(manual, CLIENT_PORT, SERVICE_PORT, "x", 1);
	set_preset(PRESET_MANUAL, 1);
	CHECK(bpf_map_lookup_elem(ban4, &manual, &ban) == 0);
	CHECK(ban.preset_id == PRESET_MANUAL && ban.expires_at_ns == 0 && ban.flags == 0);
	CHECK(bpf_map_lookup_elem(auto4, &manual, &ban) != 0);
	bpf_map_delete_elem(ban4, &manual);
	reset_guard();
}

static int icmp_v4(__u32 source, __u8 type, __u8 code, __u16 mtu);

static void test_an_auto_ban_replaces_an_expired_ban(void)
{
	__u32 src = v4("192.0.2.65");
	struct ban_entry ban;

	guard.pps = 1;
	guard.pps_burst = 1;
	guard.ban_after = 1;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();

	{
		struct ban_entry expired = { .expires_at_ns = 1, .preset_id = PRESET_DITCHDDOS,
					     .flags = BAN_FLAG_AUTO };

		if (bpf_map_update_elem(auto4, &src, &expired, BPF_ANY))
			abort();
	}
	for (int i = 0; i < 20; i++)
		udp_v4(src, CLIENT_PORT, SERVICE_PORT, "x", 1);
	CHECK(bpf_map_lookup_elem(auto4, &src, &ban) == 0);
	CHECK(ban.preset_id == PRESET_DITCHDDOS && ban.flags == BAN_FLAG_AUTO);
	CHECK(ban.expires_at_ns > monotonic_ns());
	bpf_map_delete_elem(auto4, &src);
	reset_guard();
}

static void test_echo_and_fragment_floods_are_metered_but_never_banned(void)
{
	__u32 src = v4("192.0.2.66");
	struct ban_entry ban;

	limits.icmp_pps = 1;
	limits.icmp_burst = 1;
	push_limits();
	guard.ban_after = 1;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();

	CHECK(icmp_v4(src, 8, 0, 0) == XDP_PASS_RESULT);
	for (int i = 0; i < 20; i++)
		CHECK(icmp_v4(src, 8, 0, 0) == XDP_DROP_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &src, &ban) != 0);
	CHECK(tcp_v4(src, 443, TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
	reset_guard();
	reset_limits();
}

static void test_an_ipv6_flood_is_banned_by_its_client_prefix(void)
{
	struct in6_addr src = v6("2001:db8:9:1::a"), network = v6("2001:db8:9:1::");
	struct ban_entry ban;
	__u8 l4[64];
	__u32 size = l4_udp(l4, CLIENT_PORT, SERVICE_PORT, "x", 1);

	limits.v6_ban_prefix = 64;
	push_limits();
	guard.pps = 1;
	guard.pps_burst = 1;
	guard.ban_after = 2;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();

	for (int i = 0; i < 5; i++)
		send_v6(src, IPPROTO_UDP, l4, size);
	CHECK(bpf_map_lookup_elem(auto6, &network, &ban) == 0);
	CHECK(ban.flags == (BAN_FLAG_AUTO | BAN_FLAG_PREFIX) && ban.prefixlen == 64);
	CHECK(send_v6(v6("2001:db8:9:1::b"), IPPROTO_UDP, l4, size) == XDP_DROP_RESULT);
	bpf_map_delete_elem(auto6, &network);
	reset_guard();
	reset_limits();
}

/* The auto-ban maps are loaded with AUTOBAN_TEST_ENTRIES, so a flood fills them here. */
static void test_a_full_auto_ban_table_never_evicts_an_operator_ban(void)
{
	__u32 manual = v4("192.0.2.67"), rule = v4("192.0.2.68");
	struct ban_entry ban, l7 = { .preset_id = PRESET_RATELIMIT, .flags = BAN_FLAG_L7 };

	guard.pps = 1;
	guard.pps_burst = 1;
	guard.ban_after = 1;
	guard.ban_window_secs = 10;
	guard.ban_secs = 60;
	push_guard();
	put_ban4(manual, 0, PRESET_MANUAL);
	if (bpf_map_update_elem(ban4, &rule, &l7, BPF_ANY))
		abort();

	for (__u32 i = 0; i < 4 * AUTOBAN_TEST_ENTRIES; i++) {
		__u32 spoofed = htonl(0x0b000000 | i);

		for (int j = 0; j < 4; j++)
			udp_v4(spoofed, CLIENT_PORT, SERVICE_PORT, "x", 1);
	}
	CHECK(bpf_map_lookup_elem(auto4, &(__u32){ htonl(0x0b000000 + 4 * AUTOBAN_TEST_ENTRIES - 1) },
				  &ban) == 0);
	CHECK(bpf_map_lookup_elem(ban4, &manual, &ban) == 0 && ban.preset_id == PRESET_MANUAL);
	CHECK(bpf_map_lookup_elem(ban4, &rule, &ban) == 0 && ban.flags == BAN_FLAG_L7);
	CHECK(udp_v4(manual, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	CHECK(udp_v4(rule, CLIENT_PORT, SERVICE_PORT, "x", 1) == XDP_DROP_RESULT);
	bpf_map_delete_elem(ban4, &manual);
	bpf_map_delete_elem(ban4, &rule);
	reset_guard();
}

static int icmp_v4(__u32 source, __u8 type, __u8 code, __u16 mtu)
{
	__u8 icmp[28];

	memset(icmp, 0, sizeof(icmp));
	icmp[0] = type;
	icmp[1] = code;
	icmp[6] = (__u8)(mtu >> 8);
	icmp[7] = (__u8)mtu;
	return send_v4(source, 1, icmp, sizeof(icmp), NO_FRAGMENT);
}

static int icmp_v6(struct in6_addr source, __u8 type, __u32 mtu)
{
	__u8 icmp[28];

	memset(icmp, 0, sizeof(icmp));
	icmp[0] = type;
	icmp[4] = (__u8)(mtu >> 24);
	icmp[5] = (__u8)(mtu >> 16);
	icmp[6] = (__u8)(mtu >> 8);
	icmp[7] = (__u8)mtu;
	return send_v6(source, NEXT_ICMPV6, icmp, sizeof(icmp));
}

static void test_echo_is_metered_and_routing_tricks_drop(void)
{
	__u32 src = v4("192.0.2.57");

	CHECK(icmp_v4(src, 5, 0, 0) == XDP_DROP_RESULT);
	CHECK(icmp_v4(src, 13, 0, 0) == XDP_DROP_RESULT);
	CHECK(icmp_v4(src, 17, 0, 0) == XDP_DROP_RESULT);

	limits.icmp_pps = 1;
	limits.icmp_burst = 2;
	push_limits();
	CHECK(icmp_v4(src, 8, 0, 0) == XDP_PASS_RESULT);
	CHECK(icmp_v4(src, 8, 0, 0) == XDP_PASS_RESULT);
	CHECK(icmp_v4(src, 8, 0, 0) == XDP_DROP_RESULT);
	reset_limits();
}

static void test_echo_from_many_sources_shares_one_budget(void)
{
	struct synack_budget empty = { 0 };
	__u32 zero = 0;
	int passed = 0;

	limits.icmp_pps = 100;
	limits.icmp_burst = 100;
	limits.icmp_echo_total_pps = 3;
	push_limits();
	if (bpf_map_update_elem(icmp_budget, &zero, &empty, BPF_ANY))
		abort();
	/* Every packet from its own source, so no per-source bucket ever fills. */
	for (__u32 i = 0; i < 10; i++)
		passed += icmp_v4(v4("198.18.0.1") + htonl(i), 8, 0, 0) == XDP_PASS_RESULT;
	CHECK(passed == 3);
	CHECK(icmp_v6(v6("2001:db8:77::1"), 128, 0) == XDP_DROP_RESULT);
	/* Errors and replies are not echo requests, which the budget is for. */
	CHECK(icmp_v4(v4("198.18.1.1"), 3, 4, 1400) == XDP_PASS_RESULT);
	CHECK(icmp_v4(v4("198.18.1.2"), 0, 0, 0) == XDP_PASS_RESULT);

	limits.icmp_echo_total_pps = 0;
	push_limits();
	CHECK(icmp_v4(v4("198.18.2.1"), 8, 0, 0) == XDP_PASS_RESULT);
	reset_limits();
	if (bpf_map_update_elem(icmp_budget, &zero, &empty, BPF_ANY))
		abort();
}

static void test_path_mtu_and_neighbour_discovery_survive_a_tight_budget(void)
{
	__u32 src = v4("192.0.2.58");
	struct in6_addr src6 = v6("2001:db8:8::1");

	limits.icmp_pps = 1;
	limits.icmp_burst = 1;
	push_limits();
	for (int i = 0; i < 5; i++) {
		CHECK(icmp_v4(src, 3, 4, 1400) == XDP_PASS_RESULT);
		CHECK(icmp_v6(src6, 2, 1400) == XDP_PASS_RESULT);
		CHECK(icmp_v6(src6, 135, 0) == XDP_PASS_RESULT);
		CHECK(icmp_v6(src6, 136, 0) == XDP_PASS_RESULT);
	}

	limits.icmp_errors = 1;
	push_limits();
	CHECK(icmp_v4(v4("192.0.2.59"), 3, 4, 1400) == XDP_PASS_RESULT);
	CHECK(icmp_v4(v4("192.0.2.59"), 3, 4, 1400) == XDP_DROP_RESULT);
	reset_limits();
}

static void test_path_mtu_messages_below_the_floor_drop(void)
{
	__u32 src = v4("192.0.2.60");
	struct in6_addr src6 = v6("2001:db8:9::1");

	CHECK(icmp_v4(src, 3, 4, 68) == XDP_DROP_RESULT);
	CHECK(icmp_v4(src, 3, 4, 0) == XDP_PASS_RESULT);
	CHECK(icmp_v6(src6, 2, 1279) == XDP_DROP_RESULT);
	CHECK(icmp_v6(src6, 2, 1280) == XDP_PASS_RESULT);
}

static void test_fragment_attacks_drop_and_real_fragments_pass(void)
{
	__u32 src = v4("192.0.2.61");
	__u8 payload[1000];
	__u64 before = stat_total(PRESET_FRAGMENT);

	memset(payload, 0xee, sizeof(payload));
	CHECK(send_v4(src, 6, payload, 8, IP_MF) == XDP_DROP_RESULT);
	CHECK(send_v4(src, 6, payload, 100, 1) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_FRAGMENT) == before + 2);

	__u8 first[1000];

	l4_udp(first, CLIENT_PORT, SERVICE_PORT, payload, 900);
	CHECK(send_v4(src, 17, first, 908, IP_MF) == XDP_PASS_RESULT);
	CHECK(send_v4(src, 17, payload, 500, 114 | IP_MF) == XDP_PASS_RESULT);
	CHECK(send_v4(src, 17, payload, 4, 300) == XDP_PASS_RESULT); /* a short last fragment */

	set_preset(PRESET_FRAGMENT, 0);
	CHECK(send_v4(src, 6, payload, 100, 1) == XDP_PASS_RESULT);
	set_preset(PRESET_FRAGMENT, 1);

	limits.frag_pps = 1;
	limits.frag_burst = 1;
	push_limits();
	CHECK(send_v4(v4("192.0.2.62"), 17, payload, 500, 114 | IP_MF) == XDP_PASS_RESULT);
	CHECK(send_v4(v4("192.0.2.62"), 17, payload, 500, 228 | IP_MF) == XDP_DROP_RESULT);
	reset_limits();
}

static int chain_v6(struct in6_addr source, __u8 next, const __u8 *chain, __u32 chain_size,
		    const void *l4, __u32 size)
{
	struct frame f;

	frame_ether(&f, ETH_P_IPV6);
	frame_v6(&f, source, next, chain, chain_size, l4, size);
	return run(f.bytes, f.size);
}

static void test_extension_headers_cannot_hide_the_transport_header(void)
{
	struct in6_addr src = v6("2001:db8:a::1");
	__u8 hop[8] = { 6, 0 }, l4[64], hello[512];
	__u32 bad_flags = l4_tcp(l4, 80, TCP_SYN | TCP_FIN, NULL, 0);

	CHECK(chain_v6(src, NEXT_HOPOPTS, hop, sizeof(hop), l4, bad_flags) == XDP_DROP_RESULT);

	tls_hello(hello, 3, 4, 508, 3, 3, sizeof(hello));
	__u8 tls[600];
	__u32 size = l4_tcp(tls, 443, TCP_PSH | TCP_ACK, hello, sizeof(hello));

	CHECK(chain_v6(src, NEXT_HOPOPTS, hop, sizeof(hop), tls, size) == XDP_DROP_RESULT);

	__u32 good = l4_tcp(l4, 80, TCP_ACK, NULL, 0);

	CHECK(chain_v6(src, NEXT_HOPOPTS, hop, sizeof(hop), l4, good) == XDP_PASS_RESULT);
}

static void test_abusive_extension_chains_drop(void)
{
	struct in6_addr src = v6("2001:db8:b::1");
	__u8 l4[64], chain[64];
	__u32 size = l4_tcp(l4, 80, TCP_ACK, NULL, 0);

	memset(chain, 0, sizeof(chain));
	for (int i = 0; i < 6; i++)
		chain[i * 8] = NEXT_DSTOPTS;
	chain[5 * 8] = 6;
	CHECK(chain_v6(src, NEXT_DSTOPTS, chain, 48, l4, size) == XDP_DROP_RESULT);

	__u8 routing[8] = { 6, 0, 0, 1 };

	CHECK(chain_v6(src, NEXT_ROUTING, routing, sizeof(routing), l4, size) == XDP_DROP_RESULT);

	__u8 atomic[8] = { 6, 0, 0, 0 };

	CHECK(chain_v6(src, NEXT_FRAGMENT, atomic, sizeof(atomic), l4, size) == XDP_DROP_RESULT);

	__u8 first[8] = { 6, 0, 0, 1 };

	CHECK(chain_v6(src, NEXT_FRAGMENT, first, sizeof(first), l4, size) == XDP_PASS_RESULT);
}

static int tagged(__u32 source, const __u16 *tags, int count_tags)
{
	struct frame f;
	__u8 l4[64];
	__u32 size = l4_udp(l4, CLIENT_PORT, SERVICE_PORT, "payload", 7);

	frame_ether(&f, count_tags ? ntohs(tags[0]) : ETH_P_IP);
	for (int i = 0; i < count_tags; i++) {
		__be16 tag[2] = { htons(7), i + 1 < count_tags ? tags[i + 1] : htons(ETH_P_IP) };

		frame_put(&f, tag, sizeof(tag));
	}
	frame_v4(&f, source, 17, l4, size, NO_FRAGMENT);
	return run(f.bytes, f.size);
}

static void test_vlan_tags_cannot_bypass_the_filter(void)
{
	__u16 single[] = { htons(ETH_P_8021Q) };
	__u16 stacked[] = { htons(ETH_P_8021AD), htons(ETH_P_8021Q) };
	__u16 triple[] = { htons(ETH_P_8021AD), htons(ETH_P_8021Q), htons(ETH_P_8021Q) };
	__u64 malformed;
	__u32 banned_source = v4("192.0.2.63"), clean = v4("192.0.2.64");
	__u8 frame_bytes[16];

	put_ban4(banned_source, 0, PRESET_MANUAL);
	CHECK(tagged(banned_source, single, 1) == XDP_DROP_RESULT);
	CHECK(tagged(banned_source, stacked, 2) == XDP_DROP_RESULT);
	CHECK(tagged(clean, single, 1) == XDP_PASS_RESULT);
	CHECK(tagged(clean, stacked, 2) == XDP_PASS_RESULT);
	malformed = stat_total(STAT_MALFORMED);
	CHECK(tagged(clean, triple, 3) == XDP_DROP_RESULT);
	CHECK(stat_total(STAT_MALFORMED) == malformed + 1);

	memset(frame_bytes, 0, sizeof(frame_bytes));
	((struct ethhdr *)frame_bytes)->h_proto = htons(ETH_P_8021Q);
	CHECK(run(frame_bytes, sizeof(frame_bytes)) == XDP_DROP_RESULT);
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

	/* The stateless checks come before the ban lookup and count what they drop. */
	{
		__u64 anomalies = stat_total(PRESET_L4_ANOMALY);

		CHECK(tcp_v4(addr, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
		CHECK(stat_total(PRESET_L4_ANOMALY) == anomalies + 1);
		CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban) && ban.dropped_packets == 2);
	}
}

/* Exact for the first drops; past them, a sample is counted for all, so floods stop sharing one line. */
static void test_a_flooded_ban_counts_by_sampling(void)
{
	enum { FLOOD = 6400 };
	__u32 addr = v4("192.0.2.9");
	struct ban_entry ban;
	struct flood flood = { .repeat = FLOOD };
	__u8 l4[64];
	__u64 counted;

	put_ban4(addr, 0, PRESET_DITCHDDOS);
	frame_ether(&flood.frame, ETH_P_IP);
	frame_v4(&flood.frame, addr, 17, l4, l4_udp(l4, CLIENT_PORT, SERVICE_PORT, "x", 1),
		 NO_FRAGMENT);
	flood_thread(&flood);
	CHECK(!bpf_map_lookup_elem(ban4, &addr, &ban));
	counted = ban.dropped_packets;
	CHECK(counted >= 64 && (counted - 64) % 64 == 0);
	CHECK(counted >= FLOOD / 2 && counted <= FLOOD * 2);
	bpf_map_delete_elem(ban4, &addr);
}

static void put_prefix_ban6(const char *network, __u8 prefixlen, __u8 flags)
{
	struct in6_addr addr = v6(network);
	struct ban_entry ban = { .preset_id = PRESET_RATELIMIT, .flags = flags, .prefixlen = prefixlen };

	if (bpf_map_update_elem(ban6, &addr, &ban, BPF_ANY))
		abort();
}

static void test_a_prefix_ban_covers_its_whole_network(void)
{
	struct in6_addr network = v6("2001:db8:5:1::");
	struct ban_entry ban;

	put_prefix_ban6("2001:db8:5:1::", 64, BAN_FLAG_L7 | BAN_FLAG_PREFIX);
	CHECK(packet_v6(v6("2001:db8:5:1::7")) == XDP_PASS_RESULT);

	limits.v6_ban_prefix = 64;
	push_limits();
	CHECK(packet_v6(v6("2001:db8:5:1::7")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:5:1:ffff:ffff:ffff:ffff")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:5:2::7")) == XDP_PASS_RESULT);
	CHECK(!bpf_map_lookup_elem(ban6, &network, &ban) && ban.dropped_packets == 2);

	/* The bare network address of a /128 ban is no prefix ban. */
	put_prefix_ban6("2001:db8:5:3::", 0, BAN_FLAG_L7);
	CHECK(packet_v6(v6("2001:db8:5:3::")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:5:3::1")) == XDP_PASS_RESULT);

	/* Vouched to hold prefix bans only, the map is not asked about single addresses. */
	limits.v6_prefix_bans_only = 1;
	push_limits();
	CHECK(packet_v6(v6("2001:db8:5:3::")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:5:1::7")) == XDP_DROP_RESULT);
	limits.v6_ban_prefix = 128;
	push_limits();
	CHECK(packet_v6(v6("2001:db8:5:3::")) == XDP_DROP_RESULT); /* a /128 setting ignores it */
	limits.v6_ban_prefix = 64;
	limits.v6_prefix_bans_only = 0;
	push_limits();

	/* Written for another width, so the masked lookup never finds it. */
	put_prefix_ban6("2001:db8:6::", 48, BAN_FLAG_L7 | BAN_FLAG_PREFIX);
	CHECK(packet_v6(v6("2001:db8:6::9")) == XDP_PASS_RESULT);
	limits.v6_ban_prefix = 48;
	push_limits();
	CHECK(packet_v6(v6("2001:db8:6:ffff::9")) == XDP_DROP_RESULT);
	reset_limits();
}

static void test_expired_bans_stop_dropping(void)
{
	__u32 addr = v4("192.0.2.2");
	struct in6_addr addr6 = v6("2001:db8::2");
	struct ban_entry ban;

	put_ban4(addr, monotonic_ns() - CLOCK_TICK_NS, PRESET_RATELIMIT);
	put_ban6(addr6, monotonic_ns() - CLOCK_TICK_NS, PRESET_RATELIMIT);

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

static void test_trust_skips_lists_and_bans_but_not_the_checks(void)
{
	__u32 addr = v4("198.18.70.7");
	__u64 whitelisted = stat_total(STAT_WHITELISTED), passed = stat_total(STAT_PASSED);

	put_cidr4("198.18.70.0", 24, CIDR_ACTION_DROP, PRESET_MALICIOUS);
	put_cidr4("198.18.70.7", 32, CIDR_ACTION_TRUST, PRESET_NONE);
	put_ban4(addr, 0, PRESET_MANUAL);
	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
	CHECK(stat_total(STAT_WHITELISTED) == whitelisted + 1);
	CHECK(stat_total(STAT_PASSED) == passed);

	CHECK(tcp_v4(addr, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	limits.syn_pps = 1;
	limits.syn_burst = 2;
	push_limits();
	for (int i = 0; i < 2; i++)
		CHECK(tcp_v4(addr, 80, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(addr, 80, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	reset_limits();

	put_cidr4("198.18.70.7", 32, CIDR_ACTION_PASS, PRESET_NONE);
	CHECK(tcp_v4(addr, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_PASS_RESULT);

	del_cidr4("198.18.70.7", 32);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	del_cidr4("198.18.70.0", 24);
	CHECK(packet_v4(addr) == XDP_DROP_RESULT);
	bpf_map_delete_elem(ban4, &addr);
	CHECK(packet_v4(addr) == XDP_PASS_RESULT);
}

static void test_trust_skips_ipv6_prefix_bans_but_not_the_checks(void)
{
	struct in6_addr addr = v6("2001:db8:70:1::7"), network = v6("2001:db8:70:1::");
	struct cidr_key_v6 key = { .prefixlen = 48 };
	__u8 routing[8] = { 6, 0, 0, 1 }, l4[64];
	__u32 size = l4_tcp(l4, 80, TCP_ACK, NULL, 0);

	limits.v6_ban_prefix = 64;
	push_limits();
	put_prefix_ban6("2001:db8:70:1::", 64, BAN_FLAG_L7 | BAN_FLAG_PREFIX);
	put_ban6(addr, 0, PRESET_MANUAL);
	CHECK(packet_v6(addr) == XDP_DROP_RESULT);

	put_cidr6("2001:db8:70::", 48, CIDR_ACTION_TRUST, PRESET_NONE);
	CHECK(packet_v6(addr) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:70:1::8")) == XDP_PASS_RESULT);
	CHECK(chain_v6(addr, NEXT_ROUTING, routing, sizeof(routing), l4, size) == XDP_DROP_RESULT);

	memcpy(key.addr, &network, sizeof(key.addr));
	if (bpf_map_delete_elem(cidr6, &key))
		abort();
	CHECK(packet_v6(addr) == XDP_DROP_RESULT);
	bpf_map_delete_elem(ban6, &addr);
	bpf_map_delete_elem(ban6, &network);
	reset_limits();
}

static void use_trie(int active, int trie)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(active, &zero, &trie, BPF_ANY))
		abort();
}

static void test_a_switch_replaces_the_whole_set_at_once(void)
{
	struct cidr_rule drop = { .action = CIDR_ACTION_DROP, .preset_id = PRESET_GEOBLOCK };
	struct cidr_key_v4 next4 = { .prefixlen = 24, .addr = v4("198.51.101.0") };
	struct cidr_key_v6 next6 = { .prefixlen = 48 };
	struct in6_addr network = v6("2001:db8:b::");

	memcpy(next6.addr, &network, sizeof(next6.addr));
	put_cidr4("198.51.100.0", 24, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr6("2001:db8:a::", 48, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	if (bpf_map_update_elem(cidr4_alt, &next4, &drop, BPF_ANY) ||
	    bpf_map_update_elem(cidr6_alt, &next6, &drop, BPF_ANY))
		abort();

	/* The idle tries are not read, whatever they hold. */
	CHECK(packet_v4(v4("198.51.100.5")) == XDP_DROP_RESULT);
	CHECK(packet_v4(v4("198.51.101.5")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:a::5")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:b::5")) == XDP_PASS_RESULT);

	use_trie(cidr4_active, cidr4_alt);
	use_trie(cidr6_active, cidr6_alt);
	CHECK(packet_v4(v4("198.51.100.5")) == XDP_PASS_RESULT);
	CHECK(packet_v4(v4("198.51.101.5")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:a::5")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("2001:db8:b::5")) == XDP_DROP_RESULT);

	use_trie(cidr4_active, cidr4);
	use_trie(cidr6_active, cidr6);
	CHECK(packet_v4(v4("198.51.100.5")) == XDP_DROP_RESULT);
	CHECK(packet_v4(v4("198.51.101.5")) == XDP_PASS_RESULT);
	del_cidr4("198.51.100.0", 24);
	network = v6("2001:db8:a::");
	bpf_map_delete_elem(cidr4_alt, &next4);
	bpf_map_delete_elem(cidr6_alt, &next6);
	memcpy(next6.addr, &network, sizeof(next6.addr));
	bpf_map_delete_elem(cidr6, &next6);
}

static void set_hint_leases(__u64 valid_until_ns, __u64 v6_valid_until_ns)
{
	struct cidr_hint_state state = { .valid_until_ns = valid_until_ns,
					 .v6_valid_until_ns = v6_valid_until_ns };
	__u32 zero = 0;

	if (bpf_map_update_elem(hint_state, &zero, &state, BPF_ANY))
		abort();
}

static void set_hint_lease(__u64 valid_until_ns)
{
	set_hint_leases(valid_until_ns, valid_until_ns);
}

static void set_hint_bit(const char *addr, int listed)
{
	__u32 slash24 = ntohl(v4(addr)) >> 8;

	if (listed)
		__atomic_fetch_or(&hint_words[slash24 >> 6], 1ULL << (slash24 & 63), __ATOMIC_RELAXED);
	else
		__atomic_fetch_and(&hint_words[slash24 >> 6], ~(1ULL << (slash24 & 63)),
				   __ATOMIC_RELAXED);
}

static void test_the_hint_is_trusted_only_while_its_lease_runs(void)
{
	__u32 blocked = v4("198.51.77.9"), neighbour = v4("198.51.78.9");

	put_cidr4("198.51.77.0", 24, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr4("198.51.0.0", 16, CIDR_ACTION_PASS, PRESET_NONE);
	set_hint_bit("198.51.77.0", 0);
	set_hint_bit("198.51.78.0", 1);
	CHECK(packet_v4(blocked) == XDP_DROP_RESULT);

	/* A clear bit under a live lease is the only state that skips the trie. */
	set_hint_lease(monotonic_ns() + 60 * 1000000000ULL);
	{
		__u64 whitelisted = stat_total(STAT_WHITELISTED);

		CHECK(packet_v4(blocked) == XDP_PASS_RESULT);
		CHECK(stat_total(STAT_WHITELISTED) == whitelisted);
		CHECK(packet_v4(neighbour) == XDP_PASS_RESULT);
		CHECK(stat_total(STAT_WHITELISTED) == whitelisted + 1);
	}
	set_hint_bit("198.51.77.0", 1);
	CHECK(packet_v4(blocked) == XDP_DROP_RESULT);

	set_hint_bit("198.51.77.0", 0);
	set_hint_lease(monotonic_ns() - CLOCK_TICK_NS);
	CHECK(packet_v4(blocked) == XDP_DROP_RESULT);
	set_hint_lease(0);
	CHECK(packet_v4(blocked) == XDP_DROP_RESULT);

	del_cidr4("198.51.77.0", 24);
	del_cidr4("198.51.0.0", 16);
}

static void set_hint_bit6(const char *addr, int listed)
{
	struct in6_addr parsed = v6(addr);
	__u32 top, index;

	memcpy(&top, &parsed, sizeof(top));
	index = (ntohl(top) >> 5) & 0xffffff;
	if (listed)
		__atomic_fetch_or(&hint_words6[index >> 6], 1ULL << (index & 63), __ATOMIC_RELAXED);
	else
		__atomic_fetch_and(&hint_words6[index >> 6], ~(1ULL << (index & 63)),
				   __ATOMIC_RELAXED);
}

static void del_cidr6(const char *addr, __u32 prefixlen)
{
	struct cidr_key_v6 key = { .prefixlen = prefixlen };
	struct in6_addr parsed = v6(addr);

	memcpy(key.addr, &parsed, sizeof(parsed));
	if (bpf_map_delete_elem(cidr6, &key))
		abort();
}

static void test_the_v6_hint_covers_global_unicast_only(void)
{
	put_cidr6("2001:db8:77::", 48, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr6("fd00:77::", 32, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	set_hint_bit6("2001:db8:77::", 0);
	set_hint_bit6("fd00:77::", 0);
	set_hint_lease(monotonic_ns() + 60 * 1000000000ULL);

	CHECK(packet_v6(v6("2001:db8:77::9")) == XDP_PASS_RESULT);
	CHECK(packet_v6(v6("fd00:77::9")) == XDP_DROP_RESULT); /* outside 2000::/3: the trie */
	set_hint_bit6("2001:db8:77::", 1);
	CHECK(packet_v6(v6("2001:db8:77::9")) == XDP_DROP_RESULT);
	set_hint_bit6("2001:db8:77::", 0);
	/* An L7 that does not hold the v6 hint renews only the v4 lease. */
	set_hint_leases(monotonic_ns() + 60 * 1000000000ULL, 0);
	CHECK(packet_v6(v6("2001:db8:77::9")) == XDP_DROP_RESULT);
	set_hint_lease(0);
	CHECK(packet_v6(v6("2001:db8:77::9")) == XDP_DROP_RESULT);

	del_cidr6("2001:db8:77::", 48);
	del_cidr6("fd00:77::", 32);
}

static void test_manual_blocks_drop_and_count_in_their_own_cell(void)
{
	__u64 before = stat_total(PRESET_MANUAL_BLOCK);
	__u32 stored = v4("192.0.2.30");
	struct ban_entry ban = { .preset_id = PRESET_MANUAL, .flags = BAN_FLAG_STORED };

	put_cidr4("198.51.100.0", 24, CIDR_ACTION_DROP, PRESET_MANUAL_BLOCK);
	put_cidr6("2001:db8:20::", 48, CIDR_ACTION_DROP, PRESET_MANUAL_BLOCK);
	CHECK(packet_v4(v4("198.51.100.7")) == XDP_DROP_RESULT);
	CHECK(packet_v6(v6("2001:db8:20::7")) == XDP_DROP_RESULT);
	CHECK(packet_v4(v4("198.51.101.7")) == XDP_PASS_RESULT);
	CHECK(stat_total(PRESET_MANUAL_BLOCK) == before + 2);
	del_cidr4("198.51.100.0", 24);
	CHECK(packet_v4(v4("198.51.100.7")) == XDP_PASS_RESULT);

	if (bpf_map_update_elem(ban4, &stored, &ban, BPF_ANY))
		abort();
	CHECK(packet_v4(stored) == XDP_DROP_RESULT);
	CHECK(!bpf_map_lookup_elem(ban4, &stored, &ban) && ban.flags == BAN_FLAG_STORED &&
	      ban.dropped_packets == 1);
}

#define SYN_PORT 8443
#define TEST_K0 0x0706050403020100ULL
#define TEST_K1 0x0f0e0d0c0b0a0908ULL

static struct xdp_synproxy_config synproxy;

static void push_synproxy(void)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(synproxy_map, &zero, &synproxy, BPF_ANY))
		abort();
}

static void clear_budget(void)
{
	struct synack_budget empty = { 0 };
	__u32 zero = 0;

	if (bpf_map_update_elem(synack_budget, &zero, &empty, BPF_ANY))
		abort();
}

static void reset_synproxy(void)
{
	struct siphash_key key = { TEST_K0, TEST_K1 };
	__u32 slot = 0, port = SYN_PORT;
	__u8 listed = 1;

	memset(&synproxy, 0, sizeof(synproxy));
	synproxy.mode = SYNPROXY_ON;
	synproxy.active = 1;
	synproxy.handshake_ready = 1;
	synproxy.validated_ttl_secs = 3600;
	synproxy.rcv_wscale = 9;
	push_synproxy();
	clear_budget();
	if (bpf_map_update_elem(synproxy_keys, &slot, &key, BPF_ANY) ||
	    bpf_map_update_elem(synproxy_ports, &port, &listed, BPF_ANY))
		abort();
}

static __u64 synproxy_total(__u32 slot)
{
	int cpus = libbpf_num_possible_cpus();
	__u64 values[cpus], total = 0;

	if (bpf_map_lookup_elem(synproxy_stats, &slot, values))
		abort();
	for (int cpu = 0; cpu < cpus; cpu++)
		total += values[cpu];
	return total;
}

struct syn_spec {
	int v6;
	int vlan;
	int timestamps;
	int sack;
	int wscale; /* -1 = no option */
	__u16 mss; /* 0 = no option */
	int ecn;
	__u32 source;
	struct in6_addr source6;
	__u16 sport;
	__u32 isn;
	__u32 tsval;
	__u32 ack; /* for an ACK: the cookie answered, 0 sends a SYN */
	__u32 tsecr;
	__u8 flags; /* overrides SYN or ACK */
};

static const __u8 client_mac[ETH_ALEN] = { 2, 0, 0, 0, 0, 1 };
static const __u8 server_mac[ETH_ALEN] = { 2, 0, 0, 0, 0, 2 };

static __u32 put_options(__u8 *o, const struct syn_spec *spec)
{
	__u32 n = 0;

	if (spec->mss) {
		o[n++] = 2;
		o[n++] = 4;
		o[n++] = spec->mss >> 8;
		o[n++] = spec->mss & 0xff;
	}
	if (spec->sack) {
		o[n++] = 4;
		o[n++] = 2;
	}
	if (spec->timestamps) {
		o[n++] = 8;
		o[n++] = 10;
		for (int shift = 24; shift >= 0; shift -= 8)
			o[n++] = (__u8)(spec->tsval >> shift);
		for (int shift = 24; shift >= 0; shift -= 8)
			o[n++] = (__u8)(spec->tsecr >> shift);
	}
	if (spec->wscale >= 0) {
		o[n++] = 1;
		o[n++] = 3;
		o[n++] = 3;
		o[n++] = (__u8)spec->wscale;
	}
	while (n % 4)
		o[n++] = 0;
	return n;
}

/* A SYN or ACK from the client to SYN_PORT, padded the way a NIC pads a short frame. */
static void build_segment(struct frame *f, const struct syn_spec *spec)
{
	struct ethhdr eth;
	__u8 tcp[60] = { 0 };
	struct tcphdr *th = (struct tcphdr *)tcp;
	__u32 options = put_options(tcp + sizeof(*th), spec);
	__u32 tcp_size = sizeof(*th) + options;

	memcpy(eth.h_dest, server_mac, ETH_ALEN);
	memcpy(eth.h_source, client_mac, ETH_ALEN);
	eth.h_proto = htons(spec->vlan ? ETH_P_8021Q : spec->v6 ? ETH_P_IPV6 : ETH_P_IP);
	memset(f->bytes, 0, sizeof(f->bytes));
	f->size = 0;
	frame_put(f, &eth, sizeof(eth));
	if (spec->vlan) {
		__be16 tag[2] = { htons(42), htons(spec->v6 ? ETH_P_IPV6 : ETH_P_IP) };

		frame_put(f, tag, sizeof(tag));
	}

	th->source = htons(spec->sport);
	th->dest = htons(SYN_PORT);
	th->seq = htonl(spec->ack ? spec->isn + 1 : spec->isn);
	th->ack_seq = htonl(spec->ack);
	th->doff = (__u16)(tcp_size / 4);
	th->window = htons(64240);
	tcp[13] = spec->flags ? spec->flags : spec->ack ? TCP_ACK : TCP_SYN;
	if (spec->ecn && !spec->ack)
		tcp[13] |= 0xc0;

	if (spec->v6)
		frame_v6(f, spec->source6, 6, NULL, 0, tcp, tcp_size);
	else
		frame_v4(f, spec->source, 6, tcp, tcp_size, 0x4000);
	if (f->size < 60)
		f->size = 60;
}

static int run_out(const struct frame *in, struct frame *out)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = in->bytes, .data_size_in = in->size,
		    .data_out = out->bytes, .data_size_out = sizeof(out->bytes), .repeat = 1);

	memset(out->bytes, 0, sizeof(out->bytes));
	if (bpf_prog_test_run_opts(program, &opts)) {
		perror("bpf_prog_test_run_opts");
		exit(1);
	}
	out->size = opts.data_size_out;
	return (int)opts.retval;
}

static int run_tc_from(int fd, const struct frame *in, __u32 ingress_ifindex)
{
	struct __sk_buff skb = { .ingress_ifindex = ingress_ifindex };
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = in->bytes, .data_size_in = in->size,
		    .ctx_in = &skb, .ctx_size_in = sizeof(skb), .repeat = 1);

	if (bpf_prog_test_run_opts(fd, &opts)) {
		perror("bpf_prog_test_run_opts tc");
		exit(1);
	}
	return (int)opts.retval;
}

static int run_tc(int fd, const struct frame *in)
{
	return run_tc_from(fd, in, 0);
}

static __u32 sum_bytes(const __u8 *data, __u32 size)
{
	__u32 sum = 0;

	for (__u32 i = 0; i + 1 < size; i += 2) {
		__u16 word;

		memcpy(&word, data + i, 2);
		sum += word;
	}
	return sum;
}

static __u16 fold(__u32 sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)sum;
}

static void map_address(__u8 *out, const struct syn_spec *spec, int dest)
{
	memset(out, 0, 16);
	if (spec->v6) {
		struct in6_addr server = v6("2001:db8:ffff::1");

		memcpy(out, dest ? &server : &spec->source6, 16);
	} else {
		__u32 address = dest ? v4("198.51.100.1") : spec->source;

		out[10] = out[11] = 0xff;
		memcpy(out + 12, &address, 4);
	}
}

static __u32 mss_bucket(__u16 mss, int v6)
{
	if (!v6)
		return mss >= 1460 ? 3 : mss >= 1440 ? 2 : mss >= 1300 ? 1 : 0;
	return mss >= 8940 ? 3 : mss >= 1440 ? 2 : mss >= 1420 ? 1 : 0;
}

static __u32 expected_cookie(const struct syn_spec *spec, __u64 counter, __u32 slot)
{
	__u64 m[SYN_COOKIE_WORDS];
	__u8 saddr[16], daddr[16];
	__u16 sport = htons(spec->sport), dport = htons(SYN_PORT);
	__u32 low = mss_bucket(spec->mss ? spec->mss : spec->v6 ? 1220 : 536, spec->v6) |
		    (__u32)((counter & 1) << 2) | (slot << 3);

	map_address(saddr, spec, 0);
	map_address(daddr, spec, 1);
	memcpy(&m[0], saddr, 16);
	memcpy(&m[2], daddr, 16);
	m[4] = ((__u64)sport << 48) | ((__u64)dport << 32) | spec->isn;
	m[5] = (counter << 8) | low;
	return ((__u32)syn_cookie_hash(TEST_K0, TEST_K1, m) & ~0xfu) | low;
}

static __u32 be32_at(const __u8 *at)
{
	return ((__u32)at[0] << 24) | ((__u32)at[1] << 16) | ((__u32)at[2] << 8) | at[3];
}

struct synack {
	int ok;
	__u32 seq, ack;
	__u16 mss, window;
	int has_ts, has_ws, has_sack, ece;
	__u32 tsval, tsecr;
	__u8 wscale;
	__u8 doff;
};

/* Checks everything a client checks before it answers, and returns the fields that vary. */
static struct synack check_synack(const struct frame *out, const struct syn_spec *spec)
{
	struct synack result = { 0 };
	__u32 l3 = sizeof(struct ethhdr) + (spec->vlan ? 4 : 0), l4, tcp_size, sum;
	const struct ethhdr *eth = (const void *)out->bytes;
	const struct tcphdr *th;
	const __u8 *o;

	CHECK(!memcmp(eth->h_dest, client_mac, ETH_ALEN) &&
	      !memcmp(eth->h_source, server_mac, ETH_ALEN));
	if (spec->vlan)
		CHECK(out->bytes[14] == 0 && out->bytes[15] == 42);
	if (spec->v6) {
		const struct ipv6hdr *ip = (const void *)(out->bytes + l3);
		struct in6_addr server = v6("2001:db8:ffff::1");

		l4 = l3 + sizeof(*ip);
		tcp_size = ntohs(ip->payload_len);
		CHECK(ip->version == 6 && ip->nexthdr == 6 && ip->hop_limit == 64);
		CHECK(!memcmp(&ip->saddr, &server, 16) && !memcmp(&ip->daddr, &spec->source6, 16));
		sum = sum_bytes((const __u8 *)&ip->saddr, 32) + htons(6) + htons((__u16)tcp_size);
	} else {
		const struct iphdr *ip = (const void *)(out->bytes + l3);

		l4 = l3 + sizeof(*ip);
		tcp_size = ntohs(ip->tot_len) - sizeof(*ip);
		CHECK(ip->version == 4 && ip->ihl == 5 && ip->protocol == 6 && ip->ttl == 64);
		CHECK(ip->saddr == v4("198.51.100.1") && ip->daddr == spec->source);
		CHECK(fold(sum_bytes((const __u8 *)ip, sizeof(*ip))) == 0xffff);
		sum = sum_bytes((const __u8 *)&ip->saddr, 8) + htons(6) + htons((__u16)tcp_size);
	}
	if (l4 + tcp_size < ETH_ZLEN) {
		CHECK(out->size == ETH_ZLEN);
		for (__u32 i = l4 + tcp_size; i < ETH_ZLEN; i++)
			CHECK(out->bytes[i] == 0);
	} else {
		CHECK(out->size == l4 + tcp_size);
	}
	th = (const void *)(out->bytes + l4);
	CHECK(fold(sum + sum_bytes((const __u8 *)th, tcp_size)) == 0xffff);
	CHECK(ntohs(th->source) == SYN_PORT && ntohs(th->dest) == spec->sport);
	CHECK(th->syn && th->ack && !th->rst && !th->fin && !th->psh);
	CHECK(tcp_size == (__u32)th->doff * 4);

	result.seq = ntohl(th->seq);
	result.ack = ntohl(th->ack_seq);
	result.window = ntohs(th->window);
	result.ece = th->ece;
	result.doff = th->doff;
	o = (const __u8 *)(th + 1);
	for (__u32 i = 0; i + sizeof(*th) < tcp_size;) {
		if (o[i] == 1) {
			i++;
			continue;
		}
		if (o[i] == 2)
			result.mss = (__u16)((o[i + 2] << 8) | o[i + 3]);
		else if (o[i] == 3) {
			result.has_ws = 1;
			result.wscale = o[i + 2];
		} else if (o[i] == 4)
			result.has_sack = 1;
		else if (o[i] == 8) {
			result.has_ts = 1;
			result.tsval = be32_at(o + i + 2);
			result.tsecr = be32_at(o + i + 6);
		}
		if (o[i] == 0 || o[i + 1] < 2)
			break;
		i += o[i + 1];
	}
	result.ok = 1;
	return result;
}

static int cookie_matches(const struct syn_spec *spec, __u32 cookie)
{
	__u64 counter = monotonic_ns() / SYN_COOKIE_PERIOD_NS;

	return cookie == expected_cookie(spec, counter, 0) ||
	       cookie == expected_cookie(spec, counter - 1, 0);
}

static __u16 loopback_mss(int v6)
{
	FILE *file = fopen("/sys/class/net/lo/mtu", "r");
	unsigned int mtu = 65536;

	if (file) {
		if (fscanf(file, "%u", &mtu) != 1)
			mtu = 65536;
		fclose(file);
	}
	mtu -= v6 ? 60 : 40;
	return (__u16)(mtu > 65535 ? 65535 : mtu);
}

static struct syn_spec linux_syn(__u32 source)
{
	struct syn_spec spec = { .timestamps = 1, .sack = 1, .wscale = 7, .mss = 1460,
				 .source = source, .sport = 40001, .isn = 0x11223344,
				 .tsval = 0xa0b0c0d0 };

	return spec;
}

static void test_a_syn_becomes_its_syn_ack(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.80"));
	struct frame in, out;
	struct synack reply;
	__u64 sent = synproxy_total(SYNPROXY_STAT_SYNACK_SENT);

	reset_synproxy();
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && reply.ack == spec.isn + 1 && cookie_matches(&spec, reply.seq));
	CHECK((reply.seq & 3) == 3 && ((reply.seq >> 3) & 1) == 0); /* MSS 1460, key slot 0 */
	CHECK(reply.mss == loopback_mss(0) && reply.window == 65535 / reply.mss * reply.mss);
	CHECK(reply.doff == 10 && reply.has_ts && reply.has_sack && reply.has_ws &&
	      reply.wscale == 9);
	CHECK(reply.tsecr == spec.tsval);
	CHECK((reply.tsval & 0x3f) == (7 | 0x10)); /* the client's wscale and SACK, no ECN */
	CHECK(!reply.ece);
	CHECK(synproxy_total(SYNPROXY_STAT_SYNACK_SENT) == sent + 1);
}

static void test_options_without_timestamps_are_lost(void)
{
	struct syn_spec spec = { .sack = 1, .wscale = 8, .mss = 1300, .source = v4("192.0.2.81"),
				 .sport = 40002, .isn = 7 };
	struct frame in, out;
	struct synack reply;

	reset_synproxy();
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && reply.doff == 6 && !reply.has_ts && !reply.has_ws && !reply.has_sack);
	CHECK((reply.seq & 3) == 1 && cookie_matches(&spec, reply.seq));

	spec.mss = 0;
	spec.sport = 40003;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK((reply.seq & 3) == 0 && cookie_matches(&spec, reply.seq)); /* 536 without MSS */
}

static void test_timestamps_carry_ecn_and_the_missing_wscale(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.82"));
	struct frame in, out;
	struct synack reply;

	reset_synproxy();
	spec.wscale = -1;
	spec.sack = 0;
	spec.ecn = 1;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && reply.has_ts && !reply.has_ws && !reply.has_sack && reply.ece);
	CHECK((reply.tsval & 0x3f) == (0xf | 0x20));

	synproxy.features = SYNPROXY_NO_TIMESTAMPS;
	push_synproxy();
	spec.sport++;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && !reply.has_ts && !reply.ece);
}

static void test_ipv6_and_vlan_syns_are_answered(void)
{
	struct syn_spec spec = linux_syn(0);
	struct frame in, out;
	struct synack reply;

	reset_synproxy();
	spec.v6 = 1;
	spec.source6 = v6("2001:db8:80::5");
	spec.mss = 1440;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && reply.mss == loopback_mss(1) && (reply.seq & 3) == 2 &&
	      cookie_matches(&spec, reply.seq));

	spec.vlan = 1;
	spec.sport++;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && cookie_matches(&spec, reply.seq));

	spec.v6 = 0;
	spec.source = v4("192.0.2.83");
	spec.mss = 1460;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	CHECK(reply.ok && cookie_matches(&spec, reply.seq));
}

static void test_the_proxy_leaves_what_it_does_not_own(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.84"));
	struct frame in, out;
	__u32 slot = 0;
	struct siphash_key none = { 0 };

	reset_synproxy();
	synproxy.active = 0;
	push_synproxy();
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);

	synproxy.active = 1;
	synproxy.handshake_ready = 0; /* budget_only */
	push_synproxy();
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);

	reset_synproxy();
	CHECK(tcp_v4(spec.source, SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	spec.flags = TCP_ACK;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);

	if (bpf_map_update_elem(synproxy_keys, &slot, &none, BPF_ANY))
		abort();
	spec.flags = 0;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	reset_synproxy();
}

static void test_validated_sources_reach_the_kernel(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.85"));
	struct bucket_key key = { 0 };
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;
	__u64 passed = synproxy_total(SYNPROXY_STAT_VALIDATED_PASS);
	struct frame in, out;

	reset_synproxy();
	limits.v4_prefix = 24;
	push_limits();
	/* Buckets keyed on /24 do not widen a validation to the neighbours. */
	key.addr[10] = key.addr[11] = 0xff;
	key.addr[12] = 192;
	key.addr[14] = 2;
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	bpf_map_delete_elem(syn_validated, &key);

	key.addr[15] = 85;
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_VALIDATED_PASS) == passed + 1);

	expires = 1;
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	bpf_map_delete_elem(syn_validated, &key);
	reset_limits();
}

static void validate(__u32 source)
{
	struct bucket_key key = { 0 };
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &source, sizeof(source));
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
}

static void test_a_validated_source_skips_the_proxy_only_up_to_its_cap(void)
{
	struct syn_spec spec = linux_syn(v4("198.18.74.1"));
	__u64 capped = synproxy_total(SYNPROXY_STAT_VALIDATED_CAPPED);
	struct frame in, out;

	reset_synproxy();
	synproxy.validated_syn_pps = 1;
	synproxy.validated_syn_burst = 2;
	push_synproxy();
	validate(spec.source);
	build_segment(&in, &spec);
	for (int i = 0; i < 2; i++)
		CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_VALIDATED_CAPPED) == capped + 1);
	reset_synproxy();
}

static void test_the_proxy_answers_trusted_sources(void)
{
	struct syn_spec spec = linux_syn(v4("198.18.71.1"));
	struct frame in, out;

	reset_synproxy();
	put_cidr4("198.18.71.1", 32, CIDR_ACTION_TRUST, PRESET_NONE);
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	put_cidr4("198.18.71.1", 32, CIDR_ACTION_PASS, PRESET_NONE);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	del_cidr4("198.18.71.1", 32);
	reset_synproxy();
}

static int has_bucket(int map, __u32 source)
{
	struct bucket_key key = { 0 };
	__u8 bucket[64];

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &source, sizeof(source));
	return !bpf_map_lookup_elem(map, &key, bucket);
}

static void test_a_syn_flood_is_answered_without_touching_a_bucket(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.87"));
	struct bucket_key key = { 0 };
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;
	__u64 flood = stat_total(PRESET_SYNFLOOD);
	struct frame in, out;

	reset_synproxy();
	limits.syn_pps = 1;
	limits.syn_burst = 2;
	limits.rate_bytes = 1000000;
	limits.rate_burst = 1000000;
	push_limits();

	for (int i = 0; i < 8; i++) {
		spec.sport = (__u16)(42000 + i);
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	}
	CHECK(!has_bucket(bucket_syn, spec.source));
	CHECK(!has_bucket(bucket_bytes, spec.source));
	CHECK(stat_total(PRESET_SYNFLOOD) == flood);

	/* Once a source has proven itself, its SYNs go to the kernel and are metered again. */
	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &spec.source, sizeof(spec.source));
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	for (int i = 0; i < 2; i++)
		CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	CHECK(run_out(&in, &out) == XDP_DROP_RESULT);
	CHECK(has_bucket(bucket_syn, spec.source));
	CHECK(has_bucket(bucket_bytes, spec.source));
	CHECK(stat_total(PRESET_SYNFLOOD) == flood + 1);

	bpf_map_delete_elem(syn_validated, &key);
	reset_limits();
	reset_synproxy();
}

static void *answer_thread(void *arg)
{
	struct flood *flood = arg;
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = flood->frame.bytes,
		    .data_size_in = flood->frame.size, .repeat = 1);

	/* One run per call: a repeated run would see the SYN-ACK the first one wrote. */
	for (__u32 i = 0; i < flood->repeat; i++)
		if (bpf_prog_test_run_opts(program, &opts))
			abort();
	return NULL;
}

static void test_the_budget_keeps_its_rate_when_cpus_race(void)
{
	enum { THREADS = 4, PPS = 1000, BURST = 50 };
	struct flood flood = { .repeat = 20000 };
	struct syn_spec spec = linux_syn(v4("198.18.73.1"));
	pthread_t threads[THREADS];
	__u64 sent, started, allowed;

	reset_synproxy();
	synproxy.synack_max_pps = PPS;
	synproxy.synack_burst = BURST;
	push_synproxy();
	build_segment(&flood.frame, &spec);

	sent = synproxy_total(SYNPROXY_STAT_SYNACK_SENT);
	started = monotonic_ns();
	for (int i = 0; i < THREADS; i++)
		if (pthread_create(&threads[i], NULL, answer_thread, &flood))
			abort();
	for (int i = 0; i < THREADS; i++)
		pthread_join(threads[i], NULL);
	allowed = BURST + (monotonic_ns() - started) * PPS / 1000000000ULL + THREADS;
	sent = synproxy_total(SYNPROXY_STAT_SYNACK_SENT) - sent;

	CHECK(sent >= BURST);
	CHECK(sent <= allowed);
	if (sent > allowed)
		fprintf(stderr, "sent %llu of at most %llu\n", (unsigned long long)sent,
			(unsigned long long)allowed);
	reset_synproxy();
}

static int syn_v4_with_options(__u32 source, __u16 dport)
{
	struct iphdr ip = { .version = 4, .ihl = 6, .ttl = 64, .protocol = IPPROTO_TCP };
	__u8 options[4] = { 1, 1, 1, 0 }, l4[64];
	__u32 size = l4_tcp(l4, dport, TCP_SYN, NULL, 0);
	struct frame f;

	ip.tot_len = htons((__u16)(sizeof(ip) + sizeof(options) + size));
	ip.saddr = source;
	ip.daddr = v4("198.51.100.1");
	ip.frag_off = htons(NO_FRAGMENT);
	frame_ether(&f, ETH_P_IP);
	frame_put(&f, &ip, sizeof(ip));
	frame_put(&f, options, sizeof(options));
	frame_put(&f, l4, size);
	return run(f.bytes, f.size);
}

static void test_syns_the_proxy_cannot_rebuild_drop_while_it_answers(void)
{
	__u32 src = v4("198.18.72.1");
	struct in6_addr src6 = v6("2001:db8:72::1");
	__u8 hop[8] = { 6, 0 }, l4[64], chain[64];
	__u32 size = l4_tcp(l4, SYN_PORT, TCP_SYN, NULL, 0);
	__u64 shape = synproxy_total(SYNPROXY_STAT_SHAPE_DROP);
	__u64 dropped = stat_total(PRESET_SYNPROXY);

	reset_synproxy();
	CHECK(syn_v4_with_options(src, SYN_PORT) == XDP_DROP_RESULT);
	CHECK(syn_v4_with_options(src, SERVICE_PORT) == XDP_PASS_RESULT);
	CHECK(send_v4(src, IPPROTO_TCP, l4, size, IP_MF) == XDP_DROP_RESULT);
	CHECK(chain_v6(src6, NEXT_HOPOPTS, hop, sizeof(hop), l4, size) == XDP_DROP_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_SHAPE_DROP) == shape + 3);
	CHECK(stat_total(PRESET_SYNPROXY) == dropped + 3);

	/* Too long to walk: without l4_anomaly nothing else would look at it. */
	memset(chain, 0, sizeof(chain));
	for (int i = 0; i < 6; i++)
		chain[i * 8] = NEXT_DSTOPTS;
	chain[5 * 8] = IPPROTO_TCP;
	set_preset(PRESET_L4_ANOMALY, 0);
	CHECK(chain_v6(src6, NEXT_DSTOPTS, chain, 48, l4, size) == XDP_DROP_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_SHAPE_DROP) == shape + 4);

	synproxy.active = 0;
	push_synproxy();
	CHECK(chain_v6(src6, NEXT_DSTOPTS, chain, 48, l4, size) == XDP_PASS_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);
	CHECK(syn_v4_with_options(src, SYN_PORT) == XDP_PASS_RESULT);
	CHECK(chain_v6(src6, NEXT_HOPOPTS, hop, sizeof(hop), l4, size) == XDP_PASS_RESULT);
	reset_synproxy();
}

static void test_the_budget_caps_replies_to_unproven_sources(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.86"));
	__u64 dropped = stat_total(PRESET_SYNPROXY);
	__u64 budget = synproxy_total(SYNPROXY_STAT_BUDGET_DROP);
	struct frame in, out;
	int sent = 0;

	reset_synproxy();
	synproxy.synack_max_pps = 1;
	synproxy.synack_burst = 3;
	push_synproxy();
	for (int i = 0; i < 6; i++) {
		spec.sport = (__u16)(41000 + i);
		build_segment(&in, &spec);
		sent += run_out(&in, &out) == XDP_TX_RESULT;
	}
	CHECK(sent == 3);
	CHECK(stat_total(PRESET_SYNPROXY) == dropped + 3);
	CHECK(synproxy_total(SYNPROXY_STAT_BUDGET_DROP) == budget + 3);

	/* Lowering the burst takes effect at once, not after the tokens already saved. */
	synproxy.synack_max_pps = 1000;
	synproxy.synack_burst = 1000000;
	push_synproxy();
	usleep(12000); /* past a jiffy of the coarse clock, at any HZ */
	spec.sport = 41010;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	usleep(1100000);
	synproxy.synack_max_pps = 1;
	synproxy.synack_burst = 1;
	push_synproxy();
	sent = 0;
	for (int i = 0; i < 5; i++) {
		spec.sport = (__u16)(41020 + i);
		build_segment(&in, &spec);
		sent += run_out(&in, &out) == XDP_TX_RESULT;
	}
	CHECK(sent <= 2);
	reset_synproxy();
}

static void test_one_source_cannot_hold_the_whole_syn_ack_budget(void)
{
	struct syn_spec flood = linux_syn(v4("198.51.100.7")), client = linux_syn(v4("198.51.100.8"));
	struct frame in, out;
	int answered = 0, flood_answered = 0;

	reset_synproxy();
	synproxy.synack_max_pps = 1000;
	synproxy.synack_burst = 1000;
	push_synproxy();
	limits.syn_pps = 10;
	limits.syn_burst = 10;
	push_limits();

	for (int i = 0; i < 1000; i++) {
		flood.sport = (__u16)(30000 + i);
		build_segment(&in, &flood);
		flood_answered += run_out(&in, &out) == XDP_TX_RESULT;
	}
	CHECK(flood_answered < 600);
	CHECK(has_bucket(bucket_synproxy, flood.source));
	for (int i = 0; i < 100; i++) {
		client.sport = (__u16)(31000 + i);
		build_segment(&in, &client);
		answered += run_out(&in, &out) == XDP_TX_RESULT;
	}
	CHECK(answered >= 10);
	CHECK(!has_bucket(bucket_syn, flood.source));
	reset_limits();
	reset_synproxy();
}

static void test_an_empty_budget_drops_syns_without_metering_their_source(void)
{
	struct syn_spec spec = linux_syn(0);
	struct frame in, out;

	reset_synproxy();
	synproxy.synack_max_pps = 1;
	synproxy.synack_burst = 2;
	push_synproxy();
	limits.syn_pps = 10;
	limits.syn_burst = 10;
	push_limits();
	for (int i = 0; i < 2; i++) {
		spec.source = v4(i ? "198.51.100.21" : "198.51.100.20");
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	}
	spec.source = v4("198.51.100.22");
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_DROP_RESULT);
	CHECK(!has_bucket(bucket_synproxy, spec.source));
	reset_limits();
	reset_synproxy();
}

static void test_ipv6_validations_have_a_table_of_their_own(void)
{
	struct syn_spec spec = linux_syn(0);
	struct bucket_key key = { 0 };
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;
	struct frame in, out;

	reset_synproxy();
	spec.v6 = 1;
	spec.source6 = v6("2001:db8:77::1");
	memcpy(key.addr, &spec.source6, sizeof(key.addr));
	build_segment(&in, &spec);
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	bpf_map_delete_elem(syn_validated, &key);
	if (bpf_map_update_elem(syn_validated_v6, &key, &expires, BPF_ANY))
		abort();
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	bpf_map_delete_elem(syn_validated_v6, &key);
	reset_synproxy();
}

static int listener(int family)
{
	struct sockaddr_storage address = { 0 };
	socklen_t size;
	int fd = socket(family, SOCK_STREAM, 0), on = 1;

	if (family == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)&address;

		in->sin_family = AF_INET;
		in->sin_port = htons(SYN_PORT);
		in->sin_addr.s_addr = htonl(INADDR_ANY);
		size = sizeof(*in);
	} else {
		struct sockaddr_in6 *in = (struct sockaddr_in6 *)&address;

		in->sin6_family = AF_INET6;
		in->sin6_port = htons(SYN_PORT);
		in->sin6_addr = in6addr_any;
		size = sizeof(*in);
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
	}
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if (fd < 0 || bind(fd, (struct sockaddr *)&address, size) || listen(fd, 16)) {
		perror("listener");
		exit(1);
	}
	return fd;
}

/*
 * BPF_PROG_TEST_RUN is not at TC ingress, so the kfunc refuses even a valid cookie, which then
 * passes. What this proves is which ACKs reach the kfunc and which are dropped first.
 */
/* Without it (before 6.9) the TC program lets every ACK through to the kernel. */
static int kernel_completes_cookies(void)
{
	struct btf *vmlinux = btf__load_vmlinux_btf();
	int found = vmlinux &&
		    btf__find_by_name_kind(vmlinux, "bpf_sk_assign_tcp_reqsk", BTF_KIND_FUNC) >= 0;

	btf__free(vmlinux);
	return found;
}

static void test_only_valid_cookies_complete_a_handshake(void)
{
	struct syn_spec spec = linux_syn(v4("192.0.2.87"));
	__u64 counter = monotonic_ns() / SYN_COOKIE_PERIOD_NS;
	__u64 good = synproxy_total(SYNPROXY_STAT_COOKIE_OK) +
		     synproxy_total(SYNPROXY_STAT_ASSIGN_FAILED);
	__u64 bad = synproxy_total(SYNPROXY_STAT_COOKIE_BAD);
	int v4_listener = listener(AF_INET), v6_listener = listener(AF_INET6);
	struct frame in, out;
	struct synack reply;

	reset_synproxy();
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	reply = check_synack(&out, &spec);
	spec.ack = reply.seq + 1;
	spec.tsecr = reply.tsval;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_COOKIE_OK) +
		      synproxy_total(SYNPROXY_STAT_ASSIGN_FAILED) ==
	      good + 1);

	spec.ack = (reply.seq ^ 0x100) + 1;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);

	spec.ack = expected_cookie(&spec, counter - 1, 0) + 1; /* the previous step still counts */
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
	spec.ack = expected_cookie(&spec, counter - 2, 0) + 1; /* older ones have expired */
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);
	spec.ack = expected_cookie(&spec, counter, 1) + 1; /* slot 1 holds no key */
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_COOKIE_BAD) == bad + 3);

	spec.v6 = 1;
	spec.source6 = v6("2001:db8:87::1");
	spec.ack = expected_cookie(&spec, counter, 0) + 1;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
	spec.ack ^= 0x40;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);

	/* Without the proxy and past the grace period, no ACK is looked at. */
	synproxy.active = 0;
	synproxy.ack_until_ns = 0;
	push_synproxy();
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
	synproxy.ack_until_ns = monotonic_ns() + 60 * 1000000000ULL;
	push_synproxy();
	CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);
	reset_synproxy();

	/* XDP judges the same ACKs first, before the kernel builds an skb for them. */
	bad = synproxy_total(SYNPROXY_STAT_COOKIE_BAD);
	for (int v6_spec = 0; v6_spec < 2; v6_spec++) {
		spec.v6 = v6_spec;
		spec.ack = expected_cookie(&spec, counter, 0) + 1;
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
		spec.ack ^= 0x40;
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_DROP_RESULT);
	}
	CHECK(synproxy_total(SYNPROXY_STAT_COOKIE_BAD) == bad + 2);
	synproxy.handshake_ready = 0;
	push_synproxy();
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT); /* TC cannot complete a cookie: not judged */
	reset_synproxy();

	spec.flags = TCP_ACK | TCP_RST;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
	close(v4_listener);
	close(v6_listener);

	spec.flags = 0;
	build_segment(&in, &spec);
	CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT); /* nothing listens: not ours to judge */
	spec.flags = TCP_ACK;
	spec.ack ^= 0x40;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
}

/* A SYN-ACK of the kernel, from SYN_PORT back to the client. */
static void build_kernel_synack(struct frame *f, __u32 client)
{
	__u8 tcp[sizeof(struct tcphdr)] = { 0 };
	struct tcphdr *th = (struct tcphdr *)tcp;
	struct iphdr ip = { .version = 4, .ihl = 5, .ttl = 64, .protocol = 6 };

	th->source = htons(SYN_PORT);
	th->dest = htons(40000);
	th->doff = 5;
	tcp[13] = TCP_SYN | TCP_ACK;
	frame_ether(f, ETH_P_IP);
	ip.tot_len = htons(sizeof(ip) + sizeof(tcp));
	ip.saddr = v4("198.51.100.1");
	ip.daddr = client;
	frame_put(f, &ip, sizeof(ip));
	frame_put(f, tcp, sizeof(tcp));
}

static void test_the_egress_budget_meters_the_kernels_syn_acks(void)
{
	struct frame f;
	struct bucket_key key = { 0 };
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;
	__u64 drops = synproxy_total(SYNPROXY_STAT_EGRESS_DROP);
	__u32 client = v4("192.0.2.88");

	reset_synproxy();
	synproxy.active = 0;
	synproxy.synack_max_pps = 1;
	synproxy.synack_burst = 2;
	push_synproxy();
	build_kernel_synack(&f, client);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(run_tc(tc_egress, &f) == TC_SHOT_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_EGRESS_DROP) == drops + 1);

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &client, 4);
	if (bpf_map_update_elem(syn_validated, &key, &expires, BPF_ANY))
		abort();
	synproxy.validated_syn_pps = 1;
	synproxy.validated_syn_burst = 2;
	push_synproxy();
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	/* Past its cap a validated client falls back to the budget, which is spent. */
	CHECK(run_tc(tc_egress, &f) == TC_SHOT_RESULT);
	/* While XDP answers, it has held this client's SYNs to the cap already. */
	synproxy.active = 1;
	push_synproxy();
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	synproxy.active = 0;

	synproxy.synack_max_pps = 0;
	push_synproxy();
	build_kernel_synack(&f, v4("192.0.2.89"));
	for (int i = 0; i < 5; i++)
		CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	reset_synproxy();
}

static int fw_forwards_map;
static int fw_config_map, fw_ports_map, fw_src_map, fw_flows_map, proto_config_map, proto_stats_map;
static int bucket_proto;
static struct xdp_fw_config firewall;

#define SSH_PORT 22
#define HOST_PORT 40001

static void push_firewall(void)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(fw_config_map, &zero, &firewall, BPF_ANY))
		abort();
}

static void set_port(__u32 port, __u32 cell)
{
	if (bpf_map_update_elem(fw_ports_map, &port, &cell, BPF_ANY))
		abort();
}

static void clear_map(int fd, __u32 key_size)
{
	__u8 key[64], next[64];
	void *previous = NULL;

	while (!bpf_map_get_next_key(fd, previous, next)) {
		memcpy(key, next, key_size);
		bpf_map_delete_elem(fd, key);
		previous = NULL;
	}
}

static void reset_firewall(void)
{
	memset(&firewall, 0, sizeof(firewall));
	push_firewall();
	for (__u32 port = 0; port < PORT_SLOTS; port++) {
		__u32 cell = 0;

		bpf_map_update_elem(fw_ports_map, &port, &cell, BPF_ANY);
	}
	clear_map(fw_src_map, sizeof(struct fw_src_key));
	clear_map(fw_flows_map, sizeof(struct fw_flow_key));
	clear_map(fw_forwards_map, sizeof(struct fw_flow_key));
	clear_map(bucket_proto, sizeof(struct proto_bucket_key));
	for (__u32 kind = 0; kind < PROTO_KINDS; kind++) {
		struct xdp_proto_config off = { 0 };

		bpf_map_update_elem(proto_config_map, &kind, &off, BPF_ANY);
	}
}

static void enforce(__u32 mode)
{
	firewall.mode = mode;
	firewall.state = FW_STATE_ENFORCED;
	push_firewall();
	set_port(SSH_PORT, FW_PORT_TCP_ALWAYS);
}

static void put_fw_source(const char *addr, __u32 prefixlen, __u8 kind, __u16 port)
{
	struct fw_src_key key = { .prefixlen = FW_SRC_KEY_FIXED_BITS + 96 + prefixlen, .kind = kind,
				  .port = port };
	__u32 address = v4(addr);
	__u8 one = 1;

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &address, 4);
	if (bpf_map_update_elem(fw_src_map, &key, &one, BPF_ANY))
		abort();
}

static int tcp_ports_v4(__u32 source, __u16 sport, __u16 dport, __u8 flags)
{
	__u8 l4[64];
	__u32 size = l4_tcp(l4, dport, flags, NULL, 0);

	l4[0] = (__u8)(sport >> 8);
	l4[1] = (__u8)sport;
	return send_v4(source, 6, l4, size, NO_FRAGMENT);
}

static void test_the_firewall_filters_nothing_while_pending(void)
{
	reset_firewall();
	firewall.mode = FW_MODE_ALLOW_SELECTED;
	push_firewall();
	CHECK(tcp_v4(v4("192.0.2.150"), SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(udp_v4(v4("192.0.2.150"), CLIENT_PORT, 5353, "x", 1) == XDP_PASS_RESULT);
	reset_firewall();
}

static void test_allow_selected_opens_only_listed_ports(void)
{
	__u64 drops = stat_total(PRESET_FIREWALL);
	__u32 source = v4("192.0.2.151");
	__u8 gre[8] = { 0 };

	reset_firewall();
	enforce(FW_MODE_ALLOW_SELECTED);
	set_port(8080, FW_PORT_TCP);
	CHECK(tcp_v4(source, SSH_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(source, 8080, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(source, SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	CHECK(tcp_v4(source, SERVICE_PORT, TCP_RST, NULL, 0) == XDP_DROP_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 8080, "x", 1) == XDP_DROP_RESULT);
	CHECK(send_v4(source, 47, gre, sizeof(gre), NO_FRAGMENT) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_FIREWALL) == drops + 4);

	CHECK(icmp_v4(source, 8, 0, 0) == XDP_PASS_RESULT);
	firewall.icmp = FW_ICMP_DENY;
	push_firewall();
	CHECK(icmp_v4(source, 8, 0, 0) == XDP_DROP_RESULT);
	CHECK(icmp_v4(source, 3, 1, 0) == XDP_PASS_RESULT);
	CHECK(icmp_v6(v6("2001:db8:7::1"), 128, 0) == XDP_DROP_RESULT);
	reset_firewall();
}

static void test_deny_selected_closes_only_listed_ports(void)
{
	__u32 source = v4("192.0.2.152");

	reset_firewall();
	enforce(FW_MODE_DENY_SELECTED);
	set_port(53, FW_PORT_UDP);
	CHECK(udp_v4(source, CLIENT_PORT, 53, "x", 1) == XDP_DROP_RESULT);
	CHECK(tcp_v4(source, 53, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(source, SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	/* The SSH port is never closed, whatever the list says. */
	set_port(SSH_PORT, FW_PORT_TCP | FW_PORT_TCP_ALWAYS);
	CHECK(tcp_v4(source, SSH_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	reset_firewall();
}

static void test_a_scoped_rule_opens_a_port_to_its_sources_only(void)
{
	reset_firewall();
	enforce(FW_MODE_ALLOW_SELECTED);
	set_port(3306, FW_PORT_TCP_SCOPED);
	put_fw_source("10.8.0.0", 24, IPPROTO_TCP, 3306);
	CHECK(tcp_v4(v4("10.8.0.7"), 3306, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(v4("10.9.0.7"), 3306, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	CHECK(udp_v4(v4("10.8.0.7"), CLIENT_PORT, 3306, "x", 1) == XDP_DROP_RESULT);

	/* In deny_selected the same rule closes the port to those sources only. */
	enforce(FW_MODE_DENY_SELECTED);
	CHECK(tcp_v4(v4("10.8.0.7"), 3306, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	CHECK(tcp_v4(v4("10.9.0.7"), 3306, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	reset_firewall();
}

static void test_admin_and_trusted_sources_pass_every_rule(void)
{
	__u8 gre[8] = { 0 };

	reset_firewall();
	enforce(FW_MODE_ALLOW_SELECTED);
	put_fw_source("192.0.2.208", 28, FW_SRC_ADMIN, 0);
	CHECK(tcp_v4(v4("192.0.2.209"), SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(send_v4(v4("192.0.2.209"), 47, gre, sizeof(gre), NO_FRAGMENT) == XDP_PASS_RESULT);
	CHECK(tcp_v4(v4("192.0.2.230"), SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);

	put_cidr4("198.18.0.0", 16, CIDR_ACTION_TRUST, 0);
	CHECK(tcp_v4(v4("198.18.4.4"), SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	del_cidr4("198.18.0.0", 16);
	CHECK(tcp_v4(v4("198.18.4.4"), SERVICE_PORT, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	reset_firewall();
}

static void build_outbound(struct frame *f, __u32 remote, __u8 proto, __u16 local, __u16 port)
{
	struct iphdr ip = { .version = 4, .ihl = 5, .ttl = 64, .protocol = proto };
	__u8 l4[64];
	__u32 size;

	if (proto == IPPROTO_TCP) {
		size = l4_tcp(l4, port, TCP_SYN, NULL, 0);
		l4[0] = (__u8)(local >> 8);
		l4[1] = (__u8)local;
	} else {
		size = l4_udp(l4, local, port, "q", 1);
	}
	frame_ether(f, ETH_P_IP);
	ip.tot_len = htons((__u16)(sizeof(ip) + size));
	ip.saddr = v4("198.51.100.1");
	ip.daddr = remote;
	frame_put(f, &ip, sizeof(ip));
	frame_put(f, l4, size);
}

static void test_replies_pass_only_for_flows_the_host_opened(void)
{
	struct frame f;
	__u32 mirror = v4("192.0.2.240"), resolver = v4("192.0.2.253");

	reset_firewall();
	firewall.flows_ready = 1;
	enforce(FW_MODE_ALLOW_SELECTED);
	set_port(443, FW_PORT_TCP_ALWAYS | FW_PORT_UDP_ALWAYS);
	CHECK(tcp_ports_v4(mirror, 443, HOST_PORT, TCP_SYN | TCP_ACK) == XDP_DROP_RESULT);

	build_outbound(&f, mirror, IPPROTO_TCP, HOST_PORT, 443);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(tcp_ports_v4(mirror, 443, HOST_PORT, TCP_SYN | TCP_ACK) == XDP_PASS_RESULT);
	CHECK(tcp_ports_v4(mirror, 443, HOST_PORT, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(tcp_ports_v4(mirror, 443, HOST_PORT, TCP_SYN) == XDP_DROP_RESULT);
	CHECK(tcp_ports_v4(v4("192.0.2.241"), 443, HOST_PORT, TCP_ACK) == XDP_DROP_RESULT);
	CHECK(tcp_ports_v4(mirror, 80, HOST_PORT, TCP_ACK) == XDP_DROP_RESULT);

	build_outbound(&f, resolver, IPPROTO_UDP, 41000, 53);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(udp_v4(resolver, 53, 41000, "a", 1) == XDP_PASS_RESULT);
	CHECK(udp_v4(resolver, 53, 41001, "a", 1) == XDP_DROP_RESULT);

	/* Responses from an open port record nothing, so they open no way in. */
	build_outbound(&f, v4("192.0.2.242"), IPPROTO_TCP, 443, CLIENT_PORT);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(tcp_ports_v4(v4("192.0.2.242"), CLIENT_PORT, 443, TCP_ACK) == XDP_PASS_RESULT);
	{
		struct fw_flow_key key = { .remote_port = CLIENT_PORT, .local_port = 443,
					   .proto = IPPROTO_TCP };
		__u32 remote = v4("192.0.2.242");
		__u64 seen;

		key.remote[10] = key.remote[11] = 0xff;
		memcpy(&key.remote[12], &remote, 4);
		CHECK(bpf_map_lookup_elem(fw_flows_map, &key, &seen) != 0);
	}
	reset_firewall();
}

static void test_forwarded_flows_stay_out_of_the_hosts_own(void)
{
	__u32 server = v4("192.0.2.243");
	struct fw_flow_key key = { .remote_port = 443, .local_port = HOST_PORT, .proto = IPPROTO_TCP };
	struct frame f;
	__u64 seen;

	reset_firewall();
	firewall.flows_ready = 1;
	enforce(FW_MODE_ALLOW_SELECTED);
	key.remote[10] = key.remote[11] = 0xff;
	memcpy(&key.remote[12], &server, 4);
	build_outbound(&f, server, IPPROTO_TCP, HOST_PORT, 443);
	CHECK(run_tc_from(tc_egress, &f, 1) == TC_OK_RESULT);
	CHECK(bpf_map_lookup_elem(fw_flows_map, &key, &seen) != 0);
	/* What a container or a network behind this host opened is answered all the same. */
	CHECK(tcp_ports_v4(server, 443, HOST_PORT, TCP_SYN | TCP_ACK) == XDP_PASS_RESULT);
	reset_firewall();
}

static void test_without_flows_replies_pass_into_the_ephemeral_range(void)
{
	__u32 remote = v4("192.0.2.244");

	reset_firewall();
	firewall.ephemeral_low = 32768;
	firewall.ephemeral_high = 60999;
	enforce(FW_MODE_ALLOW_SELECTED);
	CHECK(tcp_ports_v4(remote, 443, HOST_PORT, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(tcp_ports_v4(remote, 443, HOST_PORT, TCP_SYN) == XDP_DROP_RESULT);
	CHECK(tcp_ports_v4(remote, 443, 5000, TCP_ACK) == XDP_DROP_RESULT);
	CHECK(udp_v4(remote, 53, 41000, "a", 1) == XDP_PASS_RESULT);
	CHECK(udp_v4(remote, 123, 41000, "a", 1) == XDP_PASS_RESULT);
	CHECK(udp_v4(remote, 1900, 41000, "a", 1) == XDP_DROP_RESULT);
	reset_firewall();
}

static __u64 proto_total(__u32 kind, __u32 reason)
{
	__u32 slot = PROTO_STAT(kind, reason);
	int cpus = libbpf_num_possible_cpus();
	__u64 values[cpus > 0 ? cpus : 1], total = 0;

	if (bpf_map_lookup_elem(proto_stats_map, &slot, values))
		abort();
	for (int i = 0; i < cpus; i++)
		total += values[i];
	return total;
}

static void declare(__u32 port, __u32 kind, int udp, const struct xdp_proto_config *config)
{
	__u32 cell = udp ? (FW_PORT_UDP_ALWAYS | (kind << FW_PORT_UDP_KIND_SHIFT)) :
			   (FW_PORT_TCP_ALWAYS | (kind << FW_PORT_TCP_KIND_SHIFT));

	if (bpf_map_update_elem(proto_config_map, &kind, config, BPF_ANY))
		abort();
	set_port(port, cell);
	firewall.protocols = 1;
	push_firewall();
}

static void wireguard_message(__u8 *out, __u8 type, __u32 size)
{
	memset(out, 0, size);
	out[0] = type;
}

static void test_wireguard_takes_only_its_own_messages(void)
{
	struct xdp_proto_config config = { .rate_milli = 2 * 1000, .burst = 2 };
	__u8 message[256];
	__u32 peer = v4("192.0.2.160");

	reset_firewall();
	declare(51820, PROTO_WIREGUARD, 1, &config);
	wireguard_message(message, 2, 92);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 92) == XDP_PASS_RESULT);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 93) == XDP_DROP_RESULT);
	wireguard_message(message, 4, 48);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 48) == XDP_PASS_RESULT);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 40) == XDP_DROP_RESULT);
	message[1] = 1;
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 48) == XDP_DROP_RESULT);
	wireguard_message(message, 9, 64);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 64) == XDP_DROP_RESULT);
	CHECK(proto_total(PROTO_WIREGUARD, PROTO_REASON_SHAPE) >= 4);

	wireguard_message(message, 1, 148);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 148) == XDP_PASS_RESULT);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 148) == XDP_PASS_RESULT);
	CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 148) == XDP_DROP_RESULT);
	CHECK(proto_total(PROTO_WIREGUARD, PROTO_REASON_RATE) >= 1);
	/* Transport data is no initiation and is never metered here. */
	wireguard_message(message, 4, 48);
	for (int i = 0; i < 5; i++)
		CHECK(udp_v4(peer, CLIENT_PORT, 51820, message, 48) == XDP_PASS_RESULT);
	/* A port without a declared service is not judged as WireGuard. */
	CHECK(udp_v4(peer, CLIENT_PORT, 51821, message, 3) == XDP_PASS_RESULT);

	config.flags = PROTO_FLAG_PEERS;
	declare(51820, PROTO_WIREGUARD, 1, &config);
	put_fw_source("198.18.7.0", 24, FW_SRC_WG_PEER, 51820);
	wireguard_message(message, 1, 148);
	CHECK(udp_v4(v4("198.18.7.3"), CLIENT_PORT, 51820, message, 148) == XDP_PASS_RESULT);
	CHECK(udp_v4(v4("198.18.8.3"), CLIENT_PORT, 51820, message, 148) == XDP_DROP_RESULT);
	reset_firewall();
}

static __u32 dns_query(__u8 *out, __u8 flags_high, __u16 qdcount, __u16 qtype)
{
	static const __u8 name[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
	__u32 size = 12;

	memset(out, 0, 64);
	out[0] = 0x12;
	out[2] = flags_high;
	out[4] = (__u8)(qdcount >> 8);
	out[5] = (__u8)qdcount;
	memcpy(out + size, name, sizeof(name));
	size += sizeof(name);
	out[size++] = (__u8)(qtype >> 8);
	out[size++] = (__u8)qtype;
	out[size++] = 0;
	out[size++] = 1;
	return size;
}

static void test_dns_takes_queries_and_refuses_reflection(void)
{
	struct xdp_proto_config config = { .rate_milli = 3 * 1000, .burst = 3,
					   .flags = PROTO_FLAG_DROP_ANY };
	__u8 query[64];
	__u32 client = v4("192.0.2.170"), size;

	reset_firewall();
	set_preset(PRESET_ANTI_AMP, 1);
	declare(53, PROTO_DNS, 1, &config);
	size = dns_query(query, 0x01, 1, 1);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_PASS_RESULT);
	size = dns_query(query, 0x81, 1, 1);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	CHECK(proto_total(PROTO_DNS, PROTO_REASON_REFLECTION) >= 1);
	size = dns_query(query, 0x01, 2, 1);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	size = dns_query(query, 0x01 | (2 << 3), 1, 1);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, 6) == XDP_DROP_RESULT);
	size = dns_query(query, 0x01, 1, 255);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	size = dns_query(query, 0x01, 1, 28);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_PASS_RESULT);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_PASS_RESULT);
	CHECK(udp_v4(client, CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	CHECK(proto_total(PROTO_DNS, PROTO_REASON_RATE) >= 1);
	/* Queries come from ephemeral ports, which anti-amplification leaves alone, and a reply from
	 * port 53 into the declared port is refused by both. */
	size = dns_query(query, 0x81, 1, 28);
	CHECK(udp_v4(v4("192.0.2.171"), 53, 53, query, size) == XDP_DROP_RESULT);
	size = dns_query(query, 0x01, 1, 28);

	config.flags = 0;
	declare(53, PROTO_DNS_RESOLVER, 1, &config);
	put_fw_source("10.20.0.0", 16, FW_SRC_DNS_CLIENT, 53);
	CHECK(udp_v4(v4("10.20.1.1"), CLIENT_PORT, 53, query, size) == XDP_PASS_RESULT);
	CHECK(udp_v4(v4("10.21.1.1"), CLIENT_PORT, 53, query, size) == XDP_DROP_RESULT);
	CHECK(proto_total(PROTO_DNS_RESOLVER, PROTO_REASON_SOURCE) >= 1);
	reset_firewall();
}

static void test_ssh_meters_new_connections_and_bans_a_lasting_excess(void)
{
	struct xdp_proto_config config = { .rate_milli = 12 * 1000 / 60, .burst = 2, .ban_after = 3,
					   .ban_window_secs = 60, .ban_secs = 600 };
	__u32 attacker = v4("192.0.2.180");
	struct ban_entry ban;
	__u32 key = attacker;

	reset_firewall();
	declare(SSH_PORT, PROTO_SSH, 0, &config);
	CHECK(tcp_v4(attacker, SSH_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(attacker, SSH_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(attacker, SSH_PORT, TCP_SYN, NULL, 0) == XDP_DROP_RESULT);
	/* Segments of an open session are not new connections. */
	CHECK(tcp_v4(attacker, SSH_PORT, TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
	CHECK(bpf_map_lookup_elem(auto4, &key, &ban) != 0);
	for (int i = 0; i < 4; i++)
		tcp_v4(attacker, SSH_PORT, TCP_SYN, NULL, 0);
	CHECK(bpf_map_lookup_elem(auto4, &key, &ban) == 0 && ban.cause == PRESET_PROTOCOL &&
	      (ban.flags & BAN_FLAG_AUTO));
	CHECK(tcp_v4(attacker, 443, TCP_ACK, NULL, 0) == XDP_DROP_RESULT);
	bpf_map_delete_elem(auto4, &key);

	put_cidr4("192.0.2.181", 32, CIDR_ACTION_TRUST, 0);
	for (int i = 0; i < 6; i++)
		CHECK(tcp_v4(v4("192.0.2.181"), SSH_PORT, TCP_SYN, NULL, 0) == XDP_PASS_RESULT);
	del_cidr4("192.0.2.181", 32);
	reset_firewall();
}

/* An attacker rotates the addresses of one IPv6 network for free, so it is one source. */
static void test_ssh_meters_and_bans_an_ipv6_network(void)
{
	struct xdp_proto_config config = { .rate_milli = 12 * 1000 / 60, .burst = 2, .ban_after = 3,
					   .ban_window_secs = 60, .ban_secs = 600 };
	struct in6_addr source = v6("2001:db8:22:1::"), network = source;
	struct ban_entry ban;
	__u8 syn[64], ack[64];
	__u32 syn_size = l4_tcp(syn, SSH_PORT, TCP_SYN, NULL, 0);
	__u32 ack_size = l4_tcp(ack, 443, TCP_ACK, NULL, 0);
	int passed = 0;

	reset_firewall();
	limits.v6_ban_prefix = 64;
	push_limits();
	declare(SSH_PORT, PROTO_SSH, 0, &config);
	for (int i = 1; i <= 8; i++) {
		source.s6_addr[15] = i;
		passed += send_v6(source, IPPROTO_TCP, syn, syn_size) == XDP_PASS_RESULT;
	}
	CHECK(passed == 2);
	CHECK(bpf_map_lookup_elem(auto6, &network, &ban) == 0 && ban.cause == PRESET_PROTOCOL &&
	      ban.flags == (BAN_FLAG_AUTO | BAN_FLAG_PREFIX) && ban.prefixlen == 64);
	source.s6_addr[15] = 0x99;
	CHECK(send_v6(source, IPPROTO_TCP, ack, ack_size) == XDP_DROP_RESULT);
	CHECK(send_v6(v6("2001:db8:22:2::1"), IPPROTO_TCP, ack, ack_size) == XDP_PASS_RESULT);
	bpf_map_delete_elem(auto6, &network);
	reset_limits();
	reset_firewall();
}

static int capture_config_map, capture_ring;

struct captured {
	int count;
	struct capture_record last;
};

static int on_record(void *ctx, void *data, size_t size)
{
	struct captured *seen = ctx;

	if (size >= sizeof(seen->last))
		memcpy(&seen->last, data, sizeof(seen->last));
	seen->count++;
	return 0;
}

static void set_capture(__u32 which, __u32 preset, __u8 proto, __u16 port, __u32 sample, __u64 max_pps)
{
	struct xdp_capture_config config = { .enabled = 1, .which = which, .preset = preset,
					     .proto = proto, .port = port, .sample_one_in = sample,
					     .max_pps = max_pps };
	__u32 zero = 0;

	if (bpf_map_update_elem(capture_config_map, &zero, &config, BPF_ANY))
		abort();
}

static void stop_capture(void)
{
	struct xdp_capture_config off = { 0 };
	__u32 zero = 0;

	bpf_map_update_elem(capture_config_map, &zero, &off, BPF_ANY);
}

static void test_a_capture_takes_what_its_filters_name(void)
{
	struct captured seen = { 0 };
	struct ring_buffer *ring = ring_buffer__new(capture_ring, on_record, &seen, NULL);
	__u32 banned = v4("192.0.2.190"), clean = v4("192.0.2.191");
	__u64 expires = monotonic_ns() + 60 * 1000000000ULL;

	if (!ring)
		abort();
	put_ban4(banned, expires, PRESET_MANUAL);

	stop_capture();
	packet_v4(banned);
	ring_buffer__consume(ring);
	CHECK(seen.count == 0);

	set_capture(CAPTURE_DROPPED, 0, 0, 0, 0, 0);
	CHECK(packet_v4(banned) == XDP_DROP_RESULT);
	CHECK(packet_v4(clean) == XDP_PASS_RESULT);
	ring_buffer__consume(ring);
	CHECK(seen.count == 1);
	CHECK(seen.last.dropped == 1 && seen.last.slot == PRESET_MANUAL);
	CHECK(seen.last.caplen > 34 && seen.last.caplen <= CAPTURE_BYTES && seen.last.len == seen.last.caplen);
	CHECK(!memcmp(&seen.last.data[26], &banned, 4));

	seen.count = 0;
	set_capture(CAPTURE_PASSED, 0, IPPROTO_UDP, SERVICE_PORT, 0, 0);
	packet_v4(clean);
	packet_v4(banned);
	CHECK(tcp_v4(clean, SERVICE_PORT, TCP_ACK, NULL, 0) == XDP_PASS_RESULT);
	ring_buffer__consume(ring);
	CHECK(seen.count == 1 && seen.last.dropped == 0 && seen.last.slot == STAT_PASSED);

	seen.count = 0;
	set_capture(CAPTURE_DROPPED | CAPTURE_PASSED, PRESET_GEOBLOCK, 0, 0, 0, 0);
	packet_v4(banned);
	packet_v4(clean);
	ring_buffer__consume(ring);
	CHECK(seen.count == 0);

	seen.count = 0;
	set_capture(CAPTURE_DROPPED, 0, 0, 0, 3, 0);
	for (int i = 0; i < 9; i++)
		packet_v4(banned);
	ring_buffer__consume(ring);
	CHECK(seen.count == 3);

	seen.count = 0;
	set_capture(CAPTURE_DROPPED, 0, 0, 0, 0, 2);
	for (int i = 0; i < 20; i++)
		packet_v4(banned);
	ring_buffer__consume(ring);
	CHECK(seen.count >= 1 && seen.count <= 3);

	stop_capture();
	bpf_map_delete_elem(ban4, &banned);
	ring_buffer__free(ring);
}

/* The vector both implementations are held to: see quic_cid_matches_the_datapath in quic.rs. */
static const __u8 quic_vector_cid[QUIC_CID_LEN] = { 0x81, 0x22, 0x33, 0x44, 0x76, 0xa9, 0xe9, 0x1f };

static void set_quic(int enabled, __u64 initial_pps, __u64 unknown_pps)
{
	struct xdp_quic_config quic = { .enabled = (__u32)enabled, .ports = { 443, 8443 },
					.initial_pps = initial_pps, .initial_burst = initial_pps,
					.unknown_version_pps = unknown_pps,
					.unknown_version_burst = unknown_pps };
	__u32 zero = 0;

	if (bpf_map_update_elem(quic_map, &zero, &quic, BPF_ANY))
		abort();
}

static void set_quic_keys(int keyed)
{
	struct siphash_key none = { 0 }, key = { TEST_K0, TEST_K1 };
	__u32 zero = 0, one = 1;

	if (bpf_map_update_elem(quic_keys, &zero, &none, BPF_ANY) ||
	    bpf_map_update_elem(quic_keys, &one, keyed ? &key : &none, BPF_ANY))
		abort();
}

static void test_quic_tags_match_the_shared_vector(void)
{
	CHECK(quic_cid_tag(TEST_K0, TEST_K1, quic_vector_cid) == 0x1fe9a976);
}

static __u32 quic_short(__u8 *out, const __u8 *cid, __u32 size)
{
	memset(out, 0, size);
	out[0] = 0x40;
	memcpy(out + 1, cid, QUIC_CID_LEN);
	return size;
}

static __u32 quic_long(__u8 *out, __u8 first, __u32 version, __u8 dcid_length, const __u8 *dcid,
		       __u32 size)
{
	quic_long_header(out, first, version, dcid_length, size);
	if (dcid)
		memcpy(out + 6, dcid, dcid_length);
	return size;
}

static void test_short_headers_need_a_connection_id_we_issued(void)
{
	__u32 src = v4("192.0.2.90");
	__u8 q[1200], forged[QUIC_CID_LEN];

	set_quic(1, 0, 0);
	set_quic_keys(1);
	quic_short(q, quic_vector_cid, 64);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 8443, q, 64) == XDP_PASS_RESULT);
	q[0] = 0x00; /* RFC 9287: the fixed bit may be cleared */
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT);

	memcpy(forged, quic_vector_cid, sizeof(forged));
	forged[7] ^= 1;
	quic_short(q, forged, 64);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 9443, q, 64) == XDP_PASS_RESULT); /* not a QUIC port */
	memcpy(forged, quic_vector_cid, sizeof(forged));
	forged[0] &= 0x7f; /* names slot 0, which holds no key */
	quic_short(q, forged, 64);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 0) == XDP_DROP_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 5) == XDP_DROP_RESULT);

	set_quic_keys(0); /* before L7 has issued a key, nothing is checked */
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT);
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 0) == XDP_PASS_RESULT);
	set_quic(0, 0, 0);
}

static void test_long_headers_are_checked_by_type(void)
{
	__u32 src = v4("192.0.2.91");
	__u8 q[1200], random_dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

	set_quic(1, 0, 0);
	set_quic_keys(1);
	quic_long(q, 0xc0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* client's Initial */
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1199) == XDP_DROP_RESULT);
	quic_long(q, 0xc0, 1, 4, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT); /* short, not ours */
	quic_long(q, 0xc0, 1, 21, NULL, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT);

	quic_long(q, 0xe0, 1, 8, quic_vector_cid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* v1 Handshake */
	quic_long(q, 0xf0, 0x6b3343cf, 8, quic_vector_cid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT); /* v2 Handshake */
	quic_long(q, 0xe0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);
	quic_long(q, 0xe0, 1, 4, quic_vector_cid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);

	quic_long(q, 0xd0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 300) == XDP_PASS_RESULT); /* v1 0-RTT */
	quic_long(q, 0xf0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 300) == XDP_DROP_RESULT); /* v1 Retry */
	quic_long(q, 0xc0, 0x6b3343cf, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 300) == XDP_DROP_RESULT); /* v2 Retry */
	quic_long(q, 0xd0, 0x6b3343cf, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* v2 Initial */

	quic_long(q, 0xc0, 0, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT); /* Version Negotiation */
	quic_long(q, 0xc0, 0xfaceb002, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT); /* unknown, rate 0 */

	set_quic_keys(0);
	quic_long(q, 0xc0, 1, 4, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* 5.3: after a Retry */
	quic_long(q, 0xe0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT);
	set_quic(0, 0, 0);
}

static void test_a_connection_id_is_metered_across_sources(void)
{
	struct quic_cid_key key;
	struct xdp_quic_config quic;
	__u8 q[1200], random_dcid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
	__u32 zero = 0;
	__u64 dropped = stat_total(PRESET_QUIC_ANOMALY);

	set_quic(1, 0, 0);
	set_quic_keys(1);
	if (bpf_map_lookup_elem(quic_map, &zero, &quic))
		abort();
	quic.cid_pps = 1;
	quic.cid_burst = 3;
	if (bpf_map_update_elem(quic_map, &zero, &quic, BPF_ANY))
		abort();
	memcpy(key.cid, quic_vector_cid, sizeof(key.cid));
	bpf_map_delete_elem(bucket_quic_cid, &key);

	/* A CID read from one handshake and replayed from spoofed sources shares one budget. */
	quic_short(q, quic_vector_cid, 64);
	for (__u32 i = 1; i <= 3; i++)
		CHECK(udp_v4(htonl(ntohl(v4("198.18.75.0")) + i), CLIENT_PORT, 443, q, 64) ==
		      XDP_PASS_RESULT);
	CHECK(udp_v4(v4("198.18.75.9"), CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);
	quic_long(q, 0xe0, 1, 8, quic_vector_cid, sizeof(q));
	CHECK(udp_v4(v4("198.18.75.10"), CLIENT_PORT, 443, q, 64) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_QUIC_ANOMALY) == dropped + 2);

	/* A client's own DCID is metered per source as before, not per CID. */
	quic_long(q, 0xc0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(v4("198.18.75.11"), CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT);

	/* A zero in the map means the built-in cap, never none. */
	quic.cid_pps = 0;
	quic.cid_burst = 0;
	if (bpf_map_update_elem(quic_map, &zero, &quic, BPF_ANY))
		abort();
	bpf_map_delete_elem(bucket_quic_cid, &key);
	quic_short(q, quic_vector_cid, 64);
	CHECK(udp_v4(v4("198.18.75.12"), CLIENT_PORT, 443, q, 64) == XDP_PASS_RESULT);
	set_quic_keys(0);
	set_quic(0, 0, 0);
}

static void test_initials_and_unknown_versions_are_metered_per_source(void)
{
	__u32 src = v4("192.0.2.92"), other = v4("192.0.2.93");
	__u8 q[1200], random_dcid[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
	int passed = 0;

	set_quic(1, 2, 1);
	set_quic_keys(1);
	quic_long(q, 0xc0, 1, 8, random_dcid, sizeof(q));
	for (int i = 0; i < 4; i++)
		passed += udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT;
	CHECK(passed == 2);
	quic_long(q, 0xd0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 300) == XDP_DROP_RESULT); /* 0-RTT shares it */
	quic_long(q, 0xc0, 1, 8, quic_vector_cid, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT); /* our DCID is free */
	quic_long(q, 0xc0, 1, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(other, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT);

	quic_long(q, 0xc0, 0xfaceb002, 8, random_dcid, sizeof(q));
	CHECK(udp_v4(other, CLIENT_PORT, 443, q, 1200) == XDP_PASS_RESULT);
	CHECK(udp_v4(other, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT);
	set_quic(0, 0, 0);
	set_quic_keys(0);
}

static double ns_per_packet(struct frame *f)
{
	LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = f->bytes, .data_size_in = f->size,
		    .repeat = 2000000);

	if (bpf_prog_test_run_opts(program, &opts))
		abort();
	return (double)opts.duration;
}

/*
 * Prints what the hint costs and saves a source that no rule matches. The source sits among the
 * prefixes, where a miss walks deepest. One packet repeated keeps every cache line warm, so this
 * understates the trie under a flood of scattered sources. Timings under KVM are only a guide.
 */
static void measure_the_trie_and_the_hint(void)
{
	enum { PREFIXES = 200000 };
	struct cidr_rule rule = { .action = CIDR_ACTION_DROP, .preset_id = PRESET_GEOBLOCK };
	__u8 l4[64];
	__u32 size = l4_tcp(l4, SERVICE_PORT, TCP_ACK, NULL, 0);
	struct frame f;
	double empty, loaded[2], skipped[2], both[2];
	__u32 seed = 12345;

	set_preset(PRESET_BYTE_RATE, 0);
	frame_ether(&f, ETH_P_IP);
	frame_v4(&f, v4("11.200.200.200"), IPPROTO_TCP, l4, size, NO_FRAGMENT);
	empty = ns_per_packet(&f);

	for (int i = 0; i < PREFIXES; i++) {
		struct cidr_key_v4 key = { .prefixlen = 32 };

		seed = seed * 1664525 + 1013904223;
		key.addr = htonl(0x0b000000 | (seed >> 8));
		if (key.addr == v4("11.200.200.200"))
			continue;
		if (bpf_map_update_elem(cidr4, &key, &rule, BPF_ANY))
			abort();
	}
	for (int round = 0; round < 2; round++) {
		set_hint_lease(0);
		loaded[round] = ns_per_packet(&f);
		set_hint_lease(monotonic_ns() + 600 * 1000000000ULL);
		set_hint_bit("11.200.200.0", 0);
		skipped[round] = ns_per_packet(&f);
		set_hint_bit("11.200.200.0", 1);
		both[round] = ns_per_packet(&f);
	}
	set_hint_lease(0);
	set_preset(PRESET_BYTE_RATE, 1);
	printf("ns/packet, unmatched source: %.0f empty trie; %d prefixes: trie %.0f/%.0f, "
	       "hint skips it %.0f/%.0f, hint then trie %.0f/%.0f\n",
	       empty, PREFIXES, loaded[0], loaded[1], skipped[0], skipped[1], both[0], both[1]);
}

#include "stages_test.h"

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
	if (object && (bpf_map__set_max_entries(bpf_object__find_map_by_name(object, "xdp_autoban_v4"),
						AUTOBAN_TEST_ENTRIES) ||
		       bpf_map__set_max_entries(bpf_object__find_map_by_name(object, "xdp_autoban_v6"),
						AUTOBAN_TEST_ENTRIES))) {
		fprintf(stderr, "cannot size the auto-ban maps\n");
		return 1;
	}
	if (!object || bpf_object__load(object)) {
		fprintf(stderr, "cannot load %s\n", argv[1]);
		return 1;
	}

	program = bpf_program__fd(bpf_object__find_program_by_name(object, "xdp_filter"));
	ban4 = map_fd(object, "xdp_banlist_v4");
	ban6 = map_fd(object, "xdp_banlist_v6");
	cidr4 = map_fd(object, "xdp_cidr_v4");
	cidr6 = map_fd(object, "xdp_cidr_v6");
	cidr4_alt = map_fd(object, "xdp_cidr_v4" CIDR_ALT_SUFFIX);
	cidr6_alt = map_fd(object, "xdp_cidr_v6" CIDR_ALT_SUFFIX);
	cidr4_active = map_fd(object, "xdp_cidr_v4" CIDR_ACTIVE_SUFFIX);
	cidr6_active = map_fd(object, "xdp_cidr_v6" CIDR_ACTIVE_SUFFIX);
	config = map_fd(object, "xdp_presets_config");
	stats = map_fd(object, "xdp_stats");
	amp_ports = map_fd(object, "xdp_amp_ports");
	limits_map = map_fd(object, "xdp_limits");
	tc_ingress = bpf_program__fd(bpf_object__find_program_by_name(object, "tc_synproxy_ingress"));
	tc_egress = bpf_program__fd(bpf_object__find_program_by_name(object, "tc_synproxy_egress"));
	synproxy_map = map_fd(object, "xdp_synproxy_config");
	synproxy_keys = map_fd(object, "xdp_synproxy_keys");
	synproxy_ports = map_fd(object, "xdp_synproxy_ports");
	synproxy_stats = map_fd(object, "xdp_synproxy_stats");
	syn_validated = map_fd(object, "xdp_syn_validated_v4");
	syn_validated_v6 = map_fd(object, "xdp_syn_validated");
	auto4 = map_fd(object, "xdp_autoban_v4");
	auto6 = map_fd(object, "xdp_autoban_v6");
	bucket_synproxy = map_fd(object, "xdp_bucket_synproxy");
	synack_budget = map_fd(object, "xdp_synack_budget");
	icmp_budget = map_fd(object, "xdp_icmp_budget");
	quic_map = map_fd(object, "xdp_quic_config");
	quic_keys = map_fd(object, "xdp_quic_keys");
	hint_state = map_fd(object, "xdp_cidr_hint_state");
	bucket_syn = map_fd(object, "xdp_bucket_syn");
	bucket_bytes = map_fd(object, "xdp_bucket_rate");
	bucket_quic_cid = map_fd(object, "xdp_bucket_quic_cid");
	guard_map = map_fd(object, "xdp_source_guard");
	strikes = map_fd(object, "xdp_strikes");
	fw_config_map = map_fd(object, "xdp_fw_config");
	fw_ports_map = map_fd(object, "xdp_fw_ports");
	fw_src_map = map_fd(object, "xdp_fw_src_rules");
	fw_flows_map = map_fd(object, "xdp_fw_flows");
	fw_forwards_map = map_fd(object, "xdp_fw_forwards");
	proto_config_map = map_fd(object, "xdp_proto_config");
	proto_stats_map = map_fd(object, "xdp_proto_stats");
	bucket_proto = map_fd(object, "xdp_bucket_proto");
	capture_config_map = map_fd(object, "xdp_capture_config");
	capture_ring = map_fd(object, "xdp_capture");
	hint_words = mmap(NULL, CIDR_V4_HINT_WORDS * sizeof(__u64), PROT_READ | PROT_WRITE, MAP_SHARED,
			  map_fd(object, "xdp_cidr_v4_hint"), 0);
	if (hint_words == MAP_FAILED) {
		perror("mapping xdp_cidr_v4_hint");
		return 1;
	}
	hint_words6 = mmap(NULL, CIDR_V6_HINT_WORDS * sizeof(__u64), PROT_READ | PROT_WRITE,
			   MAP_SHARED, map_fd(object, "xdp_cidr_v6_hint"), 0);
	if (hint_words6 == MAP_FAILED) {
		perror("mapping xdp_cidr_v6_hint");
		return 1;
	}

	for (__u32 id = PRESET_DITCHDDOS; id <= PRESET_MANUAL_BLOCK; id++)
		set_preset(id, 1);
	reset_limits();
	list_port(443, 1);

	test_clean_traffic_passes();
	test_malformed_frames_drop();
	test_non_ip_passes();
	test_bans_count_their_own_drops();
	test_a_flooded_ban_counts_by_sampling();
	test_a_prefix_ban_covers_its_whole_network();
	test_expired_bans_stop_dropping();
	test_a_short_ban_expires_while_it_is_being_enforced();
	test_permanent_bans_never_expire();
	test_disabling_a_preset_stops_only_that_preset();
	test_an_unknown_ban_preset_drops_nothing();
	test_cidr_presets_gate_their_prefixes();
	test_a_longer_whitelist_prefix_beats_a_block();
	test_the_whitelist_is_checked_before_the_banlist();
	test_a_cidr_block_ignores_the_banlist_counter();
	test_trust_skips_lists_and_bans_but_not_the_checks();
	test_trust_skips_ipv6_prefix_bans_but_not_the_checks();
	test_manual_blocks_drop_and_count_in_their_own_cell();
	test_the_hint_is_trusted_only_while_its_lease_runs();
	test_the_v6_hint_covers_global_unicast_only();
	test_a_switch_replaces_the_whole_set_at_once();
	test_a_real_hello_passes();
	test_a_post_quantum_hello_spanning_segments_passes();
	test_a_hello_with_impossible_fields_drops();
	test_ciphertext_resembling_a_hello_is_never_judged();
	test_quic_initials_must_be_padded();
	test_legitimate_quic_is_left_alone();
	test_reflected_floods_drop_but_replies_pass();
	test_strict_anti_amp_trusts_only_whitelisted_servers();
	test_impossible_tcp_flags_drop();
	test_a_transport_header_must_fit_its_ip_length();
	test_syn_bucket_meters_bare_syns_per_source();
	test_a_bucket_refills_with_time();
	test_a_bucket_keeps_its_rate_when_cpus_race();
	test_reflected_syn_acks_drop();
	test_byte_rate_charges_by_size();
	test_buckets_key_on_the_configured_prefix();
	test_the_packet_rate_meters_every_protocol();
	test_a_source_that_keeps_flooding_is_banned();
	test_an_auto_ban_keeps_an_existing_ban_and_spares_trusted_sources();
	test_an_auto_ban_replaces_an_expired_ban();
	test_echo_and_fragment_floods_are_metered_but_never_banned();
	test_an_ipv6_flood_is_banned_by_its_client_prefix();
	test_a_full_auto_ban_table_never_evicts_an_operator_ban();
	test_echo_is_metered_and_routing_tricks_drop();
	test_echo_from_many_sources_shares_one_budget();
	test_path_mtu_and_neighbour_discovery_survive_a_tight_budget();
	test_path_mtu_messages_below_the_floor_drop();
	test_fragment_attacks_drop_and_real_fragments_pass();
	test_extension_headers_cannot_hide_the_transport_header();
	test_abusive_extension_chains_drop();
	test_vlan_tags_cannot_bypass_the_filter();
	test_a_syn_becomes_its_syn_ack();
	test_options_without_timestamps_are_lost();
	test_timestamps_carry_ecn_and_the_missing_wscale();
	test_ipv6_and_vlan_syns_are_answered();
	test_the_proxy_leaves_what_it_does_not_own();
	test_validated_sources_reach_the_kernel();
	test_a_validated_source_skips_the_proxy_only_up_to_its_cap();
	test_the_proxy_answers_trusted_sources();
	test_a_syn_flood_is_answered_without_touching_a_bucket();
	test_the_budget_caps_replies_to_unproven_sources();
	test_one_source_cannot_hold_the_whole_syn_ack_budget();
	test_an_empty_budget_drops_syns_without_metering_their_source();
	test_ipv6_validations_have_a_table_of_their_own();
	test_the_budget_keeps_its_rate_when_cpus_race();
	test_syns_the_proxy_cannot_rebuild_drop_while_it_answers();
	if (kernel_completes_cookies())
		test_only_valid_cookies_complete_a_handshake();
	else
		puts("skip test_only_valid_cookies_complete_a_handshake (needs 6.9)");
	test_the_egress_budget_meters_the_kernels_syn_acks();
	test_the_firewall_filters_nothing_while_pending();
	test_allow_selected_opens_only_listed_ports();
	test_deny_selected_closes_only_listed_ports();
	test_a_scoped_rule_opens_a_port_to_its_sources_only();
	test_admin_and_trusted_sources_pass_every_rule();
	test_replies_pass_only_for_flows_the_host_opened();
	test_forwarded_flows_stay_out_of_the_hosts_own();
	test_without_flows_replies_pass_into_the_ephemeral_range();
	test_wireguard_takes_only_its_own_messages();
	test_dns_takes_queries_and_refuses_reflection();
	test_ssh_meters_new_connections_and_bans_a_lasting_excess();
	test_ssh_meters_and_bans_an_ipv6_network();
	test_a_capture_takes_what_its_filters_name();
	test_quic_tags_match_the_shared_vector();
	test_short_headers_need_a_connection_id_we_issued();
	test_long_headers_are_checked_by_type();
	test_initials_and_unknown_versions_are_metered_per_source();
	test_a_connection_id_is_metered_across_sources();
	test_stages(object);
	measure_the_trie_and_the_hint();

	struct bpf_prog_info info;
	__u32 info_size = sizeof(info);

	memset(&info, 0, sizeof(info));
	if (!bpf_prog_get_info_by_fd(program, &info, &info_size))
		printf("verifier: %u instructions processed, %u translated bytes\n",
		       info.verified_insns, info.xlated_prog_len);

	bpf_object__unpin_maps(object, NULL);
	bpf_object__close(object);
	rmdir(TEST_PIN_DIR);

	printf("datapath: %d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
