#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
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
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ditchddos_maps.h"

#define TEST_PIN_DIR "/sys/fs/bpf/ditchddos_test"
#define XDP_DROP_RESULT 1
#define XDP_PASS_RESULT 2

static int program, ban4, ban6, cidr4, cidr6, config, stats, amp_ports;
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

#define FRAME_MAX 2048
#define CLIENT_PORT 40000
#define SERVICE_PORT 9000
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

	quic_long_header(q, 0xd0, 0x6b3343cf, 8, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 200) == XDP_DROP_RESULT);

	quic_long_header(q, 0xc0, 1, 21, sizeof(q));
	CHECK(udp_v4(src, CLIENT_PORT, 443, q, 1200) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_QUIC_ANOMALY) == before + 4);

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
	__u32 banned_source = v4("192.0.2.63"), clean = v4("192.0.2.64");
	__u8 frame_bytes[16];

	put_ban4(banned_source, 0, PRESET_MANUAL);
	CHECK(tagged(banned_source, single, 1) == XDP_DROP_RESULT);
	CHECK(tagged(banned_source, stacked, 2) == XDP_DROP_RESULT);
	CHECK(tagged(clean, single, 1) == XDP_PASS_RESULT);
	CHECK(tagged(clean, stacked, 2) == XDP_PASS_RESULT);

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
	amp_ports = map_fd(object, "xdp_amp_ports");
	limits_map = map_fd(object, "xdp_limits");

	for (__u32 id = PRESET_DITCHDDOS; id <= PRESET_MANUAL_BLOCK; id++)
		set_preset(id, 1);
	reset_limits();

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
	test_manual_blocks_drop_and_count_in_their_own_cell();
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
	test_reflected_syn_acks_drop();
	test_byte_rate_charges_by_size();
	test_buckets_key_on_the_configured_prefix();
	test_echo_is_metered_and_routing_tricks_drop();
	test_path_mtu_and_neighbour_discovery_survive_a_tight_budget();
	test_path_mtu_messages_below_the_floor_drop();
	test_fragment_attacks_drop_and_real_fragments_pass();
	test_extension_headers_cannot_hide_the_transport_header();
	test_abusive_extension_chains_drop();
	test_vlan_tags_cannot_bypass_the_filter();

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
