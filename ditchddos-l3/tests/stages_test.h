/* Tests of protected targets, observe mode, services, TCP state and signatures. */

static int stage_map, targets_map, profiles_map, target_lists_map, target_stats_map, observed_map;
static int local_addrs_map, tcp_flows_map, tcp_half_map, service_config_map, service_stats_map;
static int signatures_map, signature_stats_map, samples_ring, service_pending_map, programs_map;
static int unknown_budget_map, destinations_map;
static struct xdp_stage_config stage;
static struct xdp_profile profile_one;

#define HOST_ADDRESS "198.51.100.1"
#define GAME_PORT 27016

static void put_zero(int fd, const void *value)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(fd, &zero, value, BPF_ANY))
		abort();
}

static __u64 per_cpu_total(int fd, __u32 slot)
{
	int cpus = libbpf_num_possible_cpus();
	__u64 values[cpus > 0 ? cpus : 1], total = 0;

	if (bpf_map_lookup_elem(fd, &slot, values))
		abort();
	for (int i = 0; i < cpus; i++)
		total += values[i];
	return total;
}

static struct xdp_target_stats target_total(__u32 profile)
{
	int cpus = libbpf_num_possible_cpus();
	struct xdp_target_stats values[cpus > 0 ? cpus : 1], total = { 0 };

	if (bpf_map_lookup_elem(target_stats_map, &profile, values))
		abort();
	for (int i = 0; i < cpus; i++) {
		total.passed_packets += values[i].passed_packets;
		total.passed_bytes += values[i].passed_bytes;
		total.dropped_packets += values[i].dropped_packets;
		total.dropped_bytes += values[i].dropped_bytes;
	}
	return total;
}

static void push_stage(__u32 flags)
{
	stage.flags = flags;
	put_zero(stage_map, &stage);
}

static void push_profile(void)
{
	__u32 one = 1;

	if (bpf_map_update_elem(profiles_map, &one, &profile_one, BPF_ANY))
		abort();
}

static void put_target(const char *address, __u32 prefixlen, const struct target_rule *rules, int count)
{
	struct target_key key = { .prefixlen = 96 + prefixlen };
	struct target_entry entry = { 0 };
	__u32 addr = v4(address);

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &addr, 4);
	memcpy(entry.rules, rules, (size_t)count * sizeof(*rules));
	if (bpf_map_update_elem(targets_map, &key, &entry, BPF_ANY))
		abort();
}

static void target_whole_host(void)
{
	struct target_rule rule = { .profile = 1, .port_high = 65535 };

	put_target(HOST_ADDRESS, 32, &rule, 1);
}

static void put_local(const char *address)
{
	struct bucket_key key = { 0 };
	__u32 addr = v4(address);
	__u8 one = 1;

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &addr, 4);
	if (bpf_map_update_elem(local_addrs_map, &key, &one, BPF_ANY))
		abort();
}

static void reset_stages(void)
{
	struct xdp_signature none = { 0 };
	struct xdp_service_config off = { 0 };
	struct synack_budget empty = { 0 };

	memset(&stage, 0, sizeof(stage));
	push_stage(0);
	memset(&profile_one, 0, sizeof(profile_one));
	profile_one.limits = limits;
	push_profile();
	clear_map(targets_map, sizeof(struct target_key));
	clear_map(target_lists_map, sizeof(struct target_list_key));
	clear_map(local_addrs_map, sizeof(struct bucket_key));
	clear_map(tcp_flows_map, sizeof(struct tcp_flow_key));
	clear_map(tcp_half_map, sizeof(struct tcp_flow_key));
	clear_map(service_pending_map, sizeof(struct tcp_flow_key));
	for (__u32 i = 0; i < SIGNATURE_SLOTS; i++)
		bpf_map_update_elem(signatures_map, &i, &none, BPF_ANY);
	for (__u32 i = 0; i < SERVICE_KINDS; i++)
		bpf_map_update_elem(service_config_map, &i, &off, BPF_ANY);
	put_zero(unknown_budget_map, &empty);
	for (__u32 id = PRESET_TCP_STATE; id <= PRESET_SIGNATURE; id++)
		set_preset(id, PRESET_ON);
	reset_firewall();
}

static int syn_from(__u32 source, __u16 port)
{
	return tcp_v4(source, port, TCP_SYN, NULL, 0);
}

static void test_a_target_has_limits_of_its_own(void)
{
	struct target_rule rules[2] = {
		{ .proto = IPPROTO_TCP, .profile = 1, .port_low = 8000, .port_high = 8010 },
	};
	struct xdp_target_stats before, after;
	__u32 source = v4("198.18.202.11");

	reset_stages();
	put_target(HOST_ADDRESS, 32, rules, 1);
	profile_one.limits.syn_pps = 1;
	profile_one.limits.syn_burst = 2;
	push_profile();
	/* Configured but not enabled: the host's own limits, which are off here. */
	for (int i = 0; i < 4; i++)
		CHECK(syn_from(source, 8000) == XDP_PASS_RESULT);

	push_stage(STAGE_FLAG_TARGETS);
	before = target_total(1);
	CHECK(syn_from(source, 8000) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 8010) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 8005) == XDP_DROP_RESULT);
	after = target_total(1);
	CHECK(after.passed_packets == before.passed_packets + 2);
	CHECK(after.dropped_packets == before.dropped_packets + 1);
	CHECK(after.dropped_bytes > before.dropped_bytes);
	/* Another port, protocol and address are the host's. */
	for (int i = 0; i < 4; i++) {
		CHECK(syn_from(source, 8011) == XDP_PASS_RESULT);
		CHECK(udp_v4(source, CLIENT_PORT, 8005, "x", 1) == XDP_PASS_RESULT);
	}
	CHECK(target_total(1).passed_packets == after.passed_packets);
	reset_stages();
}

static void test_a_target_never_shares_a_bucket_with_the_host(void)
{
	struct target_rule rule = { .profile = 1, .port_low = 8000, .port_high = 8000 };
	__u32 source = v4("198.18.202.12");

	reset_stages();
	limits.syn_pps = 1;
	limits.syn_burst = 2;
	push_limits();
	profile_one.limits = limits;
	push_profile();
	put_target(HOST_ADDRESS, 32, &rule, 1);
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(syn_from(source, 9000) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 9000) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 9000) == XDP_DROP_RESULT);
	CHECK(syn_from(source, 8000) == XDP_PASS_RESULT);
	reset_limits();
	reset_stages();
}

static void test_the_longest_prefix_and_first_rule_pick_the_profile(void)
{
	struct target_rule wide = { .profile = 1, .port_high = 65535 };
	struct target_rule host[2] = {
		{ .proto = IPPROTO_UDP, .profile = 2, .port_low = 53, .port_high = 53 },
	};
	__u64 one, two;
	__u32 source = v4("198.18.202.13"), slot = 2;

	reset_stages();
	if (bpf_map_update_elem(profiles_map, &slot, &profile_one, BPF_ANY))
		abort();
	put_target("198.51.100.0", 24, &wide, 1);
	push_stage(STAGE_FLAG_TARGETS);
	one = target_total(1).passed_packets;
	two = target_total(2).passed_packets;
	CHECK(syn_from(source, 80) == XDP_PASS_RESULT);
	CHECK(target_total(1).passed_packets == one + 1);
	put_target(HOST_ADDRESS, 32, host, 1);
	/* The address has an entry of its own now, which does not fall back to the wider one. */
	CHECK(syn_from(source, 80) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 53, "q", 1) == XDP_PASS_RESULT);
	CHECK(target_total(1).passed_packets == one + 1);
	CHECK(target_total(2).passed_packets == two + 1);
	reset_stages();
}

static void test_a_target_decides_presets_for_itself(void)
{
	__u32 source = v4("198.18.202.14");

	reset_stages();
	target_whole_host();
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(tcp_v4(source, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	profile_one.preset_override = 1U << PRESET_L4_ANOMALY;
	push_profile();
	CHECK(tcp_v4(source, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_PASS_RESULT);
	set_preset(PRESET_L4_ANOMALY, 0);
	profile_one.preset_value = 1U << PRESET_L4_ANOMALY;
	push_profile();
	CHECK(tcp_v4(source, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);
	reset_stages();
}

static void put_target_list(const char *address, __u32 prefixlen, __u8 action)
{
	struct target_list_key key = { .prefixlen = TARGET_LIST_FIXED_BITS + 96 + prefixlen, .profile = 1 };
	__u32 addr = v4(address);

	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &addr, 4);
	if (bpf_map_update_elem(target_lists_map, &key, &action, BPF_ANY))
		abort();
}

static void test_a_target_has_source_lists_of_its_own(void)
{
	__u64 drops = stat_total(PRESET_TARGET), passed = stat_total(STAT_PASSED);

	reset_stages();
	target_whole_host();
	profile_one.flags = PROFILE_LISTS;
	push_profile();
	put_target_list("198.18.203.0", 24, TARGET_LIST_DENY);
	put_target_list("198.18.203.7", 32, TARGET_LIST_ALLOW);
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(packet_v4(v4("198.18.203.9")) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_TARGET) == drops + 1);
	CHECK(stat_total(STAT_PASSED) == passed); /* a late drop takes its pass back */
	CHECK(packet_v4(v4("198.18.203.7")) == XDP_PASS_RESULT);
	CHECK(packet_v4(v4("198.18.202.15")) == XDP_PASS_RESULT);
	profile_one.flags |= PROFILE_ALLOW_ONLY;
	push_profile();
	CHECK(packet_v4(v4("198.18.202.15")) == XDP_DROP_RESULT);
	CHECK(packet_v4(v4("198.18.203.7")) == XDP_PASS_RESULT);

	/* The host's own lists, unless the target leaves them out. */
	profile_one.flags = 0;
	push_profile();
	put_cidr4("198.18.202.128", 25, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	CHECK(packet_v4(v4("198.18.202.200")) == XDP_DROP_RESULT);
	profile_one.flags = PROFILE_IGNORE_LISTS;
	push_profile();
	CHECK(packet_v4(v4("198.18.202.200")) == XDP_PASS_RESULT);
	del_cidr4("198.18.202.128", 25);
	put_cidr4("198.18.202.128", 25, CIDR_ACTION_DROP, PRESET_MANUAL_BLOCK);
	CHECK(packet_v4(v4("198.18.202.200")) == XDP_DROP_RESULT);
	del_cidr4("198.18.202.128", 25);
	reset_stages();
}

static void test_observing_counts_what_it_would_drop(void)
{
	__u32 source = v4("198.18.202.16");
	__u64 seen = per_cpu_total(observed_map, PRESET_L4_ANOMALY), dropped;

	reset_stages();
	set_preset(PRESET_L4_ANOMALY, PRESET_OBSERVE);
	dropped = stat_total(PRESET_L4_ANOMALY);
	CHECK(tcp_v4(source, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(observed_map, PRESET_L4_ANOMALY) == seen + 1);
	CHECK(stat_total(PRESET_L4_ANOMALY) == dropped);
	set_preset(PRESET_L4_ANOMALY, 1);

	set_preset(PRESET_GEOBLOCK, PRESET_OBSERVE);
	put_cidr4("198.18.202.0", 24, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	seen = per_cpu_total(observed_map, PRESET_GEOBLOCK);
	CHECK(packet_v4(source) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(observed_map, PRESET_GEOBLOCK) == seen + 1);
	del_cidr4("198.18.202.0", 24);
	set_preset(PRESET_GEOBLOCK, 1);

	/* A source over an observed rate is neither dropped nor on its way to a ban. */
	limits.syn_pps = 1;
	limits.syn_burst = 1;
	push_limits();
	set_preset(PRESET_SYNFLOOD, PRESET_OBSERVE);
	seen = per_cpu_total(observed_map, PRESET_SYNFLOOD);
	for (int i = 0; i < 5; i++)
		CHECK(syn_from(source, 80) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(observed_map, PRESET_SYNFLOOD) == seen + 4);
	set_preset(PRESET_SYNFLOOD, 1);
	reset_limits();

	/* One target can observe while the host enforces. */
	{
		struct target_rule rule = { .profile = 1, .port_low = 8000, .port_high = 8000 };

		put_target(HOST_ADDRESS, 32, &rule, 1);
	}
	profile_one.flags = PROFILE_OBSERVE;
	push_profile();
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(tcp_v4(source, 8000, TCP_SYN | TCP_FIN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(source, 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_a_missing_stage_leaves_the_verdict(void)
{
	__u32 target = STAGE_TARGET;

	reset_stages();
	target_whole_host();
	profile_one.flags = PROFILE_LISTS | PROFILE_ALLOW_ONLY;
	push_profile();
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(packet_v4(v4("198.18.202.17")) == XDP_DROP_RESULT);
	{
		__u32 slot = STAGE_SERVICES;

		CHECK(!bpf_map_delete_elem(programs_map, &slot));
		CHECK(packet_v4(v4("198.18.202.17")) == XDP_PASS_RESULT);
		CHECK(!bpf_map_delete_elem(programs_map, &target));
		/* Without the target's program the host's filter still judges. */
		CHECK(packet_v4(v4("198.18.202.17")) == XDP_PASS_RESULT);
		CHECK(tcp_v4(v4("198.18.202.17"), 80, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	}
	reset_stages();
}

static void declare_service(__u32 port, __u32 kind, int udp, const struct xdp_service_config *settings)
{
	set_port(port, kind << (udp ? FW_PORT_UDP_KIND_SHIFT : FW_PORT_TCP_KIND_SHIFT));
	if (bpf_map_update_elem(service_config_map, &kind, settings, BPF_ANY))
		abort();
	push_stage(STAGE_FLAG_SERVICES);
}

static int game(__u32 source, const void *payload, __u32 size)
{
	return udp_v4(source, CLIENT_PORT, GAME_PORT, payload, size);
}

static void test_source_queries_are_metered_and_game_traffic_is_not(void)
{
	struct xdp_service_config settings = { .rate_milli = 10000, .burst = 3 };
	static const char info[25] = "\xff\xff\xff\xffTSource Engine Query";
	__u32 source = v4("198.18.202.20");

	reset_stages();
	declare_service(GAME_PORT, SERVICE_SOURCE, 1, &settings);
	for (int i = 0; i < 3; i++)
		CHECK(game(source, info, sizeof(info)) == XDP_PASS_RESULT);
	CHECK(game(source, info, sizeof(info)) == XDP_DROP_RESULT);
	for (int i = 0; i < 5; i++)
		CHECK(game(source, "\x12\0\0\0state", 9) == XDP_PASS_RESULT);
	CHECK(game(v4("198.18.202.21"), info, 5) == XDP_DROP_RESULT); /* cut short */
	CHECK(game(v4("198.18.202.21"), "\xff\xff\xff\xffU\1\2\3\4", 9) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(service_stats_map, SERVICE_STAT(SERVICE_SOURCE, PROTO_REASON_RATE)) == 1);
	CHECK(per_cpu_total(service_stats_map, SERVICE_STAT(SERVICE_SOURCE, PROTO_REASON_SHAPE)) == 1);

	/* From many sources together. */
	settings.total_pps = 1;
	settings.total_burst = 2;
	declare_service(GAME_PORT, SERVICE_SOURCE, 1, &settings);
	CHECK(game(v4("198.18.202.22"), info, sizeof(info)) == XDP_PASS_RESULT);
	CHECK(game(v4("198.18.202.23"), info, sizeof(info)) == XDP_PASS_RESULT);
	CHECK(game(v4("198.18.202.24"), info, sizeof(info)) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_fivem_meters_queries_packets_and_connections(void)
{
	struct xdp_service_config settings = { .rate_milli = 1000, .burst = 3, .all_pps = 100, .all_burst = 6 };
	struct xdp_service_config tcp = { .rate_milli = 5000, .burst = 2 };
	__u32 source = v4("198.18.202.25"), kind = SERVICE_FIVEM_TCP;

	reset_stages();
	declare_service(30120, SERVICE_FIVEM, 1, &settings);
	for (int i = 0; i < 3; i++)
		CHECK(udp_v4(source, CLIENT_PORT, 30120, "\xff\xff\xff\xffgetinfo x", 13) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 30120, "\xff\xff\xff\xffgetinfo x", 13) == XDP_DROP_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 30120, "\x8f\xff\1\2\3", 5) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 30120, "\x8f\xff\1\2\3", 5) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 30120, "\x8f\xff\1\2\3", 5) == XDP_DROP_RESULT);

	if (bpf_map_update_elem(service_config_map, &kind, &tcp, BPF_ANY))
		abort();
	set_port(30120, kind << FW_PORT_TCP_KIND_SHIFT);
	CHECK(syn_from(source, 30120) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 30120) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 30120) == XDP_DROP_RESULT);
	CHECK(tcp_v4(source, 30120, TCP_ACK, "GET", 3) == XDP_PASS_RESULT);
	reset_stages();
}

static const __u8 raknet_magic_bytes[16] = { 0x00, 0xff, 0xff, 0x00, 0xfe, 0xfe, 0xfe, 0xfe,
					     0xfd, 0xfd, 0xfd, 0xfd, 0x12, 0x34, 0x56, 0x78 };

static void test_raknet_checks_the_magic_where_each_message_has_it(void)
{
	struct xdp_service_config settings = { 0 };
	__u8 ping[33] = { 0x01 }, request[64] = { 0x05 };
	__u32 source = v4("198.18.202.26");

	reset_stages();
	declare_service(GAME_PORT, SERVICE_RAKNET, 1, &settings);
	memcpy(ping + 9, raknet_magic_bytes, 16);
	memcpy(request + 1, raknet_magic_bytes, 16);
	CHECK(game(source, ping, sizeof(ping)) == XDP_PASS_RESULT);
	CHECK(game(source, request, sizeof(request)) == XDP_PASS_RESULT);
	ping[9] ^= 1;
	request[1] ^= 1;
	CHECK(game(source, ping, sizeof(ping)) == XDP_DROP_RESULT);
	CHECK(game(source, request, sizeof(request)) == XDP_DROP_RESULT);
	CHECK(game(source, "\x84\1\0\0data", 8) == XDP_PASS_RESULT);
	CHECK(game(source, "\x1c\1\0\0pong", 8) == XDP_DROP_RESULT); /* the server's own reply */
	reset_stages();
}

static void test_webrtc_takes_stun_and_dtls(void)
{
	struct xdp_service_config settings = { 0 };
	__u8 stun[28] = { 0, 1, 0, 8, 0x21, 0x12, 0xa4, 0x42 };
	__u8 dtls[32] = { 22, 0xfe, 0xff };
	__u32 source = v4("198.18.202.27");

	reset_stages();
	declare_service(19132, SERVICE_WEBRTC, 1, &settings);
	CHECK(udp_v4(source, CLIENT_PORT, 19132, stun, sizeof(stun)) == XDP_PASS_RESULT);
	stun[3] = 12;
	CHECK(udp_v4(source, CLIENT_PORT, 19132, stun, sizeof(stun)) == XDP_DROP_RESULT);
	stun[3] = 8;
	stun[4] = 0;
	CHECK(udp_v4(source, CLIENT_PORT, 19132, stun, sizeof(stun)) == XDP_DROP_RESULT);
	CHECK(udp_v4(source, CLIENT_PORT, 19132, dtls, sizeof(dtls)) == XDP_PASS_RESULT);
	dtls[0] = 0x2f; /* a DTLS 1.3 record */
	CHECK(udp_v4(source, CLIENT_PORT, 19132, dtls, sizeof(dtls)) == XDP_PASS_RESULT);
	dtls[0] = 0x80;
	CHECK(udp_v4(source, CLIENT_PORT, 19132, dtls, sizeof(dtls)) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_teamspeak_openvpn_mumble_and_sip_shapes(void)
{
	struct xdp_service_config settings = { 0 };
	__u8 ts3[34] = "TS3INIT1";
	__u8 vpn[14] = { 7 << 3 };
	__u32 source = v4("198.18.202.28");

	reset_stages();
	declare_service(GAME_PORT, SERVICE_TEAMSPEAK, 1, &settings);
	ts3[9] = 101;
	ts3[12] = 0x88;
	CHECK(game(source, ts3, 34) == XDP_PASS_RESULT);
	CHECK(game(source, ts3, 33) == XDP_DROP_RESULT);
	ts3[17] = 1; /* the server's reply */
	CHECK(game(source, ts3, 34) == XDP_DROP_RESULT);
	CHECK(game(source, "voicedata", 9) == XDP_PASS_RESULT);

	declare_service(GAME_PORT, SERVICE_OPENVPN, 1, &settings);
	CHECK(game(source, vpn, 14) == XDP_PASS_RESULT);
	CHECK(game(source, vpn, 13) == XDP_DROP_RESULT);
	vpn[0] = 8 << 3;
	CHECK(game(source, vpn, 14) == XDP_DROP_RESULT);
	vpn[0] = 9 << 3 | 1;
	CHECK(game(source, vpn, 14) == XDP_PASS_RESULT);

	declare_service(GAME_PORT, SERVICE_MUMBLE, 1, &settings);
	CHECK(game(source, "abcd", 4) == XDP_DROP_RESULT);
	CHECK(game(source, "abcde", 5) == XDP_PASS_RESULT);

	settings.rate_milli = 8000;
	settings.burst = 2;
	declare_service(GAME_PORT, SERVICE_SIP, 1, &settings);
	CHECK(game(source, "REGISTER sip:x", 14) == XDP_PASS_RESULT);
	CHECK(game(source, "INVITE sip:x", 12) == XDP_PASS_RESULT);
	CHECK(game(source, "OPTIONS sip:x", 13) == XDP_DROP_RESULT);
	CHECK(game(source, "SIP/2.0 200 OK", 14) == XDP_PASS_RESULT);
	CHECK(game(source, "\r\n\r\n", 4) == XDP_PASS_RESULT);
	CHECK(game(source, "\r\n", 2) == XDP_PASS_RESULT);
	CHECK(game(source, "garbage", 7) == XDP_DROP_RESULT);
	reset_stages();
}

static int segment(__u16 port, __u16 sport, __u8 flags, __u32 seq, const void *payload, __u32 size)
{
	__u8 l4[1500];
	__u32 length = l4_tcp(l4, port, flags, payload, size);

	l4[0] = (__u8)(sport >> 8);
	l4[1] = (__u8)sport;
	seq = htonl(seq);
	memcpy(l4 + 4, &seq, 4);
	return send_v4(v4("198.18.202.30"), IPPROTO_TCP, l4, length, NO_FRAGMENT);
}

static int minecraft(__u16 sport, __u8 flags, __u32 seq, const void *payload, __u32 size)
{
	return segment(25565, sport, flags, seq, payload, size);
}

/* Length, id 0, version 767 (1.21), "play.example" and its length, port, intent 2. */
static const __u8 handshake[] = { 19,  0,   0xff, 0x05, 12,  'p', 'l', 'a',  'y',  '.',
				  'e', 'x', 'a',  'm',  'p', 'l', 'e', 0x63, 0xdd, 2 };

static void test_minecraft_opens_with_a_handshake(void)
{
	struct xdp_service_config settings = { .rate_milli = 3334, .burst = 10 };
	__u8 broken[sizeof(handshake)];

	reset_stages();
	declare_service(25565, SERVICE_MINECRAFT, 0, &settings);
	CHECK(minecraft(50001, TCP_SYN, 100, NULL, 0) == XDP_PASS_RESULT);
	CHECK(minecraft(50001, TCP_ACK, 101, NULL, 0) == XDP_PASS_RESULT);
	/* Ahead of the handshake: dropped now, sent again after it. */
	CHECK(minecraft(50001, TCP_ACK, 121, "later", 5) == XDP_DROP_RESULT);
	CHECK(minecraft(50001, TCP_ACK | TCP_PSH, 101, handshake, sizeof(handshake)) == XDP_PASS_RESULT);
	CHECK(minecraft(50001, TCP_ACK, 121, "later", 5) == XDP_PASS_RESULT);

	for (int field = 0; field < 4; field++) {
		static const __u8 at[4] = { 0, 1, 4, 19 }, value[4] = { 18, 1, 13, 4 };

		memcpy(broken, handshake, sizeof(broken));
		broken[at[field]] = value[field];
		CHECK(minecraft((__u16)(50010 + field), TCP_SYN, 7, NULL, 0) == XDP_PASS_RESULT);
		CHECK(minecraft((__u16)(50010 + field), TCP_ACK, 8, broken, sizeof(broken)) ==
		      XDP_DROP_RESULT);
	}
	CHECK(minecraft(50020, TCP_SYN, 7, "x", 1) == XDP_DROP_RESULT);
	/* A connection from before the filter is not judged. */
	CHECK(minecraft(50021, TCP_ACK, 8, "anything", 8) == XDP_PASS_RESULT);
	for (int i = 0; i < 5; i++)
		CHECK(minecraft((__u16)(50030 + i), TCP_SYN, 7, NULL, 0) == XDP_PASS_RESULT);
	CHECK(minecraft(50040, TCP_SYN, 7, NULL, 0) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_tcp_services_check_the_first_bytes(void)
{
#define OPENS(kind, text, result) { kind, sizeof(text) - 1, text, result }
	static const struct {
		__u32 kind, size;
		const char *data;
		int verdict;
	} cases[] = {
		OPENS(SERVICE_TLS, "\x16\x03\x01\x02\x00\x01\x00\x01\xfc", XDP_PASS_RESULT),
		OPENS(SERVICE_TLS, "\x16\x03\x01\x02\x00\x02\x00\x01\xfc", XDP_DROP_RESULT), /* ServerHello */
		OPENS(SERVICE_TLS, "\x16\x03\x01\xff\xff\x01\x00\x01\xfc", XDP_DROP_RESULT),
		OPENS(SERVICE_TLS, "GET / HTTP/1.1\r\n", XDP_DROP_RESULT),
		OPENS(SERVICE_HTTP, "GET / HTTP/1.1\r\n", XDP_PASS_RESULT),
		OPENS(SERVICE_HTTP, "PRI * HTTP/2.0\r\n", XDP_PASS_RESULT),
		OPENS(SERVICE_HTTP, "M-SEARCH * HTTP/1.1\r\n", XDP_PASS_RESULT),
		OPENS(SERVICE_HTTP, "\x16\x03\x01\x02\x00\x01", XDP_DROP_RESULT),
		OPENS(SERVICE_HTTP, "\x00\x00\x00\x00\x00\x00", XDP_DROP_RESULT),
		OPENS(SERVICE_REDIS, "*1\r\n$4\r\nPING\r\n", XDP_PASS_RESULT),
		OPENS(SERVICE_REDIS, "PING\r\n", XDP_PASS_RESULT),
		OPENS(SERVICE_REDIS, "*x\r\n$4\r\n", XDP_DROP_RESULT),
		OPENS(SERVICE_REDIS, "\x00\x01\x02\x03\x04\x05", XDP_DROP_RESULT),
		OPENS(SERVICE_DNS_TCP, "\x00\x1d\x12\x34\x01\x00\x00\x01", XDP_PASS_RESULT),
		OPENS(SERVICE_DNS_TCP, "\x00\x1d\x12\x34\x81\x00\x00\x01", XDP_DROP_RESULT),
		OPENS(SERVICE_DNS_TCP, "\x00\x05\x12\x34\x01\x00\x00\x01", XDP_DROP_RESULT),
		OPENS(SERVICE_DNS_TCP, "\x00\x1d", XDP_PASS_RESULT), /* the length on its own */
		OPENS(SERVICE_RDP, "\x03\x00\x00\x13\x0e\xe0\x00\x00", XDP_PASS_RESULT),
		OPENS(SERVICE_RDP, "\x03\x00\x00\x13\x0e\xd0\x00\x00", XDP_DROP_RESULT),
		OPENS(SERVICE_RDP, "\x16\x03\x01\x02\x00\x01", XDP_DROP_RESULT),
	};
#undef OPENS
	struct xdp_service_config settings = { 0 };

	reset_stages();
	for (__u32 i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		__u16 sport = (__u16)(51000 + i);
		int first;

		declare_service(8443, cases[i].kind, 0, &settings);
		CHECK(segment(8443, sport, TCP_SYN, 100, NULL, 0) == XDP_PASS_RESULT);
		first = segment(8443, sport, TCP_ACK | TCP_PSH, 101, cases[i].data, cases[i].size);
		if (first != cases[i].verdict)
			printf("first bytes case %u\n", i);
		CHECK(first == cases[i].verdict);
		/* Judged once: what follows is the server's business. */
		CHECK(segment(8443, sport, TCP_ACK, 101 + cases[i].size, "\x00\x00\x00\x00\x00\x00", 6) ==
		      cases[i].verdict);
	}
	/* Fast Open: the SYN's own bytes are judged, and the rest of the connection is let be. */
	declare_service(8443, SERVICE_HTTP, 0, &settings);
	CHECK(segment(8443, 51100, TCP_SYN, 100, "GET / HTTP/1.1", 14) == XDP_PASS_RESULT);
	CHECK(segment(8443, 51100, TCP_ACK, 115, "more of it", 10) == XDP_PASS_RESULT);
	CHECK(segment(8443, 51101, TCP_SYN, 100, "\x00\x00\x00\x00\x00\x00", 6) == XDP_DROP_RESULT);

	settings.rate_milli = 60000;
	settings.burst = 2;
	declare_service(8443, SERVICE_TCP, 0, &settings);
	CHECK(segment(8443, 51200, TCP_SYN, 1, NULL, 0) == XDP_PASS_RESULT);
	CHECK(segment(8443, 51200, TCP_ACK, 2, "\x00\x01", 2) == XDP_PASS_RESULT);
	CHECK(segment(8443, 51201, TCP_SYN, 1, NULL, 0) == XDP_PASS_RESULT);
	CHECK(segment(8443, 51202, TCP_SYN, 1, NULL, 0) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_udp_services_check_their_shapes(void)
{
	struct xdp_service_config settings = { 0 };
	static const char info[25] = "\xff\xff\xff\xffTSource Engine Query";
	__u8 dns[29] = { 0x12, 0x34, 1, 0, 0, 1 }, wg[148] = { 1 }, big[1232] = { 0 };
	__u32 source = v4("198.18.202.41");

	reset_stages();
	declare_service(GAME_PORT, SERVICE_CS2, 1, &settings);
	CHECK(game(source, info, sizeof(info)) == XDP_PASS_RESULT);
	CHECK(game(source, info, 5) == XDP_DROP_RESULT);
	declare_service(GAME_PORT, SERVICE_CSGO, 1, &settings);
	CHECK(game(source, info, 5) == XDP_DROP_RESULT);

	declare_service(GAME_PORT, SERVICE_DNS, 1, &settings);
	CHECK(game(source, dns, sizeof(dns)) == XDP_PASS_RESULT);
	dns[2] = 0x81;
	CHECK(game(source, dns, sizeof(dns)) == XDP_DROP_RESULT);
	dns[2] = 1;
	dns[5] = 2;
	CHECK(game(source, dns, sizeof(dns)) == XDP_DROP_RESULT);
	dns[5] = 1;
	CHECK(game(source, dns, 11) == XDP_DROP_RESULT);

	settings.rate_milli = 2000;
	settings.burst = 1;
	declare_service(GAME_PORT, SERVICE_WIREGUARD, 1, &settings);
	CHECK(game(source, wg, 148) == XDP_PASS_RESULT);
	CHECK(game(source, wg, 148) == XDP_DROP_RESULT);
	CHECK(game(source, wg, 147) == XDP_DROP_RESULT);
	wg[0] = 4;
	CHECK(game(source, wg, 32) == XDP_PASS_RESULT);
	CHECK(game(source, wg, 33) == XDP_DROP_RESULT);
	settings.rate_milli = 0;

	declare_service(GAME_PORT, SERVICE_SCPSL, 1, &settings);
	CHECK(game(source, "\x03\x01\x00", 3) == XDP_PASS_RESULT);
	CHECK(game(source, "\x01\x01\x00\x00data", 8) == XDP_PASS_RESULT);
	CHECK(game(source, "\x01\x01\x00", 3) == XDP_DROP_RESULT); /* no channel */
	CHECK(game(source, "\x81\x01\x00\x00\x01\x00\x00\x00\x02", 9) == XDP_DROP_RESULT);
	CHECK(game(source, "\x13junk", 5) == XDP_DROP_RESULT);

	declare_service(GAME_PORT, SERVICE_QUIC, 1, &settings);
	big[0] = 0xc3;
	big[4] = 1;
	CHECK(game(source, big, 1200) == XDP_PASS_RESULT);
	CHECK(game(source, big, 1199) == XDP_DROP_RESULT);
	big[0] = 0xe3; /* a Handshake packet needs no padding */
	CHECK(game(source, big, 100) == XDP_PASS_RESULT);
	big[4] = 0;
	CHECK(game(source, big, 1200) == XDP_DROP_RESULT); /* version negotiation */
	CHECK(game(source, "\x41short header", 13) == XDP_PASS_RESULT);

	declare_service(GAME_PORT, SERVICE_RDP_UDP, 1, &settings);
	memset(big, 0, sizeof(big));
	memset(big, 0xff, 4);
	big[7] = 1;
	CHECK(game(source, big, 1232) == XDP_PASS_RESULT);
	CHECK(game(source, big, 1132) == XDP_PASS_RESULT);
	CHECK(game(source, big, 100) == XDP_DROP_RESULT);
	big[7] = 5; /* the server's answer */
	CHECK(game(source, big, 1232) == XDP_DROP_RESULT);
	CHECK(game(source, "\x00\x01\x02\x03\x04\x05\x06\x07\x08", 9) == XDP_PASS_RESULT);

	settings.all_pps = 300;
	settings.all_burst = 2;
	declare_service(GAME_PORT, SERVICE_UDP, 1, &settings);
	CHECK(game(source, "a", 1) == XDP_PASS_RESULT);
	CHECK(game(source, NULL, 0) == XDP_PASS_RESULT);
	CHECK(game(source, "a", 1) == XDP_DROP_RESULT);
	reset_stages();
}

/* A segment of the server's half of a forwarded connection, leaving through TC egress. */
static void server_segment(struct frame *f, __u32 client, __u16 port, __u8 flags, __u32 seq)
{
	struct iphdr ip = { .version = 4, .ihl = 5, .ttl = 63, .protocol = IPPROTO_TCP };
	struct tcphdr th = { .source = htons(port), .dest = htons(CLIENT_PORT), .doff = 5 };

	((__u8 *)&th)[13] = flags;
	th.seq = htonl(seq);
	ip.tot_len = htons(sizeof(ip) + sizeof(th));
	ip.saddr = v4(HOST_ADDRESS);
	ip.daddr = client;
	frame_ether(f, ETH_P_IP);
	frame_put(f, &ip, sizeof(ip));
	frame_put(f, &th, sizeof(th));
}

static int client_ack(__u32 source, __u16 port, __u32 ack, __u8 flags)
{
	__u8 l4[64];
	__u32 size = l4_tcp(l4, port, flags, NULL, 0);

	ack = htonl(ack);
	memcpy(l4 + 8, &ack, 4);
	return send_v4(source, IPPROTO_TCP, l4, size, NO_FRAGMENT);
}

static void test_segments_of_no_connection_drop(void)
{
	__u32 client = v4("198.18.202.40"), stranger = v4("198.18.202.41"), old = v4("198.18.202.42");
	__u64 drops;
	struct frame f;

	reset_stages();
	stage.unknown_pps = 1;
	stage.unknown_burst = 2;
	push_stage(STAGE_FLAG_TCP_STATE);
	drops = stat_total(PRESET_TCP_STATE);
	/* The budget lets the kernel reset a few. */
	CHECK(client_ack(stranger, 8443, 1, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(client_ack(stranger, 8443, 1, TCP_RST) == XDP_PASS_RESULT);
	CHECK(client_ack(stranger, 8443, 1, TCP_ACK) == XDP_DROP_RESULT);
	CHECK(client_ack(stranger, 8443, 1, TCP_RST) == XDP_DROP_RESULT);
	CHECK(client_ack(stranger, 8443, 1, TCP_FIN | TCP_ACK) == XDP_DROP_RESULT);
	CHECK(stat_total(PRESET_TCP_STATE) == drops + 3);
	CHECK(syn_from(stranger, 8443) == XDP_PASS_RESULT);

	/* A forwarded handshake: only the ACK of the server's number opens it. */
	server_segment(&f, client, 8443, TCP_SYN | TCP_ACK, 5000);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(client_ack(client, 8443, 4999, TCP_ACK) == XDP_DROP_RESULT);
	CHECK(client_ack(client, 8443, 5001, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(client_ack(client, 8443, 9999, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(client_ack(client, 8444, 5001, TCP_ACK) == XDP_DROP_RESULT);

	/* One from before the filter started, learned from what the server sends. */
	CHECK(client_ack(old, 8443, 1, TCP_ACK) == XDP_DROP_RESULT);
	server_segment(&f, old, 8443, TCP_RST, 1);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(client_ack(old, 8443, 1, TCP_ACK) == XDP_DROP_RESULT);
	server_segment(&f, old, 8443, TCP_ACK, 1);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(client_ack(old, 8443, 1, TCP_ACK) == XDP_PASS_RESULT);

	set_preset(PRESET_TCP_STATE, PRESET_OBSERVE);
	drops = per_cpu_total(observed_map, PRESET_TCP_STATE);
	CHECK(client_ack(stranger, 8443, 1, TCP_ACK) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(observed_map, PRESET_TCP_STATE) == drops + 1);
	set_preset(PRESET_TCP_STATE, 0);
	CHECK(client_ack(stranger, 8443, 1, TCP_ACK) == XDP_PASS_RESULT);
	reset_stages();
}

static void test_tcp_state_knows_the_sockets_of_this_host(void)
{
	struct sockaddr_in address = { .sin_family = AF_INET, .sin_port = htons(8555) };
	struct sockaddr_in peer;
	socklen_t size = sizeof(peer);
	int server = socket(AF_INET, SOCK_STREAM, 0), client = socket(AF_INET, SOCK_STREAM, 0), on = 1;
	struct iphdr ip = { .version = 4, .ihl = 5, .ttl = 64, .protocol = IPPROTO_TCP };
	__u8 l4[64];
	struct frame f;
	__u32 length;

	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if (bind(server, (struct sockaddr *)&address, sizeof(address)) || listen(server, 4) ||
	    connect(client, (struct sockaddr *)&address, sizeof(address)) ||
	    getsockname(client, (struct sockaddr *)&peer, &size)) {
		perror("loopback connection");
		exit(1);
	}
	reset_stages();
	push_stage(STAGE_FLAG_TCP_STATE); /* no budget at all */
	length = l4_tcp(l4, 8555, TCP_ACK, NULL, 0);
	memcpy(l4, &peer.sin_port, 2);
	ip.tot_len = htons((__u16)(sizeof(ip) + length));
	ip.saddr = ip.daddr = htonl(INADDR_LOOPBACK);
	frame_ether(&f, ETH_P_IP);
	frame_put(&f, &ip, sizeof(ip));
	frame_put(&f, l4, length);
	CHECK(run(f.bytes, f.size) == XDP_PASS_RESULT);
	f.bytes[sizeof(struct ethhdr) + sizeof(ip)] ^= 0x10; /* another source port: no such socket */
	CHECK(run(f.bytes, f.size) == XDP_DROP_RESULT);
	close(client);
	close(server);
	reset_stages();
}

static void test_the_proxy_never_touches_forwarded_addresses(void)
{
	struct syn_spec spec = linux_syn(v4("198.18.202.50"));
	int local = listener(AF_INET);
	struct frame in, out;

	reset_stages();
	reset_synproxy();
	put_local("198.18.203.1");
	build_segment(&in, &spec);
	/* An incomplete list means everything is local, as in an older L7. */
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	push_stage(STAGE_FLAG_LOCAL_ADDRS);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	spec.ack = 0x1234567;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_PASS_RESULT);
	if (kernel_completes_cookies()) {
		CHECK(run_tc(tc_ingress, &in) == TC_OK_RESULT);
		put_local(HOST_ADDRESS);
		CHECK(run_out(&in, &out) == XDP_DROP_RESULT);
		CHECK(run_tc(tc_ingress, &in) == TC_SHOT_RESULT);
	}
	put_local(HOST_ADDRESS);
	spec.ack = 0;
	build_segment(&in, &spec);
	CHECK(run_out(&in, &out) == XDP_TX_RESULT);
	close(local);
	reset_synproxy();
	reset_stages();
}

static void test_a_forwarded_target_proves_sources_by_a_reset(void)
{
	for (int v6_spec = 0; v6_spec < 2; v6_spec++) {
		struct syn_spec spec = linux_syn(v4("198.18.202.51"));
		struct target_rule rule = { .proto = IPPROTO_TCP, .profile = 1, .port_high = 65535 };
		struct in6_addr host6 = v6("2001:db8:ffff::1");
		struct target_key key6 = { .prefixlen = 128 };
		struct target_entry entry6 = { .rules = { rule } };
		const struct tcphdr *th;
		struct frame in, out;
		struct synack reply;
		__u32 l3 = sizeof(struct ethhdr), l4 = l3 + (v6_spec ? 40 : 20), sum;

		reset_stages();
		reset_synproxy();
		synproxy.handshake_ready = 0; /* not needed: no socket of this host is involved */
		push_synproxy();
		spec.v6 = v6_spec;
		spec.source6 = v6("2001:db8:51::1");
		put_local("198.18.203.1");
		put_target(HOST_ADDRESS, 32, &rule, 1);
		memcpy(key6.addr, &host6, 16);
		if (bpf_map_update_elem(targets_map, &key6, &entry6, BPF_ANY))
			abort();
		profile_one.flags = PROFILE_SYN_RESET;
		push_profile();
		push_stage(STAGE_FLAG_TARGETS | STAGE_FLAG_LOCAL_ADDRS);

		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_TX_RESULT);
		reply = check_synack(&out, &spec);
		CHECK(reply.ok && cookie_matches(&spec, reply.seq));

		/* The ACK of a connection from before the flood is none of its business. */
		spec.ack = (reply.seq ^ 0x100) + 1;
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_PASS_RESULT);

		spec.ack = reply.seq + 1;
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_TX_RESULT);
		th = (const void *)(out.bytes + l4);
		CHECK(th->rst && !th->syn && !th->ack && th->doff == 5);
		CHECK(ntohl(th->seq) == spec.ack);
		CHECK(ntohs(th->source) == SYN_PORT && ntohs(th->dest) == spec.sport);
		CHECK(!memcmp(out.bytes, client_mac, ETH_ALEN));
		if (v6_spec) {
			sum = sum_bytes(out.bytes + l3 + 8, 32);
			CHECK(!memcmp(out.bytes + l3 + 24, &spec.source6, 16));
		} else {
			sum = sum_bytes(out.bytes + l3 + 12, 8);
			CHECK(!memcmp(out.bytes + l3 + 16, &spec.source, 4));
			CHECK(fold(sum_bytes(out.bytes + l3, 20)) == 0xffff);
		}
		CHECK(fold(sum + htons(6) + htons(20) + sum_bytes((const __u8 *)th, 20)) == 0xffff);

		spec.ack = 0;
		build_segment(&in, &spec);
		CHECK(run_out(&in, &out) == XDP_PASS_RESULT); /* proven: straight to the server */
	}
	reset_synproxy();
	reset_stages();
}

static struct packet_sample last_sample;
static int samples_seen;

static int on_sample(void *ctx, void *data, size_t size)
{
	(void)ctx;
	if (size >= sizeof(last_sample))
		memcpy(&last_sample, data, sizeof(last_sample));
	samples_seen++;
	return 0;
}

static void test_signatures_match_what_samples_show(void)
{
	struct ring_buffer *ring = ring_buffer__new(samples_ring, on_sample, NULL, NULL);
	struct xdp_signature signature = { .action = SIGNATURE_DROP };
	__u32 slot = 3, source = v4("198.18.202.60");
	const __u8 *words = (const __u8 *)last_sample.words;

	if (!ring)
		abort();
	reset_stages();
	stage.sample_one_in = 1;
	stage.sample_max_pps = 1000;
	stage.sample_until_ns = monotonic_ns() + 60 * NSEC_PER_SEC;
	push_stage(STAGE_FLAG_SAMPLES);
	CHECK(udp_v4(source, 1234, 4321, "abcdefghij", 10) == XDP_PASS_RESULT);
	ring_buffer__consume(ring);
	CHECK(samples_seen == 1);
	CHECK(words[0] == IPPROTO_UDP && words[2] == 64 && words[4] == 0 && words[5] == 38);
	CHECK(((words[8] << 8) | words[9]) == 1234 && ((words[10] << 8) | words[11]) == 4321);
	CHECK(!memcmp(words + 16, "abcdefgh", 8));
	CHECK(!memcmp(&last_sample.source[12], &source, 4));

	/* Everything but the source port. */
	memcpy(signature.value, last_sample.words, sizeof(signature.value));
	signature.mask[0] = signature.mask[2] = ~0ULL;
	((__u8 *)&signature.mask[1])[2] = ((__u8 *)&signature.mask[1])[3] = 0xff;
	if (bpf_map_update_elem(signatures_map, &slot, &signature, BPF_ANY))
		abort();
	push_stage(STAGE_FLAG_SIGNATURES);
	CHECK(udp_v4(source, 999, 4321, "abcdefghij", 10) == XDP_DROP_RESULT);
	CHECK(udp_v4(source, 999, 4322, "abcdefghij", 10) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, 999, 4321, "abcdefgxij", 10) == XDP_PASS_RESULT);
	CHECK(udp_v4(source, 999, 4321, "abcdefghijk", 11) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(signature_stats_map, slot) == 1);

	signature.action = SIGNATURE_OBSERVE;
	bpf_map_update_elem(signatures_map, &slot, &signature, BPF_ANY);
	CHECK(udp_v4(source, 999, 4321, "abcdefghij", 10) == XDP_PASS_RESULT);
	CHECK(per_cpu_total(signature_stats_map, slot) == 2);
	signature.action = SIGNATURE_DROP;
	signature.until_ns = 1;
	bpf_map_update_elem(signatures_map, &slot, &signature, BPF_ANY);
	CHECK(udp_v4(source, 999, 4321, "abcdefghij", 10) == XDP_PASS_RESULT);
	/* A signature without any mask would match everything, so it matches nothing. */
	memset(signature.mask, 0, sizeof(signature.mask));
	signature.until_ns = 0;
	bpf_map_update_elem(signatures_map, &slot, &signature, BPF_ANY);
	CHECK(udp_v4(source, 999, 4321, "abcdefghij", 10) == XDP_PASS_RESULT);
	ring_buffer__free(ring);
	reset_stages();
}

static void put_local6(const char *address)
{
	struct bucket_key key = { 0 };
	struct in6_addr addr = v6(address);
	__u8 one = 1;

	memcpy(key.addr, &addr, 16);
	if (bpf_map_update_elem(local_addrs_map, &key, &one, BPF_ANY))
		abort();
}

static void stop_proxy(void)
{
	synproxy.active = 0;
	push_synproxy();
}

static void put_target6(const struct target_rule *rule)
{
	struct target_key key = { .prefixlen = 128 };
	struct target_entry entry = { .rules = { *rule } };
	struct in6_addr host = v6("2001:db8:ffff::1");

	memcpy(key.addr, &host, 16);
	if (bpf_map_update_elem(targets_map, &key, &entry, BPF_ANY))
		abort();
}

/* A TCP segment behind `chain`, whose last header has to name TCP. */
static int chained_tcp(const char *source, __u8 next, const __u8 *chain, __u32 chain_size, __u16 port,
		       __u8 flags)
{
	__u8 l4[64];

	return chain_v6(v6(source), next, chain, chain_size, l4, l4_tcp(l4, port, flags, NULL, 0));
}

static void test_an_observing_preset_hides_no_enforced_one(void)
{
	static const __u8 atomic[8] = { IPPROTO_TCP };
	__u32 source = v4("198.18.202.60");
	__u64 seen;
	int passed = 0;

	stop_proxy();
	reset_stages();
	limits.syn_pps = 1;
	limits.syn_burst = 1;
	push_limits();
	set_preset(PRESET_FRAGMENT, PRESET_OBSERVE);
	seen = per_cpu_total(observed_map, PRESET_FRAGMENT);
	for (int i = 0; i < 5; i++)
		passed += chained_tcp("2001:db8:60::1", NEXT_FRAGMENT, atomic, sizeof(atomic), 8080,
				      TCP_SYN) == XDP_PASS_RESULT;
	CHECK(passed == 1);
	CHECK(per_cpu_total(observed_map, PRESET_FRAGMENT) == seen + 5);
	reset_synproxy();
	CHECK(chained_tcp("2001:db8:60:1::1", NEXT_FRAGMENT, atomic, sizeof(atomic), SYN_PORT, TCP_SYN) ==
	      XDP_DROP_RESULT);
	stop_proxy();
	set_preset(PRESET_FRAGMENT, 1);

	/* Flags no stack sends, which only observe here, on what is a SYN all the same. */
	set_preset(PRESET_L4_ANOMALY, PRESET_OBSERVE);
	CHECK(tcp_v4(source, 8080, TCP_SYN | TCP_FIN, NULL, 0) == XDP_PASS_RESULT);
	CHECK(tcp_v4(source, 8080, TCP_SYN | TCP_FIN, NULL, 0) == XDP_DROP_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);

	/* One bucket that observes, and one behind it that does not. */
	guard.pps = 1;
	guard.pps_burst = 1;
	push_guard();
	set_preset(PRESET_BYTE_RATE, PRESET_OBSERVE);
	source = v4("198.18.202.61");
	CHECK(syn_from(source, 8080) == XDP_PASS_RESULT);
	CHECK(syn_from(source, 8080) == XDP_DROP_RESULT);
	set_preset(PRESET_BYTE_RATE, 1);
	reset_guard();
	reset_limits();

	/* A protocol filter that observes leaves the port to the firewall. */
	{
		struct xdp_proto_config config = { .rate_milli = 1000, .burst = 1 };

		declare(SERVICE_PORT, PROTO_WIREGUARD, 1, &config);
		enforce(FW_MODE_ALLOW_SELECTED);
		set_port(SERVICE_PORT, PROTO_WIREGUARD << FW_PORT_UDP_KIND_SHIFT);
		set_preset(PRESET_PROTOCOL, PRESET_OBSERVE);
		CHECK(udp_v4(source, CLIENT_PORT, SERVICE_PORT, "junk", 4) == XDP_DROP_RESULT);
		set_preset(PRESET_PROTOCOL, 1);
	}
	reset_stages();
}

static void test_anti_amp_observing_leaves_quic_to_its_own_checks(void)
{
	__u32 source = v4("198.18.202.62");

	stop_proxy();
	reset_stages();
	set_quic(1, 0, 0);
	set_quic_keys(1);
	limits.amp_ephemeral = 32768;
	push_limits();
	set_preset(PRESET_ANTI_AMP, PRESET_OBSERVE);
	CHECK(udp_v4(source, 53, 443, "\x40garbage-cid", 12) == XDP_DROP_RESULT);
	set_preset(PRESET_ANTI_AMP, 1);
	set_quic_keys(0);
	set_quic(0, 0, 0);
	reset_limits();
	reset_stages();
}

static void test_a_reset_target_takes_no_syn_the_proxy_cannot_prove(void)
{
	static const __u8 dest[8] = { IPPROTO_TCP };
	struct target_rule rule = { .proto = IPPROTO_TCP, .profile = 1, .port_high = 65535 };
	__u32 source = v4("198.18.202.63");
	__u64 shape;

	reset_stages();
	reset_synproxy();
	synproxy.handshake_ready = 0;
	push_synproxy();
	put_local("198.18.203.1");
	put_target(HOST_ADDRESS, 32, &rule, 1);
	put_target6(&rule);
	profile_one.flags = PROFILE_SYN_RESET;
	push_profile();
	push_stage(STAGE_FLAG_TARGETS | STAGE_FLAG_LOCAL_ADDRS);
	shape = synproxy_total(SYNPROXY_STAT_SHAPE_DROP);
	CHECK(syn_v4_with_options(source, SERVICE_PORT) == XDP_DROP_RESULT);
	CHECK(chained_tcp("2001:db8:63::1", NEXT_DSTOPTS, dest, sizeof(dest), SERVICE_PORT, TCP_SYN) ==
	      XDP_DROP_RESULT);
	CHECK(synproxy_total(SYNPROXY_STAT_SHAPE_DROP) == shape + 2);
	stop_proxy();
	CHECK(syn_v4_with_options(source, SERVICE_PORT) == XDP_PASS_RESULT);
	reset_stages();
}

static void test_a_target_is_found_behind_extension_headers(void)
{
	static const __u8 dest[8] = { IPPROTO_TCP };
	struct target_rule rule = { .proto = IPPROTO_TCP, .profile = 1, .port_low = 3306, .port_high = 3306 };
	__u8 chain[48] = { 0 };

	stop_proxy();
	reset_stages();
	put_target6(&rule);
	profile_one.flags = PROFILE_LISTS | PROFILE_ALLOW_ONLY;
	push_profile();
	push_stage(STAGE_FLAG_TARGETS);
	CHECK(chained_tcp("2001:db8:64::1", NEXT_DSTOPTS, dest, sizeof(dest), 3306, TCP_SYN) ==
	      XDP_DROP_RESULT);
	CHECK(chained_tcp("2001:db8:64::1", NEXT_DSTOPTS, dest, sizeof(dest), 3307, TCP_SYN) ==
	      XDP_PASS_RESULT);
	/* A chain that hides the port could lead to any of them. */
	for (int i = 0; i < 6; i++)
		chain[i * 8] = i < 5 ? NEXT_DSTOPTS : IPPROTO_TCP;
	set_preset(PRESET_L4_ANOMALY, 0);
	CHECK(chained_tcp("2001:db8:64::1", NEXT_DSTOPTS, chain, sizeof(chain), 3306, TCP_SYN) ==
	      XDP_DROP_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);
	reset_stages();
}

static void test_a_chain_past_the_walk_has_no_ports(void)
{
	__u8 chain[512] = { NEXT_DSTOPTS, 31 };

	/* The walk would stop at byte 511, where these option bytes read as a segment to 443. */
	chain[256] = IPPROTO_TCP;
	chain[257] = 31;
	chain[511] = 0x9c;
	__u8 l4[64];
	__u32 size = l4_tcp(l4, SERVICE_PORT, TCP_SYN, NULL, 0);

	stop_proxy();
	reset_stages();
	set_preset(PRESET_L4_ANOMALY, 0);
	l4[0] = 0x40;
	l4[1] = 443 >> 8;
	l4[2] = 443 & 0xff;
	enforce(FW_MODE_ALLOW_SELECTED);
	set_port(443, FW_PORT_TCP);
	CHECK(chain_v6(v6("2001:db8:65::1"), NEXT_DSTOPTS, chain, sizeof(chain), l4, size) ==
	      XDP_DROP_RESULT);
	enforce(FW_MODE_DENY_SELECTED);
	set_port(443, 0);
	set_port(SERVICE_PORT, FW_PORT_TCP);
	CHECK(chain_v6(v6("2001:db8:65::1"), NEXT_DSTOPTS, chain, sizeof(chain), l4, size) ==
	      XDP_DROP_RESULT);
	set_preset(PRESET_L4_ANOMALY, 1);
	reset_stages();
}

static void test_segments_behind_long_chains_are_unknown(void)
{
	__u8 chain[56] = { IPPROTO_TCP, 6 };
	struct synack_budget empty = { 0 };
	int local;

	stop_proxy();
	reset_stages();
	push_stage(STAGE_FLAG_TCP_STATE); /* no budget at all */
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, sizeof(chain), 8443, TCP_ACK) ==
	      XDP_DROP_RESULT);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, sizeof(chain), 8443, TCP_SYN) ==
	      XDP_PASS_RESULT);
	stage.unknown_pps = 1;
	stage.unknown_burst = 1;
	push_stage(STAGE_FLAG_TCP_STATE);
	put_zero(unknown_budget_map, &empty);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, sizeof(chain), 8443, TCP_ACK) ==
	      XDP_PASS_RESULT);
	reset_stages();

	/* Nor do they get past the check of the proxy's cookies. */
	if (!kernel_completes_cookies())
		return;
	local = listener(AF_INET6);
	reset_synproxy();
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, sizeof(chain), SYN_PORT, TCP_ACK) ==
	      XDP_DROP_RESULT);
	chain[1] = 0;
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, 8, SYN_PORT, TCP_ACK) == XDP_DROP_RESULT);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, 8, SYN_PORT, TCP_RST) == XDP_PASS_RESULT);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, 8, 8080, TCP_ACK) == XDP_PASS_RESULT);
	put_local6("2001:db8:ffff::2");
	push_stage(STAGE_FLAG_LOCAL_ADDRS);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, 8, SYN_PORT, TCP_ACK) == XDP_PASS_RESULT);
	stop_proxy();
	push_stage(0);
	CHECK(chained_tcp("2001:db8:66::1", NEXT_DSTOPTS, chain, 8, SYN_PORT, TCP_ACK) == XDP_PASS_RESULT);
	close(local);
	reset_stages();
}

static void test_a_forwarded_syn_proves_nothing(void)
{
	__u32 outside = v4("198.18.202.64");
	struct tcp_flow_key key = { .remote_port = htons(CLIENT_PORT), .local_port = htons(45000) };
	__u64 seen;
	struct frame f;

	stop_proxy();
	reset_stages();
	push_stage(STAGE_FLAG_TCP_STATE); /* no budget at all */
	key.remote[10] = key.remote[11] = key.local[10] = key.local[11] = 0xff;
	memcpy(&key.remote[12], &outside, 4);
	key.local[12] = 198;
	key.local[13] = 51;
	key.local[14] = 100;
	key.local[15] = 1;
	server_segment(&f, outside, 45000, TCP_SYN, 7000);
	CHECK(run_tc(tc_egress, &f) == TC_OK_RESULT);
	CHECK(bpf_map_lookup_elem(tcp_flows_map, &key, &seen) != 0);
	/* What answers it does. */
	CHECK(client_ack(outside, 45000, 6999, TCP_SYN | TCP_ACK) == XDP_DROP_RESULT);
	CHECK(client_ack(outside, 45000, 7001, TCP_SYN | TCP_ACK) == XDP_PASS_RESULT);
	CHECK(bpf_map_lookup_elem(tcp_flows_map, &key, &seen) == 0);
	reset_stages();
}

static void test_a_forged_syn_does_not_stall_a_connection(void)
{
	struct xdp_service_config settings = { 0 };

	stop_proxy();
	reset_stages();
	declare_service(8443, SERVICE_TLS, 0, &settings);
	CHECK(segment(8443, 50100, TCP_SYN, 1000, NULL, 0) == XDP_PASS_RESULT);
	CHECK(segment(8443, 50100, TCP_ACK, 5000000, "ciphertext", 10) == XDP_PASS_RESULT);
	/* Behind the SYN, unless it reaches into the first bytes: the receiver keeps those. */
	CHECK(segment(8443, 50100, TCP_ACK, 900, "ciphertext", 10) == XDP_PASS_RESULT);
	CHECK(segment(8443, 50100, TCP_ACK, 1000, "ciphertext", 10) == XDP_DROP_RESULT);
	CHECK(segment(8443, 50100, TCP_ACK, 1001, "ciphertext", 10) == XDP_DROP_RESULT);
	CHECK(segment(8443, 50100, TCP_ACK, 2000, "ciphertext", 10) == XDP_DROP_RESULT);
	reset_stages();
}

static void test_an_ipv6_length_of_zero_is_the_frame(void)
{
	static const __u8 hop[8] = { IPPROTO_TCP };
	__u8 l4[1400];
	__u32 size = l4_tcp(l4, 80, TCP_ACK, NULL, 0);
	struct frame f;
	int passed = 0;

	stop_proxy();
	reset_stages();
	memset(l4 + size, 0xee, sizeof(l4) - size);
	limits.rate_bytes = 1;
	limits.rate_burst = 3000;
	push_limits();
	frame_ether(&f, ETH_P_IPV6);
	frame_v6(&f, v6("2001:db8:67::1"), NEXT_HOPOPTS, hop, sizeof(hop), l4, sizeof(l4));
	f.bytes[sizeof(struct ethhdr) + 4] = f.bytes[sizeof(struct ethhdr) + 5] = 0;
	for (int i = 0; i < 10; i++)
		passed += run(f.bytes, f.size) == XDP_PASS_RESULT;
	CHECK(passed == 2);
	reset_limits();
	reset_stages();
}

static void test_a_pass_set_does_not_open_the_firewall(void)
{
	struct xdp_service_config settings = { 0 };
	__u32 source = v4("198.18.202.65");
	__u64 passed, listed, dropped;

	stop_proxy();
	reset_stages();
	enforce(FW_MODE_ALLOW_SELECTED);
	put_cidr4("198.18.202.0", 24, CIDR_ACTION_DROP, PRESET_GEOBLOCK);
	put_cidr4_set("198.18.202.64", 28, CIDR_ACTION_TRUST, 0, CIDR_SET_MANAGED | 0x123);
	CHECK(syn_from(source, SSH_PORT) == XDP_PASS_RESULT);
	CHECK(syn_from(source, SERVICE_PORT) == XDP_DROP_RESULT);
	/* The administrators L7 writes, and what the CLI and attach trust. */
	put_cidr4_set("198.18.202.64", 28, CIDR_ACTION_TRUST, 0, CIDR_SET_TRUSTED);
	CHECK(syn_from(source, SERVICE_PORT) == XDP_PASS_RESULT);
	put_cidr4_set("198.18.202.64", 28, CIDR_ACTION_TRUST, 0, CIDR_SET_LOCAL);
	CHECK(syn_from(source, SERVICE_PORT) == XDP_PASS_RESULT);
	reset_stages();

	declare_service(GAME_PORT, SERVICE_MUMBLE, 1, &settings);
	CHECK(game(source, "abcd", 4) == XDP_PASS_RESULT);
	put_cidr4_set("198.18.202.64", 28, CIDR_ACTION_TRUST, 0, CIDR_SET_MANAGED | 0x123);
	passed = stat_total(STAT_PASSED);
	listed = stat_total(STAT_WHITELISTED);
	dropped = stat_total(PRESET_PROTOCOL);
	CHECK(game(source, "abcd", 4) == XDP_DROP_RESULT);
	CHECK(game(source, "abcde", 5) == XDP_PASS_RESULT);
	CHECK(stat_total(STAT_PASSED) == passed && stat_total(STAT_WHITELISTED) == listed + 1);
	CHECK(stat_total(PRESET_PROTOCOL) == dropped + 1);
	del_cidr4("198.18.202.64", 28);
	del_cidr4("198.18.202.0", 24);
	reset_stages();
}

static struct dst_traffic destination_total(const struct bucket_key *key)
{
	int cpus = libbpf_num_possible_cpus();
	struct dst_traffic values[cpus > 0 ? cpus : 1], total = { 0 };

	if (bpf_map_lookup_elem(destinations_map, key, values))
		return total;
	for (int i = 0; i < cpus; i++) {
		total.packets += values[i].packets;
		total.bytes += values[i].bytes;
		for (int class = 0; class < DST_CLASSES; class++)
			total.class_bytes[class] += values[i].class_bytes[class];
		if (values[i].amp_port)
			total.amp_port = values[i].amp_port;
	}
	return total;
}

static void test_destinations_count_what_arrives_by_class(void)
{
	struct bucket_key key = { 0 };
	__u32 addr = v4(HOST_ADDRESS), source = v4("198.18.203.1"), ntp = 123;
	__u8 on = 1, l4[64] = { 0 };
	struct dst_traffic seen;
	__u64 sum = 0;

	reset_stages();
	clear_map(destinations_map, sizeof(key));
	key.addr[10] = key.addr[11] = 0xff;
	memcpy(&key.addr[12], &addr, 4);
	if (bpf_map_update_elem(amp_ports, &ntp, &on, BPF_ANY))
		abort();

	udp_v4(source, 5000, GAME_PORT, "x", 1);
	CHECK(destination_total(&key).packets == 0);

	push_stage(STAGE_FLAG_DESTINATIONS);
	udp_v4(source, 5000, GAME_PORT, "x", 1);
	/* Dropped here, but the link carried it all the same. */
	CHECK(udp_v4(source, 123, 443, "x", 1) == XDP_DROP_RESULT);
	tcp_v4(source, 443, TCP_SYN, NULL, 0);
	tcp_v4(source, 443, TCP_ACK, NULL, 0);
	send_v4(source, 1, l4, 8, NO_FRAGMENT);
	send_v4(source, 17, l4, 16, htons(0x2000));
	send_v4(source, 47, l4, 16, NO_FRAGMENT);

	seen = destination_total(&key);
	CHECK(seen.packets == 7);
	CHECK(seen.amp_port == 123);
	for (int class = 0; class < DST_CLASSES; class++) {
		CHECK(seen.class_bytes[class] > 0);
		sum += seen.class_bytes[class];
	}
	CHECK(sum == seen.bytes);
	clear_map(destinations_map, sizeof(key));
	reset_stages();
}

/* Any IPv6 network has more addresses than the table, so a flood over one must not outrun it. */
static void test_a_flood_over_more_destinations_than_the_table_holds_is_counted(void)
{
	enum { PACKETS = 60000 };
	__u8 datagram[20], more;
	__u32 size = l4_udp(datagram, 5000, GAME_PORT, "flood", 5);
	struct bucket_key key, next;
	__u64 packets = 0, bytes = 0, spent = 0;
	struct frame f;

	reset_stages();
	clear_map(destinations_map, sizeof(key));
	push_stage(STAGE_FLAG_DESTINATIONS);
	put_ban6(v6("2001:db8:fc::1"), 0, PRESET_DITCHDDOS);
	for (__u32 i = 0; i < PACKETS; i++) {
		LIBBPF_OPTS(bpf_test_run_opts, opts, .data_in = f.bytes, .repeat = 1);
		__u32 host = htonl(i);

		frame_ether(&f, ETH_P_IPV6);
		frame_v6(&f, v6("2001:db8:fc::1"), 17, NULL, 0, datagram, size);
		memcpy(&f.bytes[14 + 24 + 12], &host, sizeof(host));
		opts.data_size_in = f.size;
		if (bpf_prog_test_run_opts(program, &opts))
			abort();
		spent += opts.duration;
	}
	more = !bpf_map_get_next_key(destinations_map, NULL, &key);
	while (more) {
		struct dst_traffic seen = destination_total(&key);

		packets += seen.packets;
		bytes += seen.bytes;
		more = !bpf_map_get_next_key(destinations_map, &key, &next);
		key = next;
	}
	printf("destinations: %llu of %u packets counted, %llu ns each\n", (unsigned long long)packets,
	       PACKETS, (unsigned long long)(spent / PACKETS));
	CHECK(packets > PACKETS / 4 * 3 && packets < PACKETS / 4 * 5);
	CHECK(bytes == packets * f.size);
	clear_map(destinations_map, sizeof(key));
	reset_stages();
}

static __u64 fuzz_state;

static __u32 fuzz_below(__u32 limit)
{
	fuzz_state ^= fuzz_state << 13;
	fuzz_state ^= fuzz_state >> 7;
	fuzz_state ^= fuzz_state << 17;
	return (__u32)(fuzz_state >> 33) % limit;
}

/* A packet for one of the declared services, with what often starts one of its messages. */
static void fuzz_frame(struct frame *f, __u32 source4, struct in6_addr source6)
{
	static const __u8 protocols[] = { 6, 6, 6, 17, 17, 17, 17, 1, 58, 47 };
	static const __u8 starts[][8] = {
		{ 0xff, 0xff, 0xff, 0xff, 0x54, 'S', 'o', 'u' }, { 0x16, 3, 1, 2, 0, 1, 0, 1 },
		{ 'G', 'E', 'T', ' ', '/', ' ', 'H', 'T' },      { 0xc0, 0, 0, 0, 1, 8, 1, 2 },
		{ 0x10, 0, 0xff, 0xff, 0xfe, 9, 'l', 'o' },      { 0, 1, 0, 8, 0x21, 0x12, 0xa4, 0x42 },
		{ 1, 0, 0, 0, 0, 0, 0, 0 },                      { 0x12, 0x34, 1, 0, 0, 1, 0, 0 },
	};
	__u8 l4[1400], proto = protocols[fuzz_below(sizeof(protocols))];
	__u8 chain[24] = { proto, 0 };
	__u32 size = 8 + fuzz_below(fuzz_below(4) ? 100 : 1300);
	__u32 header = proto == 6 ? 20 : 8;
	__u16 port = htons((__u16)(2000 + fuzz_below(SERVICE_KINDS)));

	for (__u32 i = 0; i < size; i++)
		l4[i] = (__u8)fuzz_below(256);
	if (proto == 6 || proto == 17)
		memcpy(&l4[2], &port, sizeof(port));
	if (proto == 6 && size >= 20) {
		static const __u8 flags[] = { TCP_SYN, TCP_SYN, TCP_ACK, TCP_PSH | TCP_ACK, TCP_RST };

		l4[12] = (__u8)((5 + fuzz_below(4)) << 4);
		l4[13] = flags[fuzz_below(sizeof(flags))];
	}
	if (proto == 17) {
		__u16 length = htons((__u16)size);

		memcpy(&l4[4], &length, sizeof(length));
	}
	if (size >= header + 8 && fuzz_below(3))
		memcpy(&l4[header], starts[fuzz_below(8)], 8);

	frame_ether(f, 0);
	if (!fuzz_below(8)) {
		__u16 tag[2] = { htons(5), 0 };

		f->bytes[12] = 0x81;
		frame_put(f, tag, sizeof(tag));
	}
	__u16 type = htons(fuzz_below(2) ? ETH_P_IP : ETH_P_IPV6);

	memcpy(&f->bytes[f->size - 2], &type, sizeof(type));
	if (type == htons(ETH_P_IP)) {
		frame_v4(f, source4, proto, l4, size, fuzz_below(8) ? NO_FRAGMENT : (__u16)fuzz_below(65536));
	} else {
		static const __u8 kinds[] = { NEXT_HOPOPTS, NEXT_ROUTING, NEXT_FRAGMENT, NEXT_DSTOPTS };
		__u32 extension = fuzz_below(4) ? 0 : 8 * (1 + fuzz_below(3));

		chain[1] = extension ? (__u8)(extension / 8 - 1) : 0;
		frame_v6(f, source6, extension ? kinds[fuzz_below(4)] : proto, chain, extension, l4, size);
	}
}

/* Changes up to four bytes and sometimes the length, but never where the source is read. */
static void fuzz_mutate(struct frame *f, int keep_source)
{
	__u32 ip = f->bytes[12] == 0x81 ? 18 : 14;
	int six = f->bytes[ip - 2] == 0x86;
	__u32 source = ip + (six ? 8 : 12), source_end = source + (six ? 16 : 4);

	for (__u32 count = fuzz_below(5); count; count--) {
		__u32 at = fuzz_below(4) ? ip + fuzz_below(64) : fuzz_below(f->size);

		if (at >= f->size)
			continue;
		if (keep_source && (at < ip || at == ip || (at >= source && at < source_end)))
			continue;
		f->bytes[at] = fuzz_below(2) ? (__u8)fuzz_below(256) : f->bytes[at] ^ (__u8)(1 << fuzz_below(8));
	}
	if (!fuzz_below(8))
		f->size = 14 + fuzz_below(f->size - 13);
}

static int fuzz_failed(const char *what, const struct frame *f, int verdict)
{
	printf("fuzz: %s (verdict %d):", what, verdict);
	for (__u32 i = 0; i < f->size && i < 160; i++)
		printf("%s%02x", i % 4 ? "" : " ", f->bytes[i]);
	puts("");
	return 1;
}

/* DATAPATH_FUZZ_FRAMES sends more, DATAPATH_FUZZ_SEED others. */
static void test_random_packets_break_no_promise(void)
{
	static const char *const what[] = { "defaults", "every stage" };
	const char *raw = getenv("DATAPATH_FUZZ_FRAMES"), *seed = getenv("DATAPATH_FUZZ_SEED");
	__u32 frames = raw ? (__u32)atoi(raw) : 100000;
	struct xdp_proto_config meter = { .rate_milli = 1000 * 1000, .burst = 1000 };
	struct xdp_service_config service = { .rate_milli = 1000 * 1000, .burst = 1000 };
	__u32 passed = 0, answered = 0;
	struct frame f, out;

	for (int stages = 0; stages < 2; stages++) {
		int failed = 0;

		fuzz_state = 0x9e3779b97f4a7c15ULL + (seed ? strtoull(seed, NULL, 0) : 0);
		reset_limits();
		reset_stages();
		if (stages) {
			for (__u32 kind = 1; kind < SERVICE_KINDS; kind++) {
				if (kind < PROTO_KINDS)
					declare(2000 + kind, kind, kind != PROTO_SSH && kind != PROTO_FTP, &meter);
				else
					declare_service(2000 + kind, kind, kind != SERVICE_MINECRAFT &&
							(kind < SERVICE_TLS || kind > SERVICE_RDP), &service);
			}
			target_whole_host();
			put_local(HOST_ADDRESS);
			push_stage(0x7f);
			reset_synproxy();
			for (__u32 kind = SERVICE_TLS; kind <= SERVICE_RDP; kind++)
				list_port(2000 + kind, 1);
		}
		put_ban4(v4("198.18.250.1"), 0, PRESET_DITCHDDOS);
		put_ban6(v6("2001:db8:fa:1::1"), 0, PRESET_DITCHDDOS);
		for (__u32 i = 0; i < frames && failed < 5; i++) {
			int banned = !fuzz_below(4), verdict;
			struct in6_addr six = v6("2001:db8:fb::1");

			six.s6_addr[7] = (__u8)fuzz_below(256);
			fuzz_frame(&f, banned ? v4("198.18.250.1") : htonl(0xc612fb00U + fuzz_below(256)),
				   banned ? v6("2001:db8:fa:1::1") : six);
			fuzz_mutate(&f, banned);
			verdict = run_out(&f, &out);
			/* The note for the tc program comes out ahead of the packet, which it does not touch. */
			if (verdict == XDP_PASS_RESULT && out.size == f.size + 4) {
				out.size -= 4;
				memmove(out.bytes, out.bytes + 4, out.size);
			}
			passed += verdict == XDP_PASS_RESULT;
			answered += verdict == XDP_TX_RESULT;
			if (verdict != XDP_PASS_RESULT && verdict != XDP_DROP_RESULT && verdict != XDP_TX_RESULT)
				failed += fuzz_failed("no verdict", &f, verdict);
			else if (verdict == XDP_PASS_RESULT &&
				 (out.size != f.size || memcmp(out.bytes, f.bytes, f.size)))
				failed += fuzz_failed("a packet that passes was changed", &f, verdict);
			else if (banned && verdict != XDP_DROP_RESULT)
				failed += fuzz_failed("a banned source got through", &f, verdict);
		}
		printf("fuzz with %s: %u frames, %u passed, %u answered\n", what[stages], frames, passed, answered);
		CHECK(failed == 0);
		CHECK(passed > frames / 100);
		CHECK(!stages || answered > frames / 1000);
		passed = answered = 0;
	}
	for (__u32 kind = SERVICE_TLS; kind <= SERVICE_RDP; kind++)
		list_port(2000 + kind, 0);
	stop_proxy();
	reset_limits();
	reset_stages();
}

static void test_stages(struct bpf_object *object)
{
	destinations_map = map_fd(object, "xdp_destinations");
	stage_map = map_fd(object, "xdp_stage_config");
	targets_map = map_fd(object, "xdp_targets");
	profiles_map = map_fd(object, "xdp_profiles");
	target_lists_map = map_fd(object, "xdp_target_lists");
	target_stats_map = map_fd(object, "xdp_target_stats");
	observed_map = map_fd(object, "xdp_observed");
	local_addrs_map = map_fd(object, "xdp_local_addrs");
	tcp_flows_map = map_fd(object, "xdp_tcp_flows");
	tcp_half_map = map_fd(object, "xdp_tcp_half");
	service_config_map = map_fd(object, "xdp_service_config");
	service_stats_map = map_fd(object, "xdp_service_stats");
	service_pending_map = map_fd(object, "xdp_service_pending");
	signatures_map = map_fd(object, "xdp_signatures");
	signature_stats_map = map_fd(object, "xdp_signature_stats");
	samples_ring = map_fd(object, "xdp_samples");
	programs_map = map_fd(object, "xdp_programs");
	unknown_budget_map = map_fd(object, "xdp_unknown_budget");
	synproxy.active = 0;
	push_synproxy();
	reset_limits();
	reset_guard();

	test_a_target_has_limits_of_its_own();
	test_a_target_never_shares_a_bucket_with_the_host();
	test_the_longest_prefix_and_first_rule_pick_the_profile();
	test_a_target_decides_presets_for_itself();
	test_a_target_has_source_lists_of_its_own();
	test_observing_counts_what_it_would_drop();
	test_source_queries_are_metered_and_game_traffic_is_not();
	test_fivem_meters_queries_packets_and_connections();
	test_raknet_checks_the_magic_where_each_message_has_it();
	test_webrtc_takes_stun_and_dtls();
	test_teamspeak_openvpn_mumble_and_sip_shapes();
	test_minecraft_opens_with_a_handshake();
	test_tcp_services_check_the_first_bytes();
	test_udp_services_check_their_shapes();
	test_segments_of_no_connection_drop();
	test_tcp_state_knows_the_sockets_of_this_host();
	test_the_proxy_never_touches_forwarded_addresses();
	test_a_forwarded_target_proves_sources_by_a_reset();
	test_signatures_match_what_samples_show();
	test_an_observing_preset_hides_no_enforced_one();
	test_anti_amp_observing_leaves_quic_to_its_own_checks();
	test_a_reset_target_takes_no_syn_the_proxy_cannot_prove();
	test_a_target_is_found_behind_extension_headers();
	test_a_chain_past_the_walk_has_no_ports();
	test_segments_behind_long_chains_are_unknown();
	test_a_forwarded_syn_proves_nothing();
	test_a_forged_syn_does_not_stall_a_connection();
	test_an_ipv6_length_of_zero_is_the_frame();
	test_a_pass_set_does_not_open_the_firewall();
	test_destinations_count_what_arrives_by_class();
	test_a_flood_over_more_destinations_than_the_table_holds_is_counted();
	test_random_packets_break_no_promise();
	/* Last: it takes the programs out of the array. */
	test_a_missing_stage_leaves_the_verdict();
}
