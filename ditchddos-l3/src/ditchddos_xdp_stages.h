/*
 * The commands for what the tail-called programs do: targets, services, TCP state and signatures.
 * Included by ditchddos_xdp.c alone.
 */

struct service {
	const char *name;
	__u32 kind;
	__u32 proto;
	struct xdp_service_config defaults;
};

/* Mirrors the service defaults of ditchddos-l7. docs/services.md says where each comes from. */
static const struct service services[] = {
	{ "source", SERVICE_SOURCE, IPPROTO_UDP, { .rate_milli = 10000, .burst = 20 } },
	{ "fivem", SERVICE_FIVEM, IPPROTO_UDP,
	  { .rate_milli = 1000, .burst = 3, .all_pps = 600, .all_burst = 900, .total_pps = 2000,
	    .total_burst = 4000 } },
	{ "fivem_tcp", SERVICE_FIVEM_TCP, IPPROTO_TCP,
	  { .rate_milli = 5000, .burst = 16, .total_pps = 20000, .total_burst = 40000 } },
	{ "minecraft", SERVICE_MINECRAFT, IPPROTO_TCP, { .rate_milli = 3334, .burst = 10 } },
	{ "raknet", SERVICE_RAKNET, IPPROTO_UDP, { .all_pps = 400, .all_burst = 600 } },
	{ "webrtc", SERVICE_WEBRTC, IPPROTO_UDP, { 0 } },
	{ "teamspeak", SERVICE_TEAMSPEAK, IPPROTO_UDP, { .all_pps = 400, .all_burst = 800 } },
	{ "openvpn", SERVICE_OPENVPN, IPPROTO_UDP, { .rate_milli = 10000, .burst = 100 } },
	{ "mumble", SERVICE_MUMBLE, IPPROTO_UDP, { .all_pps = 300, .all_burst = 600 } },
	{ "sip", SERVICE_SIP, IPPROTO_UDP, { .rate_milli = 8000, .burst = 16 } },
	{ "cs2", SERVICE_CS2, IPPROTO_UDP, { .rate_milli = 10000, .burst = 20 } },
	{ "csgo", SERVICE_CSGO, IPPROTO_UDP, { .rate_milli = 10000, .burst = 20 } },
	{ "scpsl", SERVICE_SCPSL, IPPROTO_UDP, { 0 } },
	{ "dns", SERVICE_DNS, IPPROTO_UDP, { .rate_milli = 100000, .burst = 200 } },
	{ "dns_tcp", SERVICE_DNS_TCP, IPPROTO_TCP, { 0 } },
	{ "tls", SERVICE_TLS, IPPROTO_TCP, { 0 } },
	{ "http", SERVICE_HTTP, IPPROTO_TCP, { 0 } },
	{ "redis", SERVICE_REDIS, IPPROTO_TCP, { 0 } },
	{ "rdp", SERVICE_RDP, IPPROTO_TCP, { 0 } },
	{ "rdp_udp", SERVICE_RDP_UDP, IPPROTO_UDP, { 0 } },
	{ "wireguard", SERVICE_WIREGUARD, IPPROTO_UDP, { .rate_milli = 2000, .burst = 10 } },
	{ "quic", SERVICE_QUIC, IPPROTO_UDP, { 0 } },
	{ "tcp", SERVICE_TCP, IPPROTO_TCP, { .rate_milli = 60000, .burst = 20 } },
	{ "udp", SERVICE_UDP, IPPROTO_UDP, { .all_pps = 300, .all_burst = 600 } },
};

static const struct xdp_stage_config default_stage = {
	.sample_one_in = 1,
	.unknown_pps = 100,
	.unknown_burst = 200,
	.flow_idle_secs = 7200,
	.sample_max_pps = 1000,
};

struct profile_flag {
	const char *name;
	__u32 bit;
};

static const struct profile_flag profile_flags[] = {
	{ "observe", PROFILE_OBSERVE },	      { "ignore_lists", PROFILE_IGNORE_LISTS },
	{ "allow_only", PROFILE_ALLOW_ONLY }, { "syn_reset", PROFILE_SYN_RESET },
	{ "no_tcp_state", PROFILE_NO_TCP_STATE },
};

static const char *const preset_states[] = { "off", "on", "observe" };

static __u32 parse_state(const char *text)
{
	for (__u32 i = 0; i < ARRAY_SIZE(preset_states); i++)
		if (!strcmp(text, preset_states[i]))
			return i;
	fail("not a state: %s (on, off or observe)", text);
	return 0;
}

static const struct service *find_service(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(services); i++)
		if (!strcmp(services[i].name, name))
			return &services[i];
	return NULL;
}

static const char *service_name(__u32 kind)
{
	static const char *const older[PROTO_KINDS] = {
		[PROTO_WIREGUARD] = "wireguard", [PROTO_DNS] = "dns", [PROTO_DNS_RESOLVER] = "resolver",
		[PROTO_FTP] = "ftp",		 [PROTO_SSH] = "ssh",
	};

	for (size_t i = 0; i < ARRAY_SIZE(services); i++)
		if (services[i].kind == kind)
			return services[i].name;
	return kind < PROTO_KINDS && older[kind] ? older[kind] : "unknown";
}

static void read_stage(int fd, struct xdp_stage_config *stage)
{
	if (bpf_map_lookup_elem(fd, &(__u32){ 0 }, stage))
		fail("reading the stage configuration: %s", strerror(errno));
}

static void write_stage(int fd, const struct xdp_stage_config *stage)
{
	if (bpf_map_update_elem(fd, &(__u32){ 0 }, stage, BPF_ANY))
		fail("writing the stage configuration: %s", strerror(errno));
}

static void change_stage_flags(__u32 set, __u32 clear)
{
	struct xdp_stage_config stage;
	int fd = open_map("xdp_stage_config");

	read_stage(fd, &stage);
	stage.flags = (stage.flags & ~clear) | set;
	write_stage(fd, &stage);
	close(fd);
}

static void seed_stages(void)
{
	struct xdp_profile profile = { .limits = default_limits, .guard = default_guard };
	int stage_fd = open_map("xdp_stage_config"), config_fd = open_map("xdp_service_config");
	int presets_fd = open_map("xdp_presets_config"), profiles_fd = open_map("xdp_profiles");
	__u32 on = PRESET_ON;

	write_stage(stage_fd, &default_stage);
	for (size_t i = 0; i < ARRAY_SIZE(services); i++)
		if (bpf_map_update_elem(config_fd, &services[i].kind, &services[i].defaults, BPF_ANY))
			fail("seeding the service %s: %s", services[i].name, strerror(errno));
	/* What switches these on is their stage flag. */
	for (__u32 id = PRESET_TCP_STATE; id <= PRESET_SIGNATURE; id++)
		if (bpf_map_update_elem(presets_fd, &id, &on, BPF_ANY))
			fail("seeding preset %u: %s", id, strerror(errno));
	for (__u32 id = 1; id < PROFILE_SLOTS; id++)
		if (bpf_map_update_elem(profiles_fd, &id, &profile, BPF_ANY))
			fail("seeding profile %u: %s", id, strerror(errno));
	close(stage_fd);
	close(config_fd);
	close(presets_fd);
	close(profiles_fd);
}

static void mapped_address(__u8 *out, int family, const void *address)
{
	memset(out, 0, 16);
	if (family == AF_INET) {
		out[10] = out[11] = 0xff;
		memcpy(out + 12, address, 4);
	} else {
		memcpy(out, address, 16);
	}
}

/* An address the network configured, not one the kernel gives an interface by itself. */
static int configured_address(int family, const void *addr)
{
	const __u8 *byte = addr;

	if (family == AF_INET)
		return byte[0] != 127 && !(byte[0] == 169 && byte[1] == 254);
	return !IN6_IS_ADDR_LOOPBACK((const struct in6_addr *)addr) &&
	       !IN6_IS_ADDR_LINKLOCAL((const struct in6_addr *)addr);
}

/*
 * The addresses of this host, new ones before old ones go, so that none is missing in between. What
 * is not listed counts as forwarded, which the SYN proxy leaves alone. Attach at boot runs before
 * the network is up: a list without one configured address then counts every address as local.
 */
static void refresh_local_addresses(void)
{
	struct bucket_key wanted[LOCAL_ADDR_MAX_ENTRIES], key, next;
	struct ifaddrs *addresses, *at;
	int fd = open_map("xdp_local_addrs");
	void *previous = NULL;
	size_t count = 0;
	int configured = 0;
	__u8 one = 1;

	if (getifaddrs(&addresses))
		fail("listing interface addresses: %s", strerror(errno));
	for (at = addresses; at; at = at->ifa_next) {
		int family = at->ifa_addr ? at->ifa_addr->sa_family : AF_UNSPEC;
		const void *addr;

		if (family != AF_INET && family != AF_INET6)
			continue;
		addr = family == AF_INET ? (void *)&((struct sockaddr_in *)at->ifa_addr)->sin_addr :
					   (void *)&((struct sockaddr_in6 *)at->ifa_addr)->sin6_addr;
		configured |= configured_address(family, addr);
		if (count == LOCAL_ADDR_MAX_ENTRIES) {
			fprintf(stderr, "ditchddos-xdp: more than %d addresses: all count as local\n",
				LOCAL_ADDR_MAX_ENTRIES);
			freeifaddrs(addresses);
			close(fd);
			change_stage_flags(0, STAGE_FLAG_LOCAL_ADDRS);
			return;
		}
		mapped_address(wanted[count].addr, family, addr);
		if (bpf_map_update_elem(fd, &wanted[count], &one, BPF_ANY))
			fail("recording a local address: %s", strerror(errno));
		count++;
	}
	freeifaddrs(addresses);
	while (!bpf_map_get_next_key(fd, previous, &next)) {
		size_t i;

		for (i = 0; i < count && memcmp(&wanted[i], &next, sizeof(next)); i++)
			;
		if (i == count) {
			bpf_map_delete_elem(fd, &next);
			previous = NULL;
			continue;
		}
		key = next;
		previous = &key;
	}
	close(fd);
	change_stage_flags(configured ? STAGE_FLAG_LOCAL_ADDRS : 0,
			   configured ? 0 : STAGE_FLAG_LOCAL_ADDRS);
}

static __u64 per_cpu_sum(int fd, __u32 slot, size_t words, size_t word)
{
	int cpus = libbpf_num_possible_cpus();
	__u64 *values, total = 0;

	if (cpus <= 0)
		fail("cannot count CPUs");
	values = calloc((size_t)cpus * words, sizeof(*values));
	if (!values)
		fail("out of memory");
	if (!bpf_map_lookup_elem(fd, &slot, values))
		for (int cpu = 0; cpu < cpus; cpu++)
			total += values[(size_t)cpu * words + word];
	free(values);
	return total;
}

static void format_mapped(const __u8 *addr, __u32 bits, char *text, size_t size)
{
	static const __u8 mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	char address[INET6_ADDRSTRLEN];

	if (bits >= 96 && !memcmp(addr, mapped, sizeof(mapped))) {
		format_address(AF_INET, addr + 12, address, sizeof(address));
		snprintf(text, size, "%s/%u", address, bits - 96);
	} else {
		format_address(AF_INET6, addr, address, sizeof(address));
		snprintf(text, size, "%s/%u", address, bits);
	}
}

static void print_services(void)
{
	int config_fd = open_map("xdp_service_config"), stats_fd = open_map("xdp_service_stats");

	for (size_t i = 0; i < ARRAY_SIZE(services); i++) {
		__u32 kind = services[i].kind;
		struct xdp_service_config c;

		if (bpf_map_lookup_elem(config_fd, &kind, &c))
			fail("reading the service %s: %s", services[i].name, strerror(errno));
		printf("service %-10s %s, rate %llu.%03llu/s burst %llu, packets %llu/s burst %llu, "
		       "total %llu/s burst %llu, dropped %llu by shape, %llu by rate\n",
		       services[i].name, services[i].proto == IPPROTO_TCP ? "tcp" : "udp",
		       (unsigned long long)c.rate_milli / 1000, (unsigned long long)c.rate_milli % 1000,
		       (unsigned long long)c.burst, (unsigned long long)c.all_pps,
		       (unsigned long long)c.all_burst, (unsigned long long)c.total_pps,
		       (unsigned long long)c.total_burst,
		       (unsigned long long)per_cpu_sum(stats_fd,
						       SERVICE_STAT(kind, PROTO_REASON_SHAPE), 1, 0),
		       (unsigned long long)per_cpu_sum(stats_fd,
						       SERVICE_STAT(kind, PROTO_REASON_RATE), 1, 0));
	}
	close(config_fd);
	close(stats_fd);
}

static int any_service_port(int ports_fd)
{
	for (__u32 port = 0; port < PORT_SLOTS; port++) {
		__u32 cell = 0;

		if (!bpf_map_lookup_elem(ports_fd, &port, &cell) &&
		    (((cell >> FW_PORT_TCP_KIND_SHIFT) & 0xff) >= PROTO_KINDS ||
		     ((cell >> FW_PORT_UDP_KIND_SHIFT) & 0xff) >= PROTO_KINDS))
			return 1;
	}
	return 0;
}

static int cmd_service(int argc, char **argv)
{
	const struct service *service;
	struct xdp_service_config config;
	int fd;

	if (argc == 1 || (argc == 2 && !strcmp(argv[1], "list"))) {
		print_services();
		return 0;
	}
	if (argc == 4 && !strcmp(argv[1], "port") && !strcmp(argv[2], "del")) {
		fail("name the protocol: service port del tcp|udp|tcp_udp PORT");
	}
	if (!strcmp(argv[1], "port") && (argc == 5)) {
		int add = !strcmp(argv[2], "add"), ports_fd = open_map("xdp_fw_ports");
		unsigned long first, last;
		__u32 kind = 0, protocols;

		if (add) {
			service = find_service(argv[3]);
			if (!service)
				fail("unknown service: %s", argv[3]);
			kind = service->kind;
			protocols = service->proto == IPPROTO_TCP ? FW_PORT_TCP : FW_PORT_UDP;
		} else if (!strcmp(argv[2], "del")) {
			protocols = firewall_proto_bits(argv[3]);
		} else {
			usage();
			return 2;
		}
		parse_port_range(argv[4], &first, &last);
		for (unsigned long port = first; port <= last; port++) {
			__u32 key = (__u32)port, cell = 0;

			bpf_map_lookup_elem(ports_fd, &key, &cell);
			for (__u32 bit = FW_PORT_TCP; bit <= FW_PORT_UDP; bit <<= 1) {
				__u32 shift = bit == FW_PORT_TCP ? FW_PORT_TCP_KIND_SHIFT :
								   FW_PORT_UDP_KIND_SHIFT;
				__u32 now = (cell >> shift) & 0xff;

				if (!(protocols & bit))
					continue;
				if (now && now < PROTO_KINDS)
					fail("port %lu belongs to the service %s, which ditchddos sets",
					     port, service_name(now));
				cell = (cell & ~(0xffU << shift)) | (kind << shift);
			}
			if (bpf_map_update_elem(ports_fd, &key, &cell, BPF_ANY))
				fail("writing port %lu: %s", port, strerror(errno));
		}
		if (any_service_port(ports_fd))
			change_stage_flags(STAGE_FLAG_SERVICES, 0);
		else
			change_stage_flags(0, STAGE_FLAG_SERVICES);
		close(ports_fd);
		return 0;
	}

	service = find_service(argv[1]);
	if (!service || argc < 4 || argc > 5)
		usage();
	fd = open_map("xdp_service_config");
	if (bpf_map_lookup_elem(fd, &service->kind, &config))
		fail("reading the service %s: %s", service->name, strerror(errno));
	if (!strcmp(argv[2], "rate")) {
		parse_rate(argc - 3, argv + 3, &config.rate_milli, &config.burst);
		config.rate_milli *= 1000;
	} else if (!strcmp(argv[2], "packets")) {
		parse_rate(argc - 3, argv + 3, &config.all_pps, &config.all_burst);
	} else if (!strcmp(argv[2], "total")) {
		parse_rate(argc - 3, argv + 3, &config.total_pps, &config.total_burst);
	} else {
		usage();
	}
	if (bpf_map_update_elem(fd, &service->kind, &config, BPF_ANY))
		fail("writing the service %s: %s", service->name, strerror(errno));
	close(fd);
	return 0;
}

static void print_tcpstate(void)
{
	struct xdp_stage_config stage;
	struct xdp_fw_config firewall;
	__u32 id = PRESET_TCP_STATE, state = 0;
	int fd = open_map("xdp_stage_config"), presets_fd = open_map("xdp_presets_config");
	int firewall_fd = open_map("xdp_fw_config");

	read_stage(fd, &stage);
	read_firewall(firewall_fd, &firewall);
	bpf_map_lookup_elem(presets_fd, &id, &state);
	printf("tcpstate: %s, unknown segments %llu/s burst %llu, forwarded connections %s\n",
	       !(stage.flags & STAGE_FLAG_TCP_STATE) ? "off" : preset_states[state < 3 ? state : 0],
	       (unsigned long long)stage.unknown_pps, (unsigned long long)stage.unknown_burst,
	       firewall.flows_ready ? "tracked" : "not judged (no TC program)");
	close(fd);
	close(presets_fd);
	close(firewall_fd);
}

static int cmd_tcpstate(int argc, char **argv)
{
	struct xdp_stage_config stage;
	__u32 id = PRESET_TCP_STATE, state;
	int fd;

	if (argc == 1 || (argc == 2 && !strcmp(argv[1], "status"))) {
		print_tcpstate();
		return 0;
	}
	if (!strcmp(argv[1], "budget") && (argc == 3 || argc == 4)) {
		fd = open_map("xdp_stage_config");
		read_stage(fd, &stage);
		parse_rate(argc - 2, argv + 2, &stage.unknown_pps, &stage.unknown_burst);
		write_stage(fd, &stage);
		close(fd);
		return 0;
	}
	if (argc != 2)
		usage();
	state = parse_state(argv[1]);
	fd = open_map("xdp_presets_config");
	if (bpf_map_update_elem(fd, &id, &state, BPF_ANY))
		fail("writing the TCP state preset: %s", strerror(errno));
	close(fd);
	change_stage_flags(state ? STAGE_FLAG_TCP_STATE : 0, state ? 0 : STAGE_FLAG_TCP_STATE);
	if (state == PRESET_ON)
		puts("forwarded connections that opened earlier pass once their server has sent something; "
		     "`tcpstate observe` for a while first learns them without a drop");
	return 0;
}

static __u32 parse_profile(const char *text)
{
	unsigned long long id = parse_count(text);

	if (!id || id >= PROFILE_SLOTS)
		fail("a profile is a number from 1 to %d", PROFILE_SLOTS - 1);
	return (__u32)id;
}

static void read_target_profile(int fd, __u32 id, struct xdp_profile *profile)
{
	if (bpf_map_lookup_elem(fd, &id, profile))
		fail("reading profile %u: %s", id, strerror(errno));
}

static void print_target_profile(__u32 id)
{
	struct xdp_profile profile;
	int fd = open_map("xdp_profiles");

	read_target_profile(fd, id, &profile);
	close(fd);
	for (size_t i = 0; i < ARRAY_SIZE(limits); i++)
		printf("limit %-14s %llu\n", limits[i].name,
		       (unsigned long long)*(__u64 *)((char *)&profile.limits + limits[i].offset));
	for (size_t i = 0; i < ARRAY_SIZE(guard_fields); i++)
		printf("guard %-14s %llu\n", guard_fields[i].name,
		       (unsigned long long)*(__u64 *)((char *)&profile.guard + guard_fields[i].offset));
	for (size_t i = 0; i < ARRAY_SIZE(profile_flags); i++)
		printf("flag %-15s %s\n", profile_flags[i].name,
		       profile.flags & profile_flags[i].bit ? "on" : "off");
	for (size_t i = 0; i < ARRAY_SIZE(presets); i++) {
		__u32 bit = 1U << presets[i].id;

		if (profile.preset_override & bit)
			printf("preset %-13s %s\n", presets[i].name,
			       profile.preset_value & bit ? "on" : "off");
	}
}

static void list_targets(void)
{
	struct target_key key, next;
	int fd = open_map("xdp_targets"), stats_fd = open_map("xdp_target_stats");
	__u8 used[PROFILE_SLOTS] = { 0 };
	void *previous = NULL;
	char address[INET6_ADDRSTRLEN + 24];

	while (!bpf_map_get_next_key(fd, previous, &next)) {
		struct target_entry entry;

		key = next;
		previous = &key;
		if (bpf_map_lookup_elem(fd, &key, &entry))
			continue;
		format_mapped(key.addr, key.prefixlen, address, sizeof(address));
		for (int i = 0; i < TARGET_RULES && entry.rules[i].profile; i++) {
			const struct target_rule *rule = &entry.rules[i];

			printf("target %s %s %u-%u profile %u\n", address,
			       rule->proto == IPPROTO_TCP ? "tcp" :
			       rule->proto == IPPROTO_UDP ? "udp" : "any",
			       rule->port_low, rule->port_high, rule->profile);
			used[rule->profile & (PROFILE_SLOTS - 1)] = 1;
		}
	}
	for (__u32 id = 1; id < PROFILE_SLOTS; id++)
		if (used[id])
			printf("profile %u: passed %llu packets %llu bytes, dropped %llu packets %llu "
			       "bytes\n",
			       id, (unsigned long long)per_cpu_sum(stats_fd, id, 4, 0),
			       (unsigned long long)per_cpu_sum(stats_fd, id, 4, 1),
			       (unsigned long long)per_cpu_sum(stats_fd, id, 4, 2),
			       (unsigned long long)per_cpu_sum(stats_fd, id, 4, 3));
	close(fd);
	close(stats_fd);
}

static struct target_key target_key_for(const char *text)
{
	struct target_key key = { 0 };
	struct network network;

	if (parse_network(text, &network))
		fail("not a network: %s", text);
	mapped_address(key.addr, network.family, network.addr);
	key.prefixlen = network.prefixlen + (network.family == AF_INET ? 96 : 0);
	return key;
}

static void target_add(int argc, char **argv)
{
	struct target_rule rule = { .port_high = 65535 };
	struct target_entry entry = { 0 };
	struct target_key key;
	unsigned long first, last;
	int fd = open_map("xdp_targets"), i;

	rule.profile = (__u8)parse_profile(argv[0]);
	key = target_key_for(argv[1]);
	if (argc > 2)
		rule.proto = firewall_proto_bits(argv[2]) == FW_PORT_TCP ? IPPROTO_TCP :
			     firewall_proto_bits(argv[2]) == FW_PORT_UDP ? IPPROTO_UDP : 0;
	if (argc > 3) {
		parse_port_range(argv[3], &first, &last);
		rule.port_low = (__u16)first;
		rule.port_high = (__u16)last;
	}
	bpf_map_lookup_elem(fd, &key, &entry);
	for (i = 0; i < TARGET_RULES && entry.rules[i].profile; i++)
		if (entry.rules[i].proto == rule.proto && entry.rules[i].port_low == rule.port_low &&
		    entry.rules[i].port_high == rule.port_high)
			break;
	if (i == TARGET_RULES)
		fail("a prefix takes at most %d rules", TARGET_RULES);
	entry.rules[i] = rule;
	if (bpf_map_update_elem(fd, &key, &entry, BPF_ANY))
		fail("adding %s: %s", argv[1], strerror(errno));
	close(fd);
	change_stage_flags(STAGE_FLAG_TARGETS, 0);
}

static void target_profile_set(__u32 id, int argc, char **argv)
{
	struct xdp_profile profile;
	int fd = open_map("xdp_profiles");

	read_target_profile(fd, id, &profile);
	for (int i = 0; i + 1 < argc; i += 2) {
		const struct preset *preset = find_preset(argv[i]);
		int found = 0;

		for (size_t j = 0; !found && j < ARRAY_SIZE(profile_flags); j++)
			if (!strcmp(profile_flags[j].name, argv[i])) {
				__u32 on = parse_state(argv[i + 1]);

				if (on > PRESET_ON)
					fail("%s is on or off", argv[i]);
				profile.flags = on ? profile.flags | profile_flags[j].bit :
						     profile.flags & ~profile_flags[j].bit;
				found = 1;
			}
		for (size_t j = 0; !found && j < ARRAY_SIZE(limits); j++)
			if (!strcmp(limits[j].name, argv[i])) {
				unsigned long long value = parse_count(argv[i + 1]);

				if (limits[j].max && value > limits[j].max)
					fail("%s must be at most %llu", argv[i], limits[j].max);
				*(__u64 *)((char *)&profile.limits + limits[j].offset) = value;
				found = 1;
			}
		for (size_t j = 0; !found && j < ARRAY_SIZE(guard_fields); j++)
			if (!strcmp(guard_fields[j].name, argv[i])) {
				unsigned long long value = parse_count(argv[i + 1]);

				if (value > guard_fields[j].max)
					fail("%s must be at most %llu", argv[i], guard_fields[j].max);
				*(__u64 *)((char *)&profile.guard + guard_fields[j].offset) = value;
				found = 1;
			}
		if (!found && preset) {
			__u32 bit = 1U << preset->id, state;

			/* The lists take a target's word only as a whole, through ignore_lists. */
			if (preset->id < PRESET_ANTI_AMP || preset->id == PRESET_ASN)
				fail("%s is a source list; see ignore_lists", argv[i]);
			profile.preset_override |= bit;
			if (!strcmp(argv[i + 1], "host")) {
				profile.preset_override &= ~bit;
			} else {
				state = parse_state(argv[i + 1]);
				if (state > PRESET_ON)
					fail("a target observes as a whole; see observe");
				profile.preset_value = state ? profile.preset_value | bit :
							       profile.preset_value & ~bit;
			}
			found = 1;
		}
		if (!found)
			fail("unknown setting: %s", argv[i]);
	}
	if (profile.guard.pps && profile.guard.pps_burst < profile.guard.pps)
		fail("pps_burst must be at least pps");
	if (bpf_map_update_elem(fd, &id, &profile, BPF_ANY))
		fail("writing profile %u: %s", id, strerror(errno));
	close(fd);
}

static void target_list_set(const char *action, __u32 id, const char *network)
{
	struct target_key address = target_key_for(network);
	struct target_list_key key = { .prefixlen = TARGET_LIST_FIXED_BITS + address.prefixlen,
				       .profile = id };
	int fd = open_map("xdp_target_lists"), profiles_fd = open_map("xdp_profiles");
	__u8 value = !strcmp(action, "allow") ? TARGET_LIST_ALLOW : TARGET_LIST_DENY;
	struct xdp_profile profile;

	memcpy(key.addr, address.addr, sizeof(key.addr));
	if (!strcmp(action, "unlist") ? bpf_map_delete_elem(fd, &key) :
					bpf_map_update_elem(fd, &key, &value, BPF_ANY))
		fail("writing the list of profile %u: %s", id, strerror(errno));
	read_target_profile(profiles_fd, id, &profile);
	profile.flags |= PROFILE_LISTS;
	if (bpf_map_update_elem(profiles_fd, &id, &profile, BPF_ANY))
		fail("writing profile %u: %s", id, strerror(errno));
	close(fd);
	close(profiles_fd);
}

static int cmd_target(int argc, char **argv)
{
	if (argc == 1 || (argc == 2 && !strcmp(argv[1], "list"))) {
		list_targets();
	} else if (!strcmp(argv[1], "add") && argc >= 4 && argc <= 6) {
		target_add(argc - 2, argv + 2);
	} else if (!strcmp(argv[1], "del") && argc == 3) {
		struct target_key key = target_key_for(argv[2]), first;
		int fd = open_map("xdp_targets");

		if (bpf_map_delete_elem(fd, &key))
			fail("removing %s: %s", argv[2], strerror(errno));
		if (bpf_map_get_next_key(fd, NULL, &first))
			change_stage_flags(0, STAGE_FLAG_TARGETS);
		close(fd);
	} else if (!strcmp(argv[1], "profile") && argc == 3) {
		print_target_profile(parse_profile(argv[2]));
	} else if (!strcmp(argv[1], "profile") && argc >= 5 && argc % 2 == 1) {
		target_profile_set(parse_profile(argv[2]), argc - 3, argv + 3);
	} else if ((!strcmp(argv[1], "allow") || !strcmp(argv[1], "deny") ||
		    !strcmp(argv[1], "unlist")) &&
		   argc == 4) {
		target_list_set(argv[1], parse_profile(argv[2]), argv[3]);
	} else {
		usage();
	}
	return 0;
}

static int print_signatures(void)
{
	int fd = open_map("xdp_signatures"), stats_fd = open_map("xdp_signature_stats"), active = 0;
	__u64 now = monotonic_ns();

	for (__u32 slot = 0; slot < SIGNATURE_SLOTS; slot++) {
		struct xdp_signature s;

		if (bpf_map_lookup_elem(fd, &slot, &s) || s.action == SIGNATURE_OFF)
			continue;
		active++;
		printf("signature %u: %s, matched %llu,", slot,
		       s.action == SIGNATURE_DROP ? "drop" : "observe",
		       (unsigned long long)per_cpu_sum(stats_fd, slot, 1, 0));
		if (!s.until_ns)
			printf(" until removed,");
		else if (s.until_ns > now)
			printf(" %llu s left,", (unsigned long long)((s.until_ns - now) / NSEC_PER_SEC));
		else
			printf(" expired,");
		for (int word = 0; word < SIGNATURE_WORDS; word++) {
			const __u8 *value = (const __u8 *)&s.value[word];
			const __u8 *mask = (const __u8 *)&s.mask[word];

			putchar(' ');
			for (int i = 0; i < 8; i++)
				if (mask[i] == 0xff)
					printf("%02x", value[i]);
				else
					printf(mask[i] ? "~~" : "..");
		}
		putchar('\n');
	}
	close(fd);
	close(stats_fd);
	return active;
}

static int cmd_signature(int argc, char **argv)
{
	if (argc == 1 || (argc == 2 && !strcmp(argv[1], "list"))) {
		if (!print_signatures())
			puts("no signature is active");
		return 0;
	}
	if (argc == 2 && !strcmp(argv[1], "clear")) {
		struct xdp_signature none = { 0 };
		int fd = open_map("xdp_signatures");

		for (__u32 slot = 0; slot < SIGNATURE_SLOTS; slot++)
			if (bpf_map_update_elem(fd, &slot, &none, BPF_ANY))
				fail("clearing signature %u: %s", slot, strerror(errno));
		close(fd);
		change_stage_flags(0, STAGE_FLAG_SIGNATURES);
		return 0;
	}
	usage();
	return 2;
}

/* What status adds for them. */
static void print_stages(void)
{
	struct xdp_stage_config stage;
	int fd, observed_fd, addresses_fd, addresses = 0;
	struct bucket_key key, next;
	void *previous = NULL;

	if (!pin_exists("xdp_stage_config")) {
		puts("targets: unavailable (pins from an older ditchddos-l3; attach again)");
		return;
	}
	fd = open_map("xdp_stage_config");
	read_stage(fd, &stage);
	close(fd);
	observed_fd = open_map("xdp_observed");
	for (size_t i = 0; i < ARRAY_SIZE(stat_names); i++) {
		__u64 total = per_cpu_sum(observed_fd, stat_names[i].slot, 1, 0);

		if (total && !strncmp(stat_names[i].name, "drop_", 5))
			printf("observed %-17s %llu\n", stat_names[i].name + 5,
			       (unsigned long long)total);
	}
	close(observed_fd);
	addresses_fd = open_map("xdp_local_addrs");
	while (!bpf_map_get_next_key(addresses_fd, previous, &next)) {
		key = next;
		previous = &key;
		addresses++;
	}
	close(addresses_fd);
	if (stage.flags & STAGE_FLAG_LOCAL_ADDRS)
		printf("local addresses: %d, any other is forwarded\n", addresses);
	else
		puts("local addresses: not known, every address counts as local");
	print_tcpstate();
	if (stage.flags & STAGE_FLAG_TARGETS)
		list_targets();
	if (stage.flags & STAGE_FLAG_SERVICES)
		print_services();
	if (stage.flags & STAGE_FLAG_SIGNATURES)
		print_signatures();
}
