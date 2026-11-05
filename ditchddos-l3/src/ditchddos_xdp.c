#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#include "ditchddos_maps.h"

#ifndef DEFAULT_OBJECT
#define DEFAULT_OBJECT "/usr/local/lib/ditchddos/ditchddos_kern.o"
#endif
#define SERVICE_GROUP "ditchddos"
#define BPF_FS_MAGIC 0xcafe4a11
#define NSEC_PER_SEC 1000000000ULL
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

struct preset {
	const char *name;
	__u32 id;
	int on_by_default;
};

/* Defaults mirror XdpConfig::default() so a standalone node protects like a managed one. */
static const struct preset presets[] = {
	{ "ditchddos", PRESET_DITCHDDOS, 1 },
	{ "ratelimit", PRESET_RATELIMIT, 1 },
	{ "geoblock", PRESET_GEOBLOCK, 0 },
	{ "malicious", PRESET_MALICIOUS, 1 },
	{ "anti_amp", PRESET_ANTI_AMP, 1 },
	{ "tls_anomaly", PRESET_TLS_ANOMALY, 1 },
	{ "quic_anomaly", PRESET_QUIC_ANOMALY, 1 },
	{ "synflood", PRESET_SYNFLOOD, 1 },
	{ "icmp", PRESET_ICMP, 1 },
	{ "fragment", PRESET_FRAGMENT, 1 },
	{ "l4_anomaly", PRESET_L4_ANOMALY, 1 },
	{ "byte_rate", PRESET_BYTE_RATE, 1 },
};

struct limit {
	const char *name;
	size_t offset;
};

#define LIMIT(field) { #field, offsetof(struct xdp_limits, field) }

static const struct limit limits[] = {
	LIMIT(rate_bytes),  LIMIT(rate_burst),  LIMIT(syn_pps),    LIMIT(syn_burst),
	LIMIT(icmp_pps),    LIMIT(icmp_burst),  LIMIT(icmp_errors), LIMIT(frag_pps),
	LIMIT(frag_burst),  LIMIT(amp_ephemeral), LIMIT(v4_prefix), LIMIT(v6_prefix),
	LIMIT(v6_max_ext),
};

/* 1 Gbit/s per source. Bytes, not packets, or a bulk transfer from one client trips the limit. */
static const struct xdp_limits default_limits = {
	.rate_bytes = 125000000,
	.rate_burst = 250000000,
	.syn_pps = 200,
	.syn_burst = 400,
	.icmp_pps = 100,
	.icmp_burst = 200,
	.frag_pps = 100,
	.frag_burst = 200,
	.amp_ephemeral = 32768,
	.v4_prefix = 32,
	.v6_prefix = 64,
};

static const __u16 default_amp_ports[] = {
	7,    11,   13,   17,   19,   53,   69,   111,   123,   137,   161,
	177,  389,  500,  520,  623,  1434, 1900, 3283,  3702,  5093,  5351,
	5353, 5683, 10001, 11211, 27015, 30718, 32414, 33848, 37810,
};

struct stat_name {
	const char *name;
	__u32 slot;
};

static const struct stat_name stat_names[] = {
	{ "passed", STAT_PASSED },
	{ "whitelisted", STAT_WHITELISTED },
	{ "non_ip", STAT_NON_IP },
	{ "drop_malformed", STAT_MALFORMED },
	{ "drop_ditchddos", PRESET_DITCHDDOS },
	{ "drop_ratelimit", PRESET_RATELIMIT },
	{ "drop_manual", PRESET_MANUAL },
	{ "drop_geoblock", PRESET_GEOBLOCK },
	{ "drop_malicious", PRESET_MALICIOUS },
	{ "drop_anti_amp", PRESET_ANTI_AMP },
	{ "drop_tls_anomaly", PRESET_TLS_ANOMALY },
	{ "drop_quic_anomaly", PRESET_QUIC_ANOMALY },
	{ "drop_synflood", PRESET_SYNFLOOD },
	{ "drop_icmp", PRESET_ICMP },
	{ "drop_fragment", PRESET_FRAGMENT },
	{ "drop_l4_anomaly", PRESET_L4_ANOMALY },
	{ "drop_byte_rate", PRESET_BYTE_RATE },
	{ "drop_manual_block", PRESET_MANUAL_BLOCK },
};

struct network {
	int family;
	__u32 prefixlen;
	__u8 addr[16];
};

/* Only local infrastructure can use these sources, so a list or ban must never cut it off. */
static const char *const local_networks[] = {
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7",
};

static const char *pin_dir = DITCHDDOS_PIN_DIR;

static void fail(const char *format, ...)
{
	va_list args;

	fputs("ditchddos-xdp: ", stderr);
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
	fputc('\n', stderr);
	exit(1);
}

static void usage(void)
{
	fputs("usage: ditchddos-xdp [-d pin_dir] COMMAND\n"
	      "  attach [-o object] [-P preset,...|none] [-B] [-g group] IFACE...\n"
	      "  detach [IFACE...]\n"
	      "  status\n"
	      "  limit [NAME VALUE]...\n"
	      "  amp add|del PORT\n"
	      "  preset NAME on|off\n"
	      "  ban IP [SECONDS] [ditchddos|ratelimit|manual]   (0 or no SECONDS = permanent)\n"
	      "  unban IP\n"
	      "  bans\n"
	      "  flush ditchddos|ratelimit|manual\n"
	      "  cidr add pass|geoblock|malicious|manual PREFIX [SET_ID]\n"
	      "  cidr del PREFIX\n"
	      "  cidr load pass|geoblock|malicious|manual SET_ID FILE\n"
	      "  -B: do not whitelist local address space, for untrusted private segments\n"
	      "  -g: group that may open the pins (default: " SERVICE_GROUP " if it exists)\n",
	      stderr);
	exit(2);
}

static void pin_path(char *path, size_t size, const char *name)
{
	if ((size_t)snprintf(path, size, "%s/%s", pin_dir, name) >= size)
		fail("pin path too long: %s/%s", pin_dir, name);
}

static int open_map(const char *name)
{
	char path[PATH_MAX];
	int fd;

	pin_path(path, sizeof(path), name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		fail("cannot open %s: %s (is the filter attached? are you root?)", path, strerror(errno));
	return fd;
}

static const struct preset *find_preset(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(presets); i++)
		if (!strcmp(presets[i].name, name))
			return &presets[i];
	return NULL;
}

static __u8 ban_preset_id(const char *name)
{
	if (!strcmp(name, "ditchddos"))
		return PRESET_DITCHDDOS;
	if (!strcmp(name, "ratelimit"))
		return PRESET_RATELIMIT;
	if (!strcmp(name, "manual"))
		return PRESET_MANUAL;
	fail("unknown ban preset: %s", name);
	return PRESET_NONE;
}

static const char *ban_preset_name(__u8 id)
{
	switch (id) {
	case PRESET_DITCHDDOS:
		return "ditchddos";
	case PRESET_RATELIMIT:
		return "ratelimit";
	case PRESET_MANUAL:
		return "manual";
	default:
		return "unknown";
	}
}

static __u64 monotonic_ns(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (__u64)now.tv_sec * NSEC_PER_SEC + (__u64)now.tv_nsec;
}

static int parse_network(const char *text, struct network *out)
{
	char address[INET6_ADDRSTRLEN + 8];
	const char *slash = strchr(text, '/');
	size_t length = slash ? (size_t)(slash - text) : strlen(text);
	unsigned int max_prefix, whole, bits;
	unsigned long prefix;
	char *end;

	if (length >= sizeof(address))
		return -1;
	memcpy(address, text, length);
	address[length] = '\0';

	memset(out, 0, sizeof(*out));
	if (inet_pton(AF_INET, address, out->addr) == 1) {
		out->family = AF_INET;
		max_prefix = 32;
	} else if (inet_pton(AF_INET6, address, out->addr) == 1) {
		out->family = AF_INET6;
		max_prefix = 128;
	} else {
		return -1;
	}

	prefix = max_prefix;
	if (slash) {
		errno = 0;
		prefix = strtoul(slash + 1, &end, 10);
		if (errno || end == slash + 1 || *end || prefix > max_prefix)
			return -1;
	}
	out->prefixlen = (__u32)prefix;

	whole = out->prefixlen / 8;
	bits = out->prefixlen % 8;
	if (bits)
		out->addr[whole++] &= (__u8)(0xff << (8 - bits));
	memset(out->addr + whole, 0, sizeof(out->addr) - whole);
	return 0;
}

static void parse_address(const char *text, struct network *out)
{
	if (strchr(text, '/') || parse_network(text, out))
		fail("not an IP address: %s", text);
}

static void format_address(int family, const void *addr, char *text, size_t size)
{
	if (!inet_ntop(family, addr, text, (socklen_t)size))
		snprintf(text, size, "?");
}

static void seed_manual_block(int fd)
{
	__u32 id = PRESET_MANUAL_BLOCK, on = 1;

	if (bpf_map_update_elem(fd, &id, &on, BPF_ANY))
		fail("enabling manual blocks: %s", strerror(errno));
}

static void seed_presets(const char *list)
{
	__u32 enabled[PRESET_SLOTS] = { 0 };
	int fd = open_map("xdp_presets_config");

	if (list) {
		char *copy = strdup(list), *cursor = copy, *name;

		if (!copy)
			fail("out of memory");
		while ((name = strsep(&cursor, ","))) {
			const struct preset *preset = find_preset(name);

			if (preset)
				enabled[preset->id] = 1;
			else if (*name && strcmp(name, "none"))
				fail("unknown preset: %s", name);
		}
		free(copy);
	} else {
		for (size_t i = 0; i < ARRAY_SIZE(presets); i++)
			enabled[presets[i].id] = (__u32)presets[i].on_by_default;
	}

	for (size_t i = 0; i < ARRAY_SIZE(presets); i++) {
		__u32 id = presets[i].id;

		if (bpf_map_update_elem(fd, &id, &enabled[id], BPF_ANY))
			fail("writing preset %s: %s", presets[i].name, strerror(errno));
	}
	seed_manual_block(fd);
	close(fd);
}

static int cidr_update(int fd_v4, int fd_v6, const struct network *network,
		       const struct cidr_rule *rule)
{
	if (network->family == AF_INET) {
		struct cidr_key_v4 key = { .prefixlen = network->prefixlen };

		memcpy(&key.addr, network->addr, sizeof(key.addr));
		return rule ? bpf_map_update_elem(fd_v4, &key, rule, BPF_ANY) :
			      bpf_map_delete_elem(fd_v4, &key);
	} else {
		struct cidr_key_v6 key = { .prefixlen = network->prefixlen };

		memcpy(key.addr, network->addr, sizeof(key.addr));
		return rule ? bpf_map_update_elem(fd_v6, &key, rule, BPF_ANY) :
			      bpf_map_delete_elem(fd_v6, &key);
	}
}

static void seed_local_networks(void)
{
	const struct cidr_rule rule = { .action = CIDR_ACTION_PASS };
	int fd_v4 = open_map("xdp_cidr_v4"), fd_v6 = open_map("xdp_cidr_v6");

	for (size_t i = 0; i < ARRAY_SIZE(local_networks); i++) {
		struct network network;

		if (parse_network(local_networks[i], &network) ||
		    cidr_update(fd_v4, fd_v6, &network, &rule))
			fail("whitelisting %s: %s", local_networks[i], strerror(errno));
	}
	close(fd_v4);
	close(fd_v6);
}

/* A reply is recognised by landing on a port this host hands out, so ask which ones those are. */
static __u64 ephemeral_port_floor(void)
{
	FILE *file = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
	unsigned long long low = 0;
	int parsed = 0;

	if (file) {
		parsed = fscanf(file, "%llu", &low);
		fclose(file);
	}
	return parsed == 1 && low ? low : default_limits.amp_ephemeral;
}

static void seed_filters(void)
{
	struct xdp_limits seeded = default_limits;
	__u32 zero = 0;
	int fd = open_map("xdp_limits");

	seeded.amp_ephemeral = ephemeral_port_floor();
	if (bpf_map_update_elem(fd, &zero, &seeded, BPF_ANY))
		fail("writing limits: %s", strerror(errno));
	close(fd);

	fd = open_map("xdp_amp_ports");
	for (size_t i = 0; i < ARRAY_SIZE(default_amp_ports); i++) {
		__u32 port = default_amp_ports[i];
		__u8 reflector = 1;

		if (bpf_map_update_elem(fd, &port, &reflector, BPF_ANY))
			fail("writing amp port %u: %s", port, strerror(errno));
	}
	close(fd);
}

static const char *attach_mode_name(int ifindex)
{
	LIBBPF_OPTS(bpf_xdp_query_opts, query);

	if (bpf_xdp_query(ifindex, 0, &query))
		return "unknown";
	switch (query.attach_mode) {
	case XDP_ATTACHED_DRV:
		return "native";
	case XDP_ATTACHED_SKB:
		return "generic";
	case XDP_ATTACHED_HW:
		return "offload";
	default:
		return "unknown";
	}
}

/* A pinned link outlives this process and swaps programs atomically, so a reload never unprotects. */
static int attach_interface(struct bpf_program *program, const char *ifname)
{
	char name[IF_NAMESIZE + sizeof(DITCHDDOS_LINK_PREFIX)];
	char path[PATH_MAX];
	struct bpf_link *link = NULL;
	int ifindex = (int)if_nametoindex(ifname);

	if (!ifindex) {
		fprintf(stderr, "ditchddos-xdp: unknown interface %s\n", ifname);
		return -1;
	}

	snprintf(name, sizeof(name), DITCHDDOS_LINK_PREFIX "%s", ifname);
	pin_path(path, sizeof(path), name);

	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		int err = bpf_link__update_program(link, program);

		bpf_link__destroy(link);
		if (!err) {
			printf("%s: reloaded (%s)\n", ifname, attach_mode_name(ifindex));
			return 0;
		}
		/* Anything but a dead link keeps the running filter rather than unprotecting. */
		if (err != -ENOLINK) {
			fprintf(stderr, "ditchddos-xdp: reloading %s: %s\n", ifname, strerror(-err));
			return -1;
		}
		unlink(path);
	}

	link = bpf_program__attach_xdp(program, ifindex);
	if (!link) {
		fprintf(stderr, "ditchddos-xdp: attaching to %s: %s\n", ifname, strerror(errno));
		return -1;
	}
	if (bpf_link__pin(link, path)) {
		fprintf(stderr, "ditchddos-xdp: pinning %s: %s\n", path, strerror(errno));
		bpf_link__destroy(link);
		return -1;
	}
	bpf_link__destroy(link);
	printf("%s: attached (%s)\n", ifname, attach_mode_name(ifindex));
	return 0;
}

static void grant_entry(const char *path, gid_t gid, mode_t mode)
{
	if (chown(path, (uid_t)-1, gid) || chmod(path, mode))
		fail("granting group access to %s: %s", path, strerror(errno));
}

/*
 * Pins are created 0600 for their creator, and BPF_OBJ_GET checks read and write permission on the
 * pin itself, so the group needs both on every pin and search permission on the way there.
 */
static void grant_group_access(gid_t gid)
{
	char parent[PATH_MAX], path[PATH_MAX], *slash;
	struct dirent *entry;
	struct statfs fs;
	struct stat st;
	DIR *dir;

	grant_entry(pin_dir, gid, 0750);
	dir = opendir(pin_dir);
	if (!dir)
		fail("opening %s: %s", pin_dir, strerror(errno));
	while ((entry = readdir(dir))) {
		if (entry->d_name[0] == '.')
			continue;
		pin_path(path, sizeof(path), entry->d_name);
		grant_entry(path, gid, 0660);
	}
	closedir(dir);

	if ((size_t)snprintf(parent, sizeof(parent), "%s", pin_dir) >= sizeof(parent))
		fail("pin path too long: %s", pin_dir);
	for (slash = parent + strlen(parent) - 1; slash > parent && *slash == '/'; slash--)
		*slash = '\0';
	slash = strrchr(parent, '/');
	if (!slash || slash == parent)
		return;
	*slash = '\0';
	/* systemd mounts bpffs 0700, which hides every pin from other accounts. */
	if (statfs(parent, &fs) || fs.f_type != BPF_FS_MAGIC || stat(parent, &st) ||
	    (st.st_mode & S_IXOTH))
		return;
	if (chmod(parent, (st.st_mode & 07777) | S_IXOTH))
		fail("allowing search of %s: %s", parent, strerror(errno));
}

static int cmd_attach(int argc, char **argv)
{
	const char *object_path = DEFAULT_OBJECT, *preset_list = NULL, *group_name = NULL;
	struct bpf_object *object;
	struct bpf_program *program;
	struct group *group;
	char config_path[PATH_MAX];
	int opt, fresh, failed = 0, trust_local = 1, grant = 0;
	gid_t gid = 0;

	optind = 1;
	while ((opt = getopt(argc, argv, "o:P:Bg:")) != -1) {
		if (opt == 'o')
			object_path = optarg;
		else if (opt == 'P')
			preset_list = optarg;
		else if (opt == 'B')
			trust_local = 0;
		else if (opt == 'g')
			group_name = optarg;
		else
			usage();
	}
	if (optind >= argc)
		usage();
	group = getgrnam(group_name ? group_name : SERVICE_GROUP);
	if (!group && group_name)
		fail("unknown group %s", group_name);
	if (group) {
		gid = group->gr_gid;
		grant = 1;
	}

	if (mkdir(pin_dir, 0700) && errno != EEXIST)
		fail("creating %s: %s", pin_dir, strerror(errno));
	pin_path(config_path, sizeof(config_path), "xdp_limits");
	fresh = access(config_path, F_OK) != 0;

	LIBBPF_OPTS(bpf_object_open_opts, open_opts, .pin_root_path = pin_dir);
	object = bpf_object__open_file(object_path, &open_opts);
	if (!object)
		fail("opening %s: %s", object_path, strerror(errno));

	if (bpf_object__load(object))
		fail("loading %s failed: see the libbpf output above. If it reports an incompatible "
		     "pinned map, the map definitions changed: run `rm -rf %s` and attach again, "
		     "which discards live bans and loaded CIDR sets",
		     object_path, pin_dir);

	if (fresh)
		seed_filters();
	if (fresh || preset_list) {
		seed_presets(preset_list);
	} else {
		int fd = open_map("xdp_presets_config");

		/* Pins made before manual blocks existed have this cell off. */
		seed_manual_block(fd);
		close(fd);
	}
	if (trust_local)
		seed_local_networks();

	program = bpf_object__find_program_by_name(object, "xdp_filter");
	if (!program)
		fail("program xdp_filter not found in %s", object_path);

	for (int i = optind; i < argc; i++)
		if (attach_interface(program, argv[i]))
			failed = 1;

	bpf_object__close(object);
	if (grant)
		grant_group_access(gid);
	return failed;
}

static int is_link_pin(const struct dirent *entry)
{
	return !strncmp(entry->d_name, DITCHDDOS_LINK_PREFIX, strlen(DITCHDDOS_LINK_PREFIX));
}

static int cmd_detach(int argc, char **argv)
{
	char name[NAME_MAX + 1], path[PATH_MAX];
	int failed = 0;

	if (argc > 1) {
		for (int i = 1; i < argc; i++) {
			snprintf(name, sizeof(name), DITCHDDOS_LINK_PREFIX "%s", argv[i]);
			pin_path(path, sizeof(path), name);
			if (unlink(path)) {
				fprintf(stderr, "ditchddos-xdp: detaching %s: %s\n", argv[i],
					strerror(errno));
				failed = 1;
			}
		}
		return failed;
	}

	DIR *dir = opendir(pin_dir);
	struct dirent *entry;

	if (!dir)
		fail("opening %s: %s", pin_dir, strerror(errno));
	while ((entry = readdir(dir))) {
		if (!is_link_pin(entry))
			continue;
		pin_path(path, sizeof(path), entry->d_name);
		if (unlink(path)) {
			fprintf(stderr, "ditchddos-xdp: removing %s: %s\n", path, strerror(errno));
			failed = 1;
		}
	}
	closedir(dir);
	return failed;
}

static void print_links(void)
{
	DIR *dir = opendir(pin_dir);
	struct dirent *entry;
	int attached = 0;

	if (!dir)
		fail("opening %s: %s", pin_dir, strerror(errno));
	while ((entry = readdir(dir))) {
		struct bpf_link_info info;
		__u32 size = sizeof(info);
		char path[PATH_MAX], ifname[IF_NAMESIZE];
		int fd;

		if (!is_link_pin(entry))
			continue;
		pin_path(path, sizeof(path), entry->d_name);
		fd = bpf_obj_get(path);
		memset(&info, 0, sizeof(info));
		if (fd >= 0 && !bpf_link_get_info_by_fd(fd, &info, &size) && info.xdp.ifindex &&
		    if_indextoname(info.xdp.ifindex, ifname)) {
			printf("attached: %s (%s)\n", ifname, attach_mode_name((int)info.xdp.ifindex));
			attached = 1;
		} else {
			printf("stale: %s\n", entry->d_name);
		}
		if (fd >= 0)
			close(fd);
	}
	closedir(dir);
	if (!attached)
		puts("attached: none, packets are not being filtered");
}

static void print_presets(void)
{
	int fd = open_map("xdp_presets_config");

	for (size_t i = 0; i < ARRAY_SIZE(presets); i++) {
		__u32 id = presets[i].id, enabled = 0;

		bpf_map_lookup_elem(fd, &id, &enabled);
		printf("preset %-13s %s\n", presets[i].name, enabled ? "on" : "off");
	}
	close(fd);
}

static void print_limits(void)
{
	struct xdp_limits current;
	__u32 zero = 0;
	int fd = open_map("xdp_limits");

	if (bpf_map_lookup_elem(fd, &zero, &current))
		fail("reading limits: %s", strerror(errno));
	close(fd);
	for (size_t i = 0; i < ARRAY_SIZE(limits); i++)
		printf("limit %-14s %llu\n", limits[i].name,
		       (unsigned long long)*(__u64 *)((char *)&current + limits[i].offset));
}

static void print_stats(void)
{
	int fd = open_map("xdp_stats");
	int cpus = libbpf_num_possible_cpus();
	__u64 *values;

	if (cpus <= 0)
		fail("cannot count CPUs");
	values = calloc((size_t)cpus, sizeof(*values));
	if (!values)
		fail("out of memory");
	for (size_t i = 0; i < ARRAY_SIZE(stat_names); i++) {
		__u32 slot = stat_names[i].slot;
		__u64 total = 0;

		if (!bpf_map_lookup_elem(fd, &slot, values))
			for (int cpu = 0; cpu < cpus; cpu++)
				total += values[cpu];
		printf("packets %-15s %llu\n", stat_names[i].name, (unsigned long long)total);
	}
	free(values);
	close(fd);
}

static int cmd_status(void)
{
	print_links();
	print_presets();
	print_limits();
	print_stats();
	return 0;
}

static int cmd_limit(int argc, char **argv)
{
	struct xdp_limits current;
	__u32 zero = 0;
	int fd;

	if (argc == 1) {
		print_limits();
		return 0;
	}
	if (argc % 2 == 0)
		usage();

	fd = open_map("xdp_limits");
	if (bpf_map_lookup_elem(fd, &zero, &current))
		fail("reading limits: %s", strerror(errno));
	for (int i = 1; i < argc; i += 2) {
		const struct limit *limit = NULL;
		char *end;
		unsigned long long value;

		for (size_t j = 0; j < ARRAY_SIZE(limits); j++)
			if (!strcmp(limits[j].name, argv[i]))
				limit = &limits[j];
		if (!limit)
			fail("unknown limit: %s", argv[i]);

		errno = 0;
		value = strtoull(argv[i + 1], &end, 10);
		if (errno || end == argv[i + 1] || *end || *argv[i + 1] == '-')
			fail("invalid value: %s", argv[i + 1]);
		*(__u64 *)((char *)&current + limit->offset) = value;
	}
	if (bpf_map_update_elem(fd, &zero, &current, BPF_ANY))
		fail("writing limits: %s", strerror(errno));
	close(fd);
	return 0;
}

static int cmd_amp(int argc, char **argv)
{
	char *end;
	unsigned long port;
	__u32 key;
	__u8 reflector;
	int fd;

	if (argc != 3 || (strcmp(argv[1], "add") && strcmp(argv[1], "del")))
		usage();
	errno = 0;
	port = strtoul(argv[2], &end, 10);
	if (errno || end == argv[2] || *end || port > 65535)
		fail("invalid port: %s", argv[2]);

	key = (__u32)port;
	reflector = !strcmp(argv[1], "add");
	fd = open_map("xdp_amp_ports");
	if (bpf_map_update_elem(fd, &key, &reflector, BPF_ANY))
		fail("writing amp port: %s", strerror(errno));
	close(fd);
	return 0;
}

static int cmd_preset(int argc, char **argv)
{
	const struct preset *preset;
	__u32 enabled;
	int fd;

	if (argc != 3 || (strcmp(argv[2], "on") && strcmp(argv[2], "off")))
		usage();
	preset = find_preset(argv[1]);
	if (!preset)
		fail("unknown preset: %s", argv[1]);

	enabled = !strcmp(argv[2], "on");
	fd = open_map("xdp_presets_config");
	if (bpf_map_update_elem(fd, &preset->id, &enabled, BPF_ANY))
		fail("writing preset %s: %s", preset->name, strerror(errno));
	close(fd);
	return 0;
}

static int open_banlist(int family)
{
	return open_map(family == AF_INET ? "xdp_banlist_v4" : "xdp_banlist_v6");
}

static __u64 parse_seconds(const char *text)
{
	char *end;
	unsigned long long seconds;

	errno = 0;
	seconds = strtoull(text, &end, 10);
	if (errno || end == text || *end || *text == '-' || seconds > UINT64_MAX / (2 * NSEC_PER_SEC))
		fail("invalid duration: %s", text);
	return seconds;
}

static int cmd_ban(int argc, char **argv)
{
	struct ban_entry ban = { .preset_id = PRESET_MANUAL };
	struct network address;
	int fd;

	if (argc < 2 || argc > 4)
		usage();
	parse_address(argv[1], &address);
	if (argc >= 3) {
		__u64 seconds = parse_seconds(argv[2]);

		if (seconds)
			ban.expires_at_ns = monotonic_ns() + seconds * NSEC_PER_SEC;
	}
	if (argc == 4)
		ban.preset_id = ban_preset_id(argv[3]);

	fd = open_banlist(address.family);
	if (bpf_map_update_elem(fd, address.addr, &ban, BPF_ANY))
		fail("banning %s: %s", argv[1], strerror(errno));
	close(fd);
	return 0;
}

static int cmd_unban(int argc, char **argv)
{
	struct network address;
	int fd;

	if (argc != 2)
		usage();
	parse_address(argv[1], &address);
	fd = open_banlist(address.family);
	if (bpf_map_delete_elem(fd, address.addr)) {
		if (errno == ENOENT) {
			fprintf(stderr, "%s is not banned\n", argv[1]);
			return 1;
		}
		fail("unbanning %s: %s", argv[1], strerror(errno));
	}
	close(fd);
	return 0;
}

static int ban_is_live(const struct ban_entry *ban, __u64 now)
{
	return !ban->expires_at_ns || ban->expires_at_ns > now;
}

static void list_family(int family)
{
	__u8 key[16] = { 0 }, next[16] = { 0 };
	void *cursor = NULL;
	__u64 now = monotonic_ns();
	int fd = open_banlist(family);

	while (!bpf_map_get_next_key(fd, cursor, next)) {
		struct ban_entry ban;
		char text[INET6_ADDRSTRLEN];

		memcpy(key, next, sizeof(key));
		cursor = key;
		if (bpf_map_lookup_elem(fd, key, &ban) || !ban_is_live(&ban, now))
			continue;
		format_address(family, key, text, sizeof(text));
		if (ban.expires_at_ns)
			printf("%-40s %-10s %10llus %12llu dropped\n", text,
			       ban_preset_name(ban.preset_id),
			       (unsigned long long)((ban.expires_at_ns - now) / NSEC_PER_SEC),
			       (unsigned long long)ban.dropped_packets);
		else
			printf("%-40s %-10s  permanent %12llu dropped\n", text,
			       ban_preset_name(ban.preset_id),
			       (unsigned long long)ban.dropped_packets);
	}
	close(fd);
}

static int cmd_bans(void)
{
	list_family(AF_INET);
	list_family(AF_INET6);
	return 0;
}

static unsigned long flush_family(int family, __u8 preset_id)
{
	__u8 key[16] = { 0 }, next[16] = { 0 };
	unsigned long removed = 0;
	int fd = open_banlist(family), have_key;

	have_key = !bpf_map_get_next_key(fd, NULL, key);
	while (have_key) {
		struct ban_entry ban;
		int matches = !bpf_map_lookup_elem(fd, key, &ban) && ban.preset_id == preset_id;

		/* The successor must be read first: a deleted key restarts the walk. */
		have_key = !bpf_map_get_next_key(fd, key, next);
		if (matches && !bpf_map_delete_elem(fd, key))
			removed++;
		memcpy(key, next, sizeof(key));
	}
	close(fd);
	return removed;
}

static int cmd_flush(int argc, char **argv)
{
	__u8 preset_id;

	if (argc != 2)
		usage();
	preset_id = ban_preset_id(argv[1]);
	printf("removed %lu\n", flush_family(AF_INET, preset_id) + flush_family(AF_INET6, preset_id));
	return 0;
}

static struct cidr_rule cidr_rule_for(const char *kind, __u16 set_id)
{
	struct cidr_rule rule = { .action = CIDR_ACTION_DROP, .set_id = set_id };

	if (!strcmp(kind, "pass"))
		rule.action = CIDR_ACTION_PASS;
	else if (!strcmp(kind, "geoblock"))
		rule.preset_id = PRESET_GEOBLOCK;
	else if (!strcmp(kind, "malicious"))
		rule.preset_id = PRESET_MALICIOUS;
	else if (!strcmp(kind, "manual"))
		rule.preset_id = PRESET_MANUAL_BLOCK;
	else
		fail("unknown CIDR kind: %s", kind);
	return rule;
}

static __u16 parse_set_id(const char *text)
{
	char *end;
	unsigned long id = strtoul(text, &end, 10);

	if (end == text || *end || id >= CIDR_SET_MANAGED)
		fail("invalid set id: %s (ids from %d belong to the L7 sync)", text, CIDR_SET_MANAGED);
	return (__u16)id;
}

static char *trim_line(char *line)
{
	char *end;

	line[strcspn(line, "#;")] = '\0';
	while (isspace((unsigned char)*line))
		line++;
	end = line + strlen(line);
	while (end > line && isspace((unsigned char)end[-1]))
		*--end = '\0';
	return line;
}

static int cidr_load(int fd_v4, int fd_v6, const struct cidr_rule *rule, const char *path)
{
	FILE *file = fopen(path, "r");
	char line[256];
	unsigned long loaded = 0, invalid = 0;
	int full = 0;

	if (!file)
		fail("opening %s: %s", path, strerror(errno));
	while (fgets(line, sizeof(line), file)) {
		char *entry = trim_line(line);
		struct network network;

		if (!*entry)
			continue;
		if (parse_network(entry, &network)) {
			invalid++;
			continue;
		}
		if (cidr_update(fd_v4, fd_v6, &network, rule)) {
			if (errno != ENOSPC)
				fail("loading %s: %s", entry, strerror(errno));
			full = 1;
			break;
		}
		loaded++;
	}
	fclose(file);

	printf("loaded %lu prefixes from %s (%lu invalid lines skipped)\n", loaded, path, invalid);
	if (full) {
		fprintf(stderr, "ditchddos-xdp: map full, the rest of %s was not loaded\n", path);
		return 1;
	}
	return 0;
}

static int cmd_cidr(int argc, char **argv)
{
	struct network network;
	struct cidr_rule rule;
	int fd_v4, fd_v6, result = 0;

	if (argc < 3)
		usage();
	fd_v4 = open_map("xdp_cidr_v4");
	fd_v6 = open_map("xdp_cidr_v6");

	if (!strcmp(argv[1], "add") && (argc == 4 || argc == 5)) {
		if (parse_network(argv[3], &network))
			fail("not a prefix: %s", argv[3]);
		rule = cidr_rule_for(argv[2], argc == 5 ? parse_set_id(argv[4]) : 0);
		if (cidr_update(fd_v4, fd_v6, &network, &rule))
			fail("adding %s: %s", argv[3], strerror(errno));
	} else if (!strcmp(argv[1], "del") && argc == 3) {
		if (parse_network(argv[2], &network))
			fail("not a prefix: %s", argv[2]);
		if (cidr_update(fd_v4, fd_v6, &network, NULL))
			fail("removing %s: %s", argv[2], strerror(errno));
	} else if (!strcmp(argv[1], "load") && argc == 5) {
		rule = cidr_rule_for(argv[2], parse_set_id(argv[3]));
		result = cidr_load(fd_v4, fd_v6, &rule, argv[4]);
	} else {
		usage();
	}

	close(fd_v4);
	close(fd_v6);
	return result;
}

int main(int argc, char **argv)
{
	const char *command;
	int opt;

	while ((opt = getopt(argc, argv, "+d:")) != -1) {
		if (opt == 'd')
			pin_dir = optarg;
		else
			usage();
	}
	if (optind >= argc)
		usage();

	command = argv[optind];
	argc -= optind;
	argv += optind;

	if (!strcmp(command, "attach"))
		return cmd_attach(argc, argv);
	if (!strcmp(command, "detach"))
		return cmd_detach(argc, argv);
	if (!strcmp(command, "status"))
		return cmd_status();
	if (!strcmp(command, "limit"))
		return cmd_limit(argc, argv);
	if (!strcmp(command, "amp"))
		return cmd_amp(argc, argv);
	if (!strcmp(command, "preset"))
		return cmd_preset(argc, argv);
	if (!strcmp(command, "ban"))
		return cmd_ban(argc, argv);
	if (!strcmp(command, "unban"))
		return cmd_unban(argc, argv);
	if (!strcmp(command, "bans"))
		return cmd_bans();
	if (!strcmp(command, "flush"))
		return cmd_flush(argc, argv);
	if (!strcmp(command, "cidr"))
		return cmd_cidr(argc, argv);
	usage();
	return 2;
}
