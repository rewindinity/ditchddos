#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/random.h>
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
#define TC_INGRESS_PREFIX "tc_in_"
#define TC_EGRESS_PREFIX "tc_eg_"
#define TC_HANDLE 0xd17c
#define TC_PRIORITY 1
#define REQSK_KFUNC "bpf_sk_assign_tcp_reqsk"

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
	{ "asn", PRESET_ASN, 1 },
};

/* What has a command of its own to switch it, and can observe like a preset. */
static const struct preset observable[] = {
	{ "firewall", PRESET_FIREWALL, 1 },
	{ "protocol", PRESET_PROTOCOL, 1 },
	{ "target", PRESET_TARGET, 1 },
	{ "signature", PRESET_SIGNATURE, 1 },
};

struct limit {
	const char *name;
	size_t offset;
	unsigned long long max; /* 0 = none */
};

#define LIMIT(field, max) { #field, offsetof(struct xdp_limits, field), max }

static const struct limit limits[] = {
	LIMIT(rate_bytes, LIMIT_MAX_RATE_BYTES), LIMIT(rate_burst, LIMIT_MAX_BURST),
	LIMIT(syn_pps, LIMIT_MAX_PPS),		 LIMIT(syn_burst, LIMIT_MAX_BURST),
	LIMIT(icmp_pps, LIMIT_MAX_PPS),		 LIMIT(icmp_burst, LIMIT_MAX_BURST),
	LIMIT(icmp_errors, 0),			 LIMIT(frag_pps, LIMIT_MAX_PPS),
	LIMIT(frag_burst, LIMIT_MAX_BURST),	 LIMIT(amp_ephemeral, 0),
	LIMIT(v4_prefix, 0),			 LIMIT(v6_prefix, 0),
	LIMIT(v6_max_ext, 0),			 LIMIT(v6_ban_prefix, 0),
	LIMIT(icmp_echo_total_pps, LIMIT_MAX_PPS),
};

/* 400 Mbit/s per source. TCP backs off under drops, while a flood does not. */
static const struct xdp_limits default_limits = {
	.rate_bytes = 50000000,
	.rate_burst = 100000000,
	.syn_pps = 200,
	.syn_burst = 400,
	.icmp_pps = 100,
	.icmp_burst = 200,
	.icmp_echo_total_pps = 2000,
	.frag_pps = 100,
	.frag_burst = 200,
	.amp_ephemeral = 32768,
	.v4_prefix = 32,
	.v6_prefix = 64,
	.v6_ban_prefix = 64,
};

struct guard_field {
	const char *name;
	size_t offset;
	unsigned long long max;
};

#define GUARD(field, max) { #field, offsetof(struct xdp_source_guard, field), max }

static const struct guard_field guard_fields[] = {
	GUARD(pps, LIMIT_MAX_PPS),	 GUARD(pps_burst, LIMIT_MAX_BURST),
	GUARD(ban_after, LIMIT_MAX_PPS), GUARD(ban_window_secs, 86400),
	GUARD(ban_secs, GUARD_MAX_BAN_SECS),
};

/*
 * Mirrors XdpLimitsConfig::default() in ditchddos-l7. The packet rate sits above the ACKs of a fast
 * download, since ACK drops do not slow the sender and would end in a ban.
 */
static const struct xdp_source_guard default_guard = {
	.pps = 100000,
	.pps_burst = 200000,
	.ban_after = 3000,
	.ban_window_secs = 10,
	.ban_secs = 600,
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
	{ "drop_asn", PRESET_ASN },
	{ "drop_synproxy", PRESET_SYNPROXY },
	{ "drop_firewall", PRESET_FIREWALL },
	{ "drop_protocol", PRESET_PROTOCOL },
	{ "drop_tcp_state", PRESET_TCP_STATE },
	{ "drop_target", PRESET_TARGET },
	{ "drop_signature", PRESET_SIGNATURE },
};

static const struct stat_name synproxy_stat_names[] = {
	{ "syn", SYNPROXY_STAT_SYN },
	{ "synack_sent", SYNPROXY_STAT_SYNACK_SENT },
	{ "budget_drop", SYNPROXY_STAT_BUDGET_DROP },
	{ "egress_drop", SYNPROXY_STAT_EGRESS_DROP },
	{ "cookie_ok", SYNPROXY_STAT_COOKIE_OK },
	{ "cookie_bad", SYNPROXY_STAT_COOKIE_BAD },
	{ "validated_pass", SYNPROXY_STAT_VALIDATED_PASS },
	{ "assign_failed", SYNPROXY_STAT_ASSIGN_FAILED },
	{ "shape_drop", SYNPROXY_STAT_SHAPE_DROP },
	{ "validated_capped", SYNPROXY_STAT_VALIDATED_CAPPED },
};

/* Defaults mirror SynProxyConfig::default() and XdpQuicConfig::default() in ditchddos-l7. */
static const struct xdp_synproxy_config default_synproxy = {
	.mode = SYNPROXY_AUTO,
	.validated_ttl_secs = 3600,
	.synack_max_pps = 100000,
	.synack_burst = 200000,
	.rcv_wscale = 7,
	.validated_syn_pps = 100,
	.validated_syn_burst = 200,
};

static const __u16 default_synproxy_ports[] = { 80, 443 };

static const struct xdp_quic_config default_quic = {
	.enabled = 1,
	.ports = { 443 },
	.initial_pps = 100,
	.initial_burst = 200,
	.unknown_version_pps = 10,
	.unknown_version_burst = 20,
	.cid_pps = 100000,
	.cid_burst = 200000,
};

static const char *const synproxy_modes[] = { "off", "on", "auto" };

struct network {
	int family;
	__u32 prefixlen;
	__u8 addr[16];
};

/* Earlier versions passed these by without any check. Attach removes them, see seed_local_networks. */
static const char *const legacy_local_networks[] = {
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8",
	"169.254.0.0/16", "0.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7",
};

/* No router passes fe80::/10 on, so a sender there shares the segment, as DHCPv6 servers do. */
static const char *const link_networks[] = { "fe80::/10" };
/* Upstreams that do not filter bogons let these through with a forged source. */
static const char *const local_networks[] = { "127.0.0.0/8", "169.254.0.0/16", "::1/128" };

/*
 * An interface prefix inside these is this host's own infrastructure. A public prefix is not trusted,
 * because a hosting subnet holds other tenants, and none of these is trusted where no interface
 * uses it, because upstreams that do not filter bogons let them be spoofed from anywhere. For the
 * same reason the prefix of an interface no filtered one leads to, such as docker0's, only keeps its
 * sources out of lists and bans.
 */
static const char *const private_networks[] = {
	"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7",
};

/* A VLAN on a bond in a bridge has three; the bound only ends a loop. */
#define INTERFACE_LAYERS 6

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

static const char short_help[] =
	"ditchddos-xdp: drops attack packets before they reach this server\n"
	"\n"
	"Everyday commands:\n"
	"  status                    what is attached, and what it dropped\n"
	"  bans                      who is banned\n"
	"  ban IP [SECONDS]          ban an address; without SECONDS until unbanned\n"
	"  unban IP                  let an address back in\n"
	"  firewall status           which ports are open\n"
	"  attach IFACE              start filtering a network card, such as eth0\n"
	"  detach                    stop filtering\n"
	"\n"
	"More: limits, SYN proxy, QUIC, protected services, captures\n"
	"  ditchddos-xdp help all    every command and option\n"
	"  ditchddos-xdp help NAME   one command, such as firewall\n"
	"\n"
	"Locked out of this server? ditchddos-off turns all filtering off.\n";

static const char full_help[] =
	"usage: ditchddos-xdp [-d pin_dir] COMMAND\n"
	"  attach [-o object] [-P preset,...|none] [-B] [-L] [-g group] [-m 1|2|4|8|16] IFACE...\n"
	"  detach [IFACE...]\n"
	"  status\n"
	"  limit [NAME VALUE]...\n"
	"  guard [pps|pps_burst|ban_after|ban_window_secs|ban_secs VALUE]...   (0 = off)\n"
	"  amp add|del PORT\n"
	"  preset NAME on|off|observe    (observe counts what it would drop)\n"
	"  ban IP [SECONDS] [ditchddos|ratelimit|manual]   (0 or no SECONDS = permanent)\n"
	"  unban IP|IPV6_PREFIX\n"
	"  bans\n"
	"  flush ditchddos|ratelimit|manual\n"
	"  cidr add pass|trust|geoblock|malicious|asn|manual PREFIX [SET_ID]\n"
	"  cidr del PREFIX\n"
	"  cidr load pass|trust|geoblock|malicious|asn|manual SET_ID FILE\n"
	"  synproxy on|off|auto|status\n"
	"  synproxy budget PPS [BURST]   (0 = unlimited)\n"
	"  synproxy validated PPS [BURST]  (SYNs per validated address that skip it)\n"
	"  synproxy port add|del PORT\n"
	"  quic on|off|status\n"
	"  quic ports PORT...\n"
	"  quic initial PPS [BURST]\n"
	"  quic unknown PPS [BURST]      (0 drops versions other than 1 and 2)\n"
	"  quic cid PPS [BURST]          (packets per connection ID we issued)\n"
	"  firewall status|list|confirm\n"
	"  firewall mode no_block|allow_selected|deny_selected\n"
	"  firewall ssh PORT [-f]        (enforces; -f without a listener on PORT)\n"
	"  firewall icmp allow|limit|deny\n"
	"  firewall allow|deny tcp|udp|tcp_udp PORT[-PORT] [SOURCE]\n"
	"  firewall del tcp|udp|tcp_udp PORT[-PORT] [SOURCE]\n"
	"  firewall admin add|del PREFIX (passes every rule)\n"
	"  target list\n"
	"  target add PROFILE PREFIX [tcp|udp|tcp_udp [PORT[-PORT]]]\n"
	"  target del PREFIX\n"
	"  target profile PROFILE [SETTING VALUE]...  (limits, guard, presets on|off|host,\n"
	"          observe|ignore_lists|allow_only|syn_reset|no_tcp_state on|off)\n"
	"  target allow|deny|unlist PROFILE PREFIX    (sources, for this target alone)\n"
	"  service list\n"
	"  service port add NAME PORT[-PORT]\n"
	"  service port del tcp|udp PORT[-PORT]\n"
	"  service NAME rate|packets|total PER_SECOND [BURST]   (0 = off)\n"
	"  tcpstate on|off|observe|status\n"
	"  tcpstate budget PPS [BURST]   (segments of no connection that still pass)\n"
	"  signature list|clear\n"
	"  capture -w FILE|- [-s SECONDS] [-d drop|pass|both] [-P preset] [-p port] [-r proto]\n"
	"          [-n one_in] [-m max_pps]   (pcap, the first 128 bytes of each packet)\n"
	"  -B: do not trust local address space, for untrusted private segments\n"
	"  -L: attach the TC programs through clsact even where tcx exists\n"
	"  -g: group that may open the pins (default: " SERVICE_GROUP " if it exists)\n"
	"  -m: divide the ban and rate tables, about 360 MB whole (default: by the RAM size)\n";

/* The command being parsed, so that a mistake in it shows its own lines and not everyone's. */
static const char *current_command;

/* Prints the lines of one command, each with its continuation lines, or returns 0 without any. */
static int command_help(FILE *out, const char *command)
{
	size_t length = strlen(command);
	const char *line = full_help;
	int found = 0, inside = 0;

	while (length && *line) {
		const char *end = strchr(line, '\n') + 1;
		int continues = !strncmp(line, "   ", 3);

		if (!continues)
			inside = !strncmp(line, "  ", 2) && !strncmp(line + 2, command, length) &&
				 (line[2 + length] == ' ' || line[2 + length] == '\n');
		/* The options at the end of the list are all of `attach`. */
		if (!strncmp(line, "  -", 3))
			inside = !strcmp(command, "attach");
		if (inside) {
			if (!found++)
				fputs("usage: ditchddos-xdp [-d pin_dir] COMMAND\n", out);
			fwrite(line, 1, (size_t)(end - line), out);
		}
		line = end;
	}
	return found;
}

static void usage(void)
{
	if (!current_command) {
		fputs(short_help, stderr);
	} else if (!command_help(stderr, current_command)) {
		fprintf(stderr, "unknown command: %s\n\n", current_command);
		fputs(short_help, stderr);
	}
	exit(2);
}

static int cmd_help(int argc, char **argv)
{
	if (argc < 2) {
		fputs(short_help, stdout);
	} else if (!strcmp(argv[1], "all")) {
		fputs(full_help, stdout);
	} else if (!command_help(stdout, argv[1])) {
		fprintf(stderr, "unknown command: %s\n", argv[1]);
		return 2;
	}
	return 0;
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

/* -1 for a map that pins from an older object lack, until the next attach creates it. */
static int open_map_if_pinned(const char *name)
{
	char path[PATH_MAX];
	int fd;

	pin_path(path, sizeof(path), name);
	fd = bpf_obj_get(path);
	if (fd < 0 && errno != ENOENT)
		fail("cannot open %s: %s (are you root?)", path, strerror(errno));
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

static void mask_addr(__u8 *addr, __u32 prefixlen)
{
	__u32 whole = prefixlen / 8, bits = prefixlen % 8;

	if (bits)
		addr[whole++] &= (__u8)(0xff << (8 - bits));
	memset(addr + whole, 0, 16 - whole);
}

static int parse_network(const char *text, struct network *out)
{
	char address[INET6_ADDRSTRLEN + 8];
	const char *slash = strchr(text, '/');
	size_t length = slash ? (size_t)(slash - text) : strlen(text);
	unsigned int max_prefix;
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
	mask_addr(out->addr, out->prefixlen);
	return 0;
}

static int network_contains(const struct network *outer, const struct network *inner)
{
	__u8 masked[16];

	if (outer->family != inner->family || inner->prefixlen < outer->prefixlen)
		return 0;
	memcpy(masked, inner->addr, sizeof(masked));
	mask_addr(masked, outer->prefixlen);
	return !memcmp(masked, outer->addr, sizeof(masked));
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

/* NULL when the attached filter predates the hint, which then has nothing to keep in step. */
static __u64 *cidr_hint_words(int v6)
{
	static __u64 *words[2];
	static int opened[2];
	const char *name = v6 ? "xdp_cidr_v6_hint" : "xdp_cidr_v4_hint";
	size_t count = v6 ? CIDR_V6_HINT_WORDS : CIDR_V4_HINT_WORDS;
	char path[PATH_MAX];
	int fd;

	if (opened[v6])
		return words[v6];
	opened[v6] = 1;
	pin_path(path, sizeof(path), name);
	fd = bpf_obj_get(path);
	if (fd < 0)
		return NULL;
	words[v6] = mmap(NULL, count * sizeof(__u64), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	/* A prefix whose bits cannot be set would be skipped by the filter, so it is not added. */
	if (words[v6] == MAP_FAILED)
		fail("mapping %s: %s", path, strerror(errno));
	close(fd);
	return words[v6];
}

/* The /24s of an IPv4 prefix, or the /27s of 2000::/3 an IPv6 one touches; 0 when none. */
static __u32 cidr_hint_bits(const struct network *network, __u32 *first)
{
	__u32 top, count;

	memcpy(&top, network->addr, sizeof(top));
	top = ntohl(top);
	if (network->family == AF_INET) {
		count = network->prefixlen >= 24 ? 1 : 1U << (24 - network->prefixlen);
		*first = (top >> 8) & ~(count - 1);
		return count;
	}
	if (network->prefixlen < 3) {
		*first = 0;
		return !network->prefixlen ||
				       top >> (32 - network->prefixlen) ==
					       0x20000000U >> (32 - network->prefixlen) ?
			       1U << 24 :
			       0;
	}
	if (top >> 29 != 1)
		return 0;
	count = network->prefixlen >= 27 ? 1 : 1U << (27 - network->prefixlen);
	*first = ((top >> 5) & 0xffffff) & ~(count - 1);
	return count;
}

/* Atomic, because the L7 sync sets bits in the same words. */
static void cidr_hint_mark(const struct network *network)
{
	__u64 *words = cidr_hint_words(network->family != AF_INET);
	__u32 first, count;

	if (!words)
		return;
	count = cidr_hint_bits(network, &first);
	for (__u32 bit = first, end = first + count; bit < end;) {
		if (!(bit & 63) && end - bit >= 64) {
			__atomic_fetch_or(&words[bit >> 6], ~0ULL, __ATOMIC_SEQ_CST);
			bit += 64;
		} else {
			__atomic_fetch_or(&words[bit >> 6], 1ULL << (bit & 63), __ATOMIC_SEQ_CST);
			bit++;
		}
	}
}

static int cidr_update(int fd_v4, int fd_v6, const struct network *network,
		       const struct cidr_rule *rule, __u64 flags)
{
	if (network->family == AF_INET) {
		struct cidr_key_v4 key = { .prefixlen = network->prefixlen };
		int result;

		memcpy(&key.addr, network->addr, sizeof(key.addr));
		if (!rule)
			return bpf_map_delete_elem(fd_v4, &key);
		/* Again after the insert: a rebuild by L7 may have cleared the bits in between. */
		cidr_hint_mark(network);
		result = bpf_map_update_elem(fd_v4, &key, rule, flags);
		cidr_hint_mark(network);
		return result;
	} else {
		struct cidr_key_v6 key = { .prefixlen = network->prefixlen };
		int result;

		memcpy(key.addr, network->addr, sizeof(key.addr));
		if (!rule)
			return bpf_map_delete_elem(fd_v6, &key);
		cidr_hint_mark(network);
		result = bpf_map_update_elem(fd_v6, &key, rule, flags);
		cidr_hint_mark(network);
		return result;
	}
}

static int try_open_map(const char *name)
{
	char path[PATH_MAX];

	pin_path(path, sizeof(path), name);
	return bpf_obj_get(path);
}

static __u32 map_id(int fd)
{
	struct bpf_map_info info;
	__u32 size = sizeof(info);

	memset(&info, 0, sizeof(info));
	if (bpf_map_get_info_by_fd(fd, &info, &size))
		fail("reading a map's id: %s", strerror(errno));
	return info.id;
}

/* Held until exit: a swap by L7 in the middle of a write would strand it in the idle trie. */
static void lock_cidr(void)
{
	static int fd = -1;

	if (fd >= 0)
		return;
	fd = open(pin_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0 || flock(fd, LOCK_EX))
		fail("locking %s: %s", pin_dir, strerror(errno));
}

/* The trie of the pair that the filter reads. A filter from before the pair has only the first. */
static int open_cidr(const char *name)
{
	char other[64];
	__u32 zero = 0, active;
	int fd, outer, alt;

	lock_cidr();
	fd = open_map(name);
	snprintf(other, sizeof(other), "%s" CIDR_ACTIVE_SUFFIX, name);
	outer = try_open_map(other);
	if (outer < 0)
		return fd;
	if (bpf_map_lookup_elem(outer, &zero, &active))
		fail("reading %s: %s", other, strerror(errno));
	close(outer);
	if (map_id(fd) == active)
		return fd;
	snprintf(other, sizeof(other), "%s" CIDR_ALT_SUFFIX, name);
	alt = open_map(other);
	if (map_id(alt) != active)
		fail("%s" CIDR_ACTIVE_SUFFIX " points at a map that is not pinned in %s", name, pin_dir);
	close(fd);
	return alt;
}

static void format_network(const struct network *network, char *text, size_t size)
{
	format_address(network->family, network->addr, text, size);
	snprintf(text + strlen(text), size - strlen(text), "/%u", network->prefixlen);
}

/* The longest entry no longer than the network that covers it: the network's own entry if it has one. */
static int cidr_covering(int fd_v4, int fd_v6, const struct network *network,
			 struct cidr_rule *rule)
{
	if (network->family == AF_INET) {
		struct cidr_key_v4 key = { .prefixlen = network->prefixlen };

		memcpy(&key.addr, network->addr, sizeof(key.addr));
		return bpf_map_lookup_elem(fd_v4, &key, rule);
	} else {
		struct cidr_key_v6 key = { .prefixlen = network->prefixlen };

		memcpy(key.addr, network->addr, sizeof(key.addr));
		return bpf_map_lookup_elem(fd_v6, &key, rule);
	}
}

static int remove_if_rule(int fd_v4, int fd_v6, const struct network *network,
			  const struct cidr_rule *expected)
{
	struct cidr_rule rule;
	char text[INET6_ADDRSTRLEN + 4];

	if (cidr_covering(fd_v4, fd_v6, network, &rule) || memcmp(&rule, expected, sizeof(rule)))
		return 0;
	if (!cidr_update(fd_v4, fd_v6, network, NULL, BPF_ANY))
		return 1;
	if (errno == ENOENT)
		return 0;
	format_network(network, text, sizeof(text));
	fail("removing %s: %s", text, strerror(errno));
	return 0;
}

static void parse_builtin(const char *text, struct network *out)
{
	if (parse_network(text, out))
		fail("bad built-in prefix %s", text);
}

static int same_network(const struct network *a, const struct network *b)
{
	return a->family == b->family && a->prefixlen == b->prefixlen &&
	       !memcmp(a->addr, b->addr, sizeof(a->addr));
}

struct local_network {
	struct network network;
	__u16 set_id; /* CIDR_SET_LOCAL or CIDR_SET_LOCAL_LISTS */
};

static size_t add_network(struct local_network *list, size_t count, const struct network *network,
			  __u16 set_id)
{
	char text[INET6_ADDRSTRLEN + 4];

	for (size_t i = 0; i < count; i++) {
		if (!same_network(&list[i].network, network))
			continue;
		if (set_id == CIDR_SET_LOCAL)
			list[i].set_id = set_id;
		return count;
	}
	if (count < CIDR_LOCAL_MAX_ENTRIES) {
		list[count].network = *network;
		list[count].set_id = set_id;
		return count + 1;
	}
	format_network(network, text, sizeof(text));
	fprintf(stderr, "ditchddos-xdp: more than %d local prefixes, %s is not trusted\n",
		CIDR_LOCAL_MAX_ENTRIES, text);
	return count;
}

static __u32 mask_length(const void *mask, size_t bytes)
{
	const __u8 *byte = mask;
	__u32 bits = 0;

	for (size_t i = 0; i < bytes; i++)
		bits += (__u32)__builtin_popcount(byte[i]);
	return bits;
}

static int pin_exists(const char *name)
{
	char path[PATH_MAX];

	pin_path(path, sizeof(path), name);
	return !access(path, F_OK);
}

static int link_pinned(const char *name)
{
	char pin[NAME_MAX + 1];

	snprintf(pin, sizeof(pin), DITCHDDOS_LINK_PREFIX "%s", name);
	return pin_exists(pin);
}

/*
 * Whether what arrives on a filtered interface, one of `names` or one attached before, can come from
 * the network of `name`: its own, or that of a bridge, bond or VLAN on top of it.
 */
static int leads_to(const char *name, char *const *names, int count, int depth)
{
	char path[PATH_MAX];
	struct dirent *entry;
	int found = link_pinned(name);
	DIR *dir;

	for (int i = 0; i < count && !found; i++)
		found = !strcmp(names[i], name);
	if (found || depth == 0)
		return found;
	snprintf(path, sizeof(path), "/sys/class/net/%s", name);
	dir = opendir(path);
	if (!dir)
		return 0;
	while (!found && (entry = readdir(dir)))
		if (!strncmp(entry->d_name, "lower_", 6))
			found = leads_to(entry->d_name + 6, names, count, depth - 1);
	closedir(dir);
	return found;
}

static size_t local_address_space(struct local_network *list, char *const *names, int name_count)
{
	struct network privates[ARRAY_SIZE(private_networks)], network;
	struct ifaddrs *addresses, *at;
	size_t count = 0;

	for (size_t i = 0; i < ARRAY_SIZE(link_networks); i++) {
		parse_builtin(link_networks[i], &network);
		count = add_network(list, count, &network, CIDR_SET_LOCAL);
	}
	for (size_t i = 0; i < ARRAY_SIZE(local_networks); i++) {
		parse_builtin(local_networks[i], &network);
		count = add_network(list, count, &network, CIDR_SET_LOCAL_LISTS);
	}
	for (size_t i = 0; i < ARRAY_SIZE(private_networks); i++)
		parse_builtin(private_networks[i], &privates[i]);

	if (getifaddrs(&addresses))
		fail("listing interface addresses: %s", strerror(errno));
	for (at = addresses; at; at = at->ifa_next) {
		__u32 max_prefix;

		if (!at->ifa_addr || !at->ifa_netmask)
			continue;
		memset(&network, 0, sizeof(network));
		network.family = at->ifa_addr->sa_family;
		if (network.family == AF_INET) {
			memcpy(network.addr, &((struct sockaddr_in *)at->ifa_addr)->sin_addr, 4);
			network.prefixlen =
				mask_length(&((struct sockaddr_in *)at->ifa_netmask)->sin_addr, 4);
			max_prefix = 32;
		} else if (network.family == AF_INET6) {
			memcpy(network.addr, &((struct sockaddr_in6 *)at->ifa_addr)->sin6_addr, 16);
			network.prefixlen =
				mask_length(&((struct sockaddr_in6 *)at->ifa_netmask)->sin6_addr, 16);
			max_prefix = 128;
		} else {
			continue;
		}
		/* A host-length prefix names this host alone, which no packet from outside may claim. */
		if (network.prefixlen >= max_prefix)
			continue;
		mask_addr(network.addr, network.prefixlen);
		for (size_t i = 0; i < ARRAY_SIZE(privates); i++)
			if (network_contains(&privates[i], &network)) {
				count = add_network(list, count, &network,
						    leads_to(at->ifa_name, names, name_count,
							     INTERFACE_LAYERS) ?
							    CIDR_SET_LOCAL :
							    CIDR_SET_LOCAL_LISTS);
				break;
			}
	}
	freeifaddrs(addresses);
	return count;
}

static struct cidr_local_key local_key(const struct network *network)
{
	struct cidr_local_key key = { .prefixlen = network->prefixlen,
				      .family = (__u32)network->family };

	memcpy(key.addr, network->addr, sizeof(key.addr));
	return key;
}

/*
 * Trusted entries are recorded, so that a prefix an interface no longer has, or all of them under
 * -B, can be removed again. An entry an operator put at the same prefix is left as it is.
 */
static void seed_local_networks(int trust_local, char *const *names, int name_count)
{
	const struct cidr_rule local = { .action = CIDR_ACTION_TRUST, .set_id = CIDR_SET_LOCAL };
	const struct cidr_rule lists = { .action = CIDR_ACTION_TRUST, .set_id = CIDR_SET_LOCAL_LISTS };
	const struct cidr_rule legacy = { .action = CIDR_ACTION_PASS };
	struct local_network wanted[CIDR_LOCAL_MAX_ENTRIES];
	struct network network;
	struct cidr_local_key key, next;
	size_t count = trust_local ? local_address_space(wanted, names, name_count) : 0;
	int fd_v4 = open_cidr("xdp_cidr_v4"), fd_v6 = open_cidr("xdp_cidr_v6");
	int record = open_map("xdp_cidr_local"), have_key;
	char text[INET6_ADDRSTRLEN + 4];
	struct cidr_rule rule;
	__u8 one = 1;

	for (size_t i = 0; i < ARRAY_SIZE(legacy_local_networks); i++) {
		parse_builtin(legacy_local_networks[i], &network);
		if (remove_if_rule(fd_v4, fd_v6, &network, &legacy))
			printf("cidr: %s no longer skips every check\n", legacy_local_networks[i]);
	}

	have_key = !bpf_map_get_next_key(record, NULL, &key);
	while (have_key) {
		size_t i = 0;

		have_key = !bpf_map_get_next_key(record, &key, &next);
		memset(&network, 0, sizeof(network));
		network.family = (int)key.family;
		network.prefixlen = key.prefixlen;
		memcpy(network.addr, key.addr, sizeof(network.addr));
		while (i < count && !same_network(&wanted[i].network, &network))
			i++;
		if (i == count) {
			remove_if_rule(fd_v4, fd_v6, &network, &local);
			remove_if_rule(fd_v4, fd_v6, &network, &lists);
			bpf_map_delete_elem(record, &key);
		}
		key = next;
	}

	for (size_t i = 0; i < count; i++) {
		const struct network *at = &wanted[i].network;
		const struct cidr_rule *want = wanted[i].set_id == CIDR_SET_LOCAL ? &local : &lists;
		const char *extent = want == &local ? "" : " (lists and bans only)";

		format_network(at, text, sizeof(text));
		key = local_key(at);
		if (bpf_map_update_elem(record, &key, &one, BPF_ANY))
			fail("recording %s: %s", text, strerror(errno));
		if (!cidr_update(fd_v4, fd_v6, at, want, BPF_NOEXIST)) {
			printf("trusted: %s%s\n", text, extent);
			continue;
		}
		if (errno != EEXIST)
			fail("trusting %s: %s", text, strerror(errno));
		if (!cidr_covering(fd_v4, fd_v6, at, &rule) &&
		    (!memcmp(&rule, &local, sizeof(rule)) || !memcmp(&rule, &lists, sizeof(rule)))) {
			if (memcmp(&rule, want, sizeof(rule)) &&
			    cidr_update(fd_v4, fd_v6, at, want, BPF_ANY))
				fail("trusting %s: %s", text, strerror(errno));
			printf("trusted: %s%s\n", text, extent);
			continue;
		}
		bpf_map_delete_elem(record, &key);
		printf("trusted: %s keeps the entry it already has\n", text);
	}
	close(record);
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

/*
 * Preallocated whole when created, which is most of the memory the object takes. The operator ban
 * lists keep their size, so that L7's manual list fits on any host.
 */
static const char *const sized_maps[] = {
	"xdp_autoban_v4",	"xdp_autoban_v6",
	"xdp_bucket_rate",	"xdp_bucket_syn",	"xdp_bucket_icmp",	"xdp_bucket_frag",
	"xdp_bucket_quic",	"xdp_bucket_quic_vn",	"xdp_bucket_validated", "xdp_bucket_quic_cid",
	"xdp_bucket_synproxy",	"xdp_syn_validated",	"xdp_syn_validated_v4", "xdp_syn_validated_nets",
	"xdp_strikes",		"xdp_bucket_proto",
	"xdp_tcp_flows",	"xdp_tcp_half",		"xdp_service_pending",
	"xdp_destinations",
};

/*
 * Never resized when created, but an existing pin's size is adopted: before the auto-bans moved out,
 * these were sized by the RAM divisor (never below their fixed size), and a mismatch would stop
 * attach until the pins, with every live ban, were removed.
 */
static const char *const adopted_maps[] = { "xdp_banlist_v4", "xdp_banlist_v6" };

/* Pins of maps that later objects replaced, which would otherwise keep their memory for good. */
static const char *const retired_pins[] = { "xdp_bucket_bytes", "xdp_bucket_pps" };

static void remove_retired_pins(void)
{
	char path[PATH_MAX];

	for (size_t i = 0; i < sizeof(retired_pins) / sizeof(retired_pins[0]); i++) {
		pin_path(path, sizeof(path), retired_pins[i]);
		if (unlink(path) && errno != ENOENT)
			fprintf(stderr, "ditchddos-xdp: removing %s: %s\n", path, strerror(errno));
	}
}

static unsigned int divisor_for_memory(void)
{
	FILE *file = fopen("/proc/meminfo", "r");
	unsigned long long kib = 0;

	if (file) {
		if (fscanf(file, "MemTotal: %llu kB", &kib) != 1)
			kib = 0;
		fclose(file);
	}
	if (!kib)
		return 1;
	return kib < (1ULL << 20) ? 8 : kib < (2ULL << 20) ? 4 : kib < (4ULL << 20) ? 2 : 1;
}

/*
 * The kernel splits a table without a common LRU list evenly over every possible CPU, and only the
 * online ones receive packets. Where hotplug slots outnumber them, such a table grows by that ratio,
 * up to LRU_SPREAD_MAX, so that each online CPU keeps about the share the size was chosen for.
 */
#define LRU_SPREAD_MAX 4

static unsigned int lru_spread(void)
{
	int possible = libbpf_num_possible_cpus();
	long online = sysconf(_SC_NPROCESSORS_ONLN);
	unsigned int spread;

	if (possible <= 0 || online <= 0 || possible <= online)
		return 1;
	spread = (unsigned int)((possible + online - 1) / online);
	return spread > LRU_SPREAD_MAX ? LRU_SPREAD_MAX : spread;
}

static __u32 wanted_entries(struct bpf_map *map, unsigned int divisor, unsigned int spread)
{
	__u32 wanted = bpf_map__max_entries(map) / divisor;

	if (bpf_map__map_flags(map) & BPF_F_NO_COMMON_LRU)
		wanted *= spread;
	return wanted;
}

/*
 * A pin keeps the size it was created with, which libbpf must match to reuse it: the kernel also
 * rounds an LRU without a common list up to a multiple of the possible CPUs. Only new maps take the
 * divisor and the spread, so resizing means detaching and removing the pins.
 */
static void size_maps(struct bpf_object *object, unsigned int divisor, int chosen)
{
	unsigned int spread = lru_spread();

	unsigned int kept = 0, resized = 0;

	for (size_t i = 0; i < sizeof(adopted_maps) / sizeof(adopted_maps[0]); i++) {
		struct bpf_map *map = bpf_object__find_map_by_name(object, adopted_maps[i]);
		struct bpf_map_info info = {};
		__u32 length = sizeof(info);
		char path[PATH_MAX];
		int fd;

		if (!map)
			fail("map %s is missing from the object", adopted_maps[i]);
		pin_path(path, sizeof(path), adopted_maps[i]);
		fd = bpf_obj_get(path);
		if (fd < 0)
			continue;
		if (!bpf_map_get_info_by_fd(fd, &info, &length) && info.max_entries)
			bpf_map__set_max_entries(map, info.max_entries);
		close(fd);
	}
	for (size_t i = 0; i < sizeof(sized_maps) / sizeof(sized_maps[0]); i++) {
		struct bpf_map *map = bpf_object__find_map_by_name(object, sized_maps[i]);
		struct bpf_map_info info = {};
		__u32 length = sizeof(info);
		char path[PATH_MAX];
		int fd;

		if (!map)
			fail("map %s is missing from the object", sized_maps[i]);
		pin_path(path, sizeof(path), sized_maps[i]);
		fd = bpf_obj_get(path);
		if (fd >= 0) {
			if (!bpf_map_get_info_by_fd(fd, &info, &length) && info.max_entries) {
				__u32 wanted = wanted_entries(map, divisor, spread);
				int cpus = libbpf_num_possible_cpus();

				if ((bpf_map__map_flags(map) & BPF_F_NO_COMMON_LRU) && cpus > 0)
					wanted = (wanted + cpus - 1) / cpus * cpus;
				kept += info.max_entries != wanted;
				bpf_map__set_max_entries(map, info.max_entries);
			}
			close(fd);
			continue;
		}
		if (wanted_entries(map, divisor, spread) != bpf_map__max_entries(map)) {
			bpf_map__set_max_entries(map, wanted_entries(map, divisor, spread));
			resized++;
		}
	}
	if (resized && divisor > 1)
		printf("tables: 1/%u size (%s)\n", divisor, chosen ? "-m" : "by the RAM size");
	if (resized && spread > 1)
		printf("tables: per-CPU tables %ux, for %ld online of %d possible CPUs\n", spread,
		       sysconf(_SC_NPROCESSORS_ONLN), libbpf_num_possible_cpus());
	if (kept && chosen)
		fprintf(stderr, "ditchddos-xdp: %u pinned tables keep their size; detach and remove %s "
				"to resize them\n", kept, pin_dir);
}

static unsigned long long proc_value(const char *path, int field, unsigned long long fallback)
{
	FILE *file = fopen(path, "r");
	unsigned long long value = fallback;

	if (!file)
		return fallback;
	for (int i = 0; i <= field; i++)
		if (fscanf(file, "%llu", &value) != 1) {
			value = fallback;
			break;
		}
	fclose(file);
	return value;
}

/* The kernel's choice in tcp_select_initial_window, which a cookie cannot ask it for later. */
static __u32 synproxy_rcv_wscale(void)
{
	unsigned long long space = proc_value("/proc/sys/net/ipv4/tcp_rmem", 2, 6291456);
	unsigned long long rmem_max = proc_value("/proc/sys/net/core/rmem_max", 0, 212992);
	int log = 0;

	if (rmem_max > space)
		space = rmem_max;
	while (space >> (log + 1))
		log++;
	return log <= 15 ? 0 : log - 15 > 14 ? 14 : (__u32)(log - 15);
}

/* bpf_sk_assign_tcp_reqsk refuses a request with an option these sysctls disabled. */
static __u32 synproxy_features(void)
{
	__u32 features = 0;

	if (!proc_value("/proc/sys/net/ipv4/tcp_window_scaling", 0, 1))
		features |= SYNPROXY_NO_WSCALE;
	if (!proc_value("/proc/sys/net/ipv4/tcp_sack", 0, 1))
		features |= SYNPROXY_NO_SACK;
	if (!proc_value("/proc/sys/net/ipv4/tcp_timestamps", 0, 1))
		features |= SYNPROXY_NO_TIMESTAMPS;
	return features;
}

/* The kernel takes a request socket from BPF only while tcp_syncookies is not 0. */
static int kernel_completes_cookies(void)
{
	struct btf *btf = btf__load_vmlinux_btf();
	int found;

	if (!btf)
		return 0;
	found = btf__find_by_name_kind(btf, REQSK_KFUNC, BTF_KIND_FUNC) >= 0;
	btf__free(btf);
	return found && proc_value("/proc/sys/net/ipv4/tcp_syncookies", 0, 1) != 0;
}

static void read_synproxy(int fd, struct xdp_synproxy_config *config)
{
	__u32 zero = 0;

	if (bpf_map_lookup_elem(fd, &zero, config))
		fail("reading the SYN proxy configuration: %s", strerror(errno));
}

static void write_synproxy(int fd, const struct xdp_synproxy_config *config)
{
	__u32 zero = 0;

	if (bpf_map_update_elem(fd, &zero, config, BPF_ANY))
		fail("writing the SYN proxy configuration: %s", strerror(errno));
}

static void set_port(int fd, unsigned long port, __u8 listed)
{
	__u32 key = (__u32)port;

	if (bpf_map_update_elem(fd, &key, &listed, BPF_ANY))
		fail("writing port %lu: %s", port, strerror(errno));
}

static void seed_synproxy(void)
{
	int fd = open_map("xdp_synproxy_config");

	write_synproxy(fd, &default_synproxy);
	close(fd);
	fd = open_map("xdp_synproxy_ports");
	for (size_t i = 0; i < ARRAY_SIZE(default_synproxy_ports); i++)
		set_port(fd, default_synproxy_ports[i], 1);
	close(fd);
}

/* L7 rotates these when it runs. A standalone node needs one key for cookies at all. */
static void seed_synproxy_key(void)
{
	struct xdp_synproxy_config config;
	struct siphash_key key = { 0 };
	int fd = open_map("xdp_synproxy_config"), keys = open_map("xdp_synproxy_keys");
	__u32 slot;

	read_synproxy(fd, &config);
	slot = config.key_slot & 1;
	if (bpf_map_lookup_elem(keys, &slot, &key))
		fail("reading the SYN cookie keys: %s", strerror(errno));
	if (!key.k0 && !key.k1) {
		if (getrandom(&key, sizeof(key), 0) != sizeof(key))
			fail("generating a SYN cookie key: %s", strerror(errno));
		if (bpf_map_update_elem(keys, &slot, &key, BPF_ANY))
			fail("writing the SYN cookie key: %s", strerror(errno));
	}
	close(keys);
	close(fd);
}

static void refresh_synproxy_kernel(int handshake_ready)
{
	struct xdp_synproxy_config config;
	int fd = open_map("xdp_synproxy_config");

	read_synproxy(fd, &config);
	config.rcv_wscale = synproxy_rcv_wscale();
	config.features = synproxy_features();
	config.handshake_ready = (__u32)handshake_ready;
	write_synproxy(fd, &config);
	close(fd);
}

static void seed_guard(void)
{
	__u32 zero = 0;
	int fd = open_map("xdp_source_guard");

	if (bpf_map_update_elem(fd, &zero, &default_guard, BPF_ANY))
		fail("writing the source guard: %s", strerror(errno));
	close(fd);
}

static void seed_quic(void)
{
	__u32 zero = 0;
	int fd = open_map("xdp_quic_config");

	if (bpf_map_update_elem(fd, &zero, &default_quic, BPF_ANY))
		fail("writing the QUIC configuration: %s", strerror(errno));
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

static const char *report_mode(const char *ifname, int ifindex)
{
	const char *mode = attach_mode_name(ifindex);

	if (!strcmp(mode, "generic"))
		fprintf(stderr,
			"ditchddos-xdp: warning: %s runs the filter in generic mode, because its driver "
			"has no native XDP or refused it: every packet costs several times more and is dropped only "
			"after the kernel has allocated a buffer for it\n",
			ifname);
	return mode;
}

/*
 * A driver with native XDP can still refuse it, as virtio_net does while the host keeps GRO or
 * checksum offload on, or above the MTU it can run XDP at. Filtering in generic mode costs more
 * per packet but still protects, where failing would leave the interface open. The kernel refuses
 * generic mode too while another program holds native mode, so this never runs beside one.
 */
static int attach_generic(struct bpf_program *program, const char *ifname, int ifindex,
			  const char *path, int native_err)
{
	LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = XDP_FLAGS_SKB_MODE);
	int fd = bpf_link_create(bpf_program__fd(program), ifindex, BPF_XDP, &opts);

	if (fd < 0) {
		fprintf(stderr, "ditchddos-xdp: attaching to %s: %s (generic mode: %s)\n", ifname,
			strerror(native_err), strerror(errno));
		return -1;
	}
	if (bpf_obj_pin(fd, path)) {
		fprintf(stderr, "ditchddos-xdp: pinning %s: %s\n", path, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	fprintf(stderr, "ditchddos-xdp: %s refused native XDP (%s)\n", ifname, strerror(native_err));
	printf("%s: attached (%s)\n", ifname, report_mode(ifname, ifindex));
	return 0;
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
			printf("%s: reloaded (%s)\n", ifname, report_mode(ifname, ifindex));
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
	if (!link)
		return attach_generic(program, ifname, ifindex, path, errno);
	if (bpf_link__pin(link, path)) {
		fprintf(stderr, "ditchddos-xdp: pinning %s: %s\n", path, strerror(errno));
		bpf_link__destroy(link);
		return -1;
	}
	bpf_link__destroy(link);
	printf("%s: attached (%s)\n", ifname, report_mode(ifname, ifindex));
	return 0;
}

static void tc_pin_name(char *name, size_t size, const char *prefix, const char *ifname)
{
	snprintf(name, size, "%s%s", prefix, ifname);
}

static int quiet_print(enum libbpf_print_level level __attribute__((unused)),
		       const char *format __attribute__((unused)),
		       va_list args __attribute__((unused)))
{
	return 0;
}

static int attach_tcx(struct bpf_program *program, int ifindex, const char *ifname,
		      const char *prefix)
{
	char name[IF_NAMESIZE + 16], path[PATH_MAX];
	struct bpf_link *link = NULL;
	libbpf_print_fn_t previous;
	int err;

	tc_pin_name(name, sizeof(name), prefix, ifname);
	pin_path(path, sizeof(path), name);
	if (!access(path, F_OK))
		link = bpf_link__open(path);
	if (link) {
		err = bpf_link__update_program(link, program);
		bpf_link__destroy(link);
		if (!err)
			return 0;
		if (err != -ENOLINK)
			return err;
		unlink(path);
	}

	/* A kernel before 6.6 refuses tcx, which libbpf would report as an error; attach_tc says so. */
	previous = libbpf_set_print(quiet_print);
	link = bpf_program__attach_tcx(program, ifindex, NULL);
	err = link ? 0 : -errno;
	libbpf_set_print(previous);
	if (!link)
		return err;
	err = bpf_link__pin(link, path);
	bpf_link__destroy(link);
	return err;
}

static int attach_clsact(struct bpf_program *program, int ifindex, enum bpf_tc_attach_point point)
{
	LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = point);
	LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY,
		    .prog_fd = bpf_program__fd(program), .flags = BPF_TC_F_REPLACE);
	libbpf_print_fn_t previous = libbpf_set_print(quiet_print);
	int err = bpf_tc_hook_create(&hook);

	libbpf_set_print(previous);
	if (err && err != -EEXIST)
		return err;
	return bpf_tc_attach(&hook, &opts);
}

/* Probing for our filter on a device without clsact is expected to fail, so libbpf stays quiet. */
static void detach_clsact(int ifindex)
{
	enum bpf_tc_attach_point points[] = { BPF_TC_INGRESS, BPF_TC_EGRESS };
	libbpf_print_fn_t previous = libbpf_set_print(quiet_print);

	for (size_t i = 0; i < ARRAY_SIZE(points); i++) {
		LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = points[i]);
		LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY);

		bpf_tc_detach(&hook, &opts);
	}
	libbpf_set_print(previous);
}

static int clsact_attached(int ifindex)
{
	LIBBPF_OPTS(bpf_tc_hook, hook, .ifindex = ifindex, .attach_point = BPF_TC_INGRESS);
	LIBBPF_OPTS(bpf_tc_opts, opts, .handle = TC_HANDLE, .priority = TC_PRIORITY);
	libbpf_print_fn_t previous = libbpf_set_print(quiet_print);
	int found = !bpf_tc_query(&hook, &opts);

	libbpf_set_print(previous);
	return found;
}

/*
 * Ingress completes cookie handshakes and egress meters the kernel's own SYN-ACKs. tcx links swap
 * in place like the XDP link; kernels before 6.6 fall back to a clsact filter.
 */
static const char *attach_tc(struct bpf_program *ingress, struct bpf_program *egress,
			     const char *ifname, int legacy)
{
	char name[IF_NAMESIZE + 16], path[PATH_MAX];
	int ifindex = (int)if_nametoindex(ifname), err;

	if (!ifindex)
		return NULL;
	if (!legacy) {
		err = attach_tcx(ingress, ifindex, ifname, TC_INGRESS_PREFIX);
		if (!err)
			err = attach_tcx(egress, ifindex, ifname, TC_EGRESS_PREFIX);
		if (!err) {
			detach_clsact(ifindex);
			return "tcx";
		}
		printf("%s: tcx unavailable (%s), using clsact\n", ifname, strerror(-err));
	}

	tc_pin_name(name, sizeof(name), TC_INGRESS_PREFIX, ifname);
	pin_path(path, sizeof(path), name);
	unlink(path);
	tc_pin_name(name, sizeof(name), TC_EGRESS_PREFIX, ifname);
	pin_path(path, sizeof(path), name);
	unlink(path);
	err = attach_clsact(ingress, ifindex, BPF_TC_INGRESS);
	if (!err)
		err = attach_clsact(egress, ifindex, BPF_TC_EGRESS);
	if (!err)
		return "clsact";
	fprintf(stderr, "ditchddos-xdp: TC programs on %s: %s\n", ifname, strerror(-err));
	return NULL;
}

static void detach_tc(const char *ifname)
{
	char name[IF_NAMESIZE + 16], path[PATH_MAX];
	int ifindex = (int)if_nametoindex(ifname);

	tc_pin_name(name, sizeof(name), TC_INGRESS_PREFIX, ifname);
	pin_path(path, sizeof(path), name);
	unlink(path);
	tc_pin_name(name, sizeof(name), TC_EGRESS_PREFIX, ifname);
	pin_path(path, sizeof(path), name);
	unlink(path);
	if (ifindex)
		detach_clsact(ifindex);
}

/*
 * A pin directory someone else created or can write could hold links that the group grant below
 * would follow as root, and its owner could unlink the pins in it, so only one this account owns,
 * with no group or other write permission, on bpffs, is used.
 */
static int open_pin_dir(void)
{
	struct statfs fs;
	struct stat st;
	int fd;

	fd = open(pin_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (fd < 0)
		fail("opening %s: %s", pin_dir, strerror(errno));
	if (fstat(fd, &st) || fstatfs(fd, &fs))
		fail("checking %s: %s", pin_dir, strerror(errno));
	if (fs.f_type != BPF_FS_MAGIC)
		fail("refusing %s: it is not on bpffs", pin_dir);
	if (st.st_uid != geteuid())
		fail("refusing %s: it is owned by uid %u; remove it and attach again", pin_dir,
		     (unsigned int)st.st_uid);
	if (st.st_mode & (S_IWGRP | S_IWOTH))
		fail("refusing %s: it is writable by group or others; remove it and attach again",
		     pin_dir);
	return fd;
}

static void grant_entry(int dir, const char *name, gid_t gid, mode_t mode)
{
	if (fchownat(dir, name, (uid_t)-1, gid, AT_SYMLINK_NOFOLLOW) || fchmodat(dir, name, mode, 0))
		fail("granting group access to %s/%s: %s", pin_dir, name, strerror(errno));
}

static int is_program_pin(const char *name)
{
	return !strncmp(name, DITCHDDOS_LINK_PREFIX, strlen(DITCHDDOS_LINK_PREFIX)) ||
	       !strncmp(name, TC_INGRESS_PREFIX, strlen(TC_INGRESS_PREFIX)) ||
	       !strncmp(name, TC_EGRESS_PREFIX, strlen(TC_EGRESS_PREFIX));
}

/* Whoever can write this map can take the filter out of the path. */
static int is_root_pin(const char *name)
{
	return is_program_pin(name) || !strcmp(name, "xdp_programs");
}

/*
 * Pins are created 0600 for their creator, and BPF_OBJ_GET checks read and write permission on the
 * pin itself, so the group needs both on every map pin and search permission on the way there.
 * Whoever can open a link can detach it, so those stay with root, also after an older attach.
 */
static void grant_group_access(gid_t gid)
{
	char parent[PATH_MAX], *slash;
	struct dirent *entry;
	struct statfs fs;
	struct stat st;
	int dir_fd;
	DIR *dir;

	dir_fd = open_pin_dir();
	if (fchown(dir_fd, (uid_t)-1, gid) || fchmod(dir_fd, 0750))
		fail("granting group access to %s: %s", pin_dir, strerror(errno));
	dir = fdopendir(dir_fd);
	if (!dir)
		fail("opening %s: %s", pin_dir, strerror(errno));
	while ((entry = readdir(dir))) {
		if (entry->d_name[0] == '.')
			continue;
		if (fstatat(dir_fd, entry->d_name, &st, AT_SYMLINK_NOFOLLOW))
			fail("checking %s/%s: %s", pin_dir, entry->d_name, strerror(errno));
		if (!S_ISREG(st.st_mode))
			continue;
		if (is_root_pin(entry->d_name)) {
			if (fchmodat(dir_fd, entry->d_name, 0600, 0))
				fail("restricting %s/%s: %s", pin_dir, entry->d_name, strerror(errno));
			continue;
		}
		grant_entry(dir_fd, entry->d_name, gid, 0660);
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

static void refresh_firewall_kernel(int flows_ready);
static void seed_stages(void);
static void refresh_local_addresses(void);

static void pin_program(struct bpf_program *program)
{
	char path[PATH_MAX];

	pin_path(path, sizeof(path), DITCHDDOS_PROGRAM_PIN);
	if (unlink(path) && errno != ENOENT)
		fprintf(stderr, "ditchddos-xdp: replacing %s: %s\n", path, strerror(errno));
	if (bpf_program__pin(program, path))
		fprintf(stderr, "ditchddos-xdp: pinning %s (the rule test needs it): %s\n", path,
			strerror(errno));
}

/*
 * No seeded or edited limits have both bucket prefixes at 0. Attach writes the limits last, so an
 * attach that stopped before then left maps nothing has filled yet.
 */
static int limits_unseeded(void)
{
	struct xdp_limits limits = {};
	__u32 zero = 0;
	int fd = open_map("xdp_limits"), unseeded;

	unseeded = !bpf_map_lookup_elem(fd, &zero, &limits) && !limits.v4_prefix && !limits.v6_prefix;
	close(fd);
	return unseeded;
}

static int cmd_attach(int argc, char **argv)
{
	const char *object_path = DEFAULT_OBJECT, *preset_list = NULL, *group_name = NULL;
	struct bpf_object *object;
	struct bpf_program *program, *ingress, *egress;
	struct group *group;
	char config_path[PATH_MAX];
	int opt, fresh, fresh_synproxy, fresh_quic, fresh_guard, fresh_stages, failed = 0;
	int trust_local = 1, grant = 0;
	int legacy_tc = 0, tc_ready = 1, divisor_chosen = 0, attached = 0;
	unsigned int divisor = 0;
	gid_t gid = 0;

	optind = 1;
	while ((opt = getopt(argc, argv, "o:P:BLg:m:")) != -1) {
		if (opt == 'o')
			object_path = optarg;
		else if (opt == 'P')
			preset_list = optarg;
		else if (opt == 'B')
			trust_local = 0;
		else if (opt == 'L')
			legacy_tc = 1;
		else if (opt == 'g')
			group_name = optarg;
		else if (opt == 'm') {
			divisor = (unsigned int)strtoul(optarg, NULL, 10);
			if (divisor != 1 && divisor != 2 && divisor != 4 && divisor != 8 && divisor != 16)
				fail("-m takes 1, 2, 4, 8 or 16");
			divisor_chosen = 1;
		} else
			usage();
	}
	if (optind >= argc)
		usage();
	if (!divisor)
		divisor = divisor_for_memory();
	group = getgrnam(group_name ? group_name : SERVICE_GROUP);
	if (!group && group_name)
		fail("unknown group %s", group_name);
	if (group) {
		gid = group->gr_gid;
		grant = 1;
	}

	if (mkdir(pin_dir, 0700) && errno != EEXIST)
		fail("creating %s: %s", pin_dir, strerror(errno));
	close(open_pin_dir());
	pin_path(config_path, sizeof(config_path), "xdp_limits");
	fresh = access(config_path, F_OK) != 0;
	/* Pins from before 7.1 lack these maps, which the load below creates empty. */
	fresh_synproxy = !pin_exists("xdp_synproxy_config");
	fresh_quic = !pin_exists("xdp_quic_config");
	fresh_guard = !pin_exists("xdp_source_guard");
	fresh_stages = !pin_exists("xdp_stage_config");

	LIBBPF_OPTS(bpf_object_open_opts, open_opts, .pin_root_path = pin_dir);
	object = bpf_object__open_file(object_path, &open_opts);
	if (!object)
		fail("opening %s: %s", object_path, strerror(errno));
	ingress = bpf_object__find_program_by_name(object, "tc_synproxy_ingress");
	egress = bpf_object__find_program_by_name(object, "tc_synproxy_egress");
	if (!ingress || !egress)
		fail("the TC programs are missing from %s", object_path);
	if (!legacy_tc) {
		bpf_program__set_expected_attach_type(ingress, BPF_TCX_INGRESS);
		bpf_program__set_expected_attach_type(egress, BPF_TCX_EGRESS);
	}
	size_maps(object, divisor, divisor_chosen);

	if (bpf_object__load(object))
		fail("loading %s failed: see the libbpf output above. If it reports an incompatible "
		     "pinned map, the map definitions changed: run `rm -rf %s` and attach again, "
		     "which discards live bans and loaded CIDR sets",
		     object_path, pin_dir);

	fresh = fresh || limits_unseeded();
	if (fresh || preset_list) {
		seed_presets(preset_list);
	} else {
		int fd = open_map("xdp_presets_config");

		/* Pins made before manual blocks existed have this cell off. */
		seed_manual_block(fd);
		close(fd);
	}
	seed_local_networks(trust_local, argv + optind, argc - optind);
	if (fresh || fresh_synproxy)
		seed_synproxy();
	if (fresh || fresh_quic)
		seed_quic();
	if (fresh || fresh_guard)
		seed_guard();
	if (fresh || fresh_stages)
		seed_stages();
	if (fresh)
		seed_filters();
	refresh_local_addresses();
	seed_synproxy_key();

	program = bpf_object__find_program_by_name(object, "xdp_filter");
	if (!program)
		fail("program xdp_filter not found in %s", object_path);

	for (int i = optind; i < argc; i++) {
		const char *tc;

		if (attach_interface(program, argv[i])) {
			failed = 1;
			continue;
		}
		attached = 1;
		tc = attach_tc(ingress, egress, argv[i], legacy_tc);
		if (tc)
			printf("%s: tc %s\n", argv[i], tc);
		else
			tc_ready = 0;
	}
	if (pin_exists("xdp_fw_config"))
		refresh_firewall_kernel(tc_ready && !failed);
	tc_ready = tc_ready && !failed && kernel_completes_cookies();
	refresh_synproxy_kernel(tc_ready);
	printf("synproxy: %s\n", tc_ready ? "cookies" :
	       "budget_only (needs " REQSK_KFUNC ", tcp_syncookies and the TC programs)");

	if (attached)
		pin_program(program);
	bpf_object__close(object);
	if (!failed)
		remove_retired_pins();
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
			detach_tc(argv[i]);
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
	char (*names)[NAME_MAX + 1] = NULL;
	size_t count = 0;

	if (!dir)
		fail("opening %s: %s", pin_dir, strerror(errno));
	/* Unlinking while reading the directory can skip entries, so the names are collected first. */
	while ((entry = readdir(dir))) {
		const char *pin = entry->d_name;

		if (!is_program_pin(pin))
			continue;
		names = realloc(names, (count + 1) * sizeof(*names));
		if (!names)
			fail("out of memory");
		snprintf(names[count++], sizeof(names[0]), "%s", pin);
	}
	closedir(dir);

	for (size_t i = 0; i < count; i++) {
		const char *pin = names[i];

		if (!strncmp(pin, DITCHDDOS_LINK_PREFIX, strlen(DITCHDDOS_LINK_PREFIX)))
			detach_tc(pin + strlen(DITCHDDOS_LINK_PREFIX));
		pin_path(path, sizeof(path), pin);
		if (unlink(path) && errno != ENOENT) {
			fprintf(stderr, "ditchddos-xdp: removing %s: %s\n", path, strerror(errno));
			failed = 1;
		}
	}
	free(names);
	pin_path(path, sizeof(path), DITCHDDOS_PROGRAM_PIN);
	unlink(path);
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
			char tc_name[IF_NAMESIZE + 16];

			printf("attached: %s (%s)\n", ifname, report_mode(ifname, (int)info.xdp.ifindex));
			tc_pin_name(tc_name, sizeof(tc_name), TC_INGRESS_PREFIX, ifname);
			printf("tc: %s %s\n", ifname,
			       pin_exists(tc_name)                     ? "tcx" :
			       clsact_attached((int)info.xdp.ifindex) ? "clsact" :
									"none");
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
		printf("preset %-13s %s\n", presets[i].name,
		       enabled == PRESET_OBSERVE ? "observe" : enabled ? "on" : "off");
	}
	for (size_t i = 0; i < ARRAY_SIZE(observable); i++) {
		__u32 id = observable[i].id, state = 0;

		bpf_map_lookup_elem(fd, &id, &state);
		if (state == PRESET_OBSERVE)
			printf("preset %-13s observe\n", observable[i].name);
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

static void print_guard(void)
{
	struct xdp_source_guard current;
	__u32 zero = 0;
	int fd = open_map("xdp_source_guard");

	if (bpf_map_lookup_elem(fd, &zero, &current))
		fail("reading the source guard: %s", strerror(errno));
	close(fd);
	for (size_t i = 0; i < ARRAY_SIZE(guard_fields); i++)
		printf("guard %-14s %llu\n", guard_fields[i].name,
		       (unsigned long long)*(__u64 *)((char *)&current + guard_fields[i].offset));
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

static __u64 percpu_total(int fd, __u32 slot, __u64 *values, int cpus)
{
	__u64 total = 0;

	if (!bpf_map_lookup_elem(fd, &slot, values))
		for (int cpu = 0; cpu < cpus; cpu++)
			total += values[cpu];
	return total;
}

static void print_ports(int fd, const char *label)
{
	printf("%s", label);
	for (__u32 port = 1; port < PORT_SLOTS; port++) {
		__u8 listed = 0;

		if (!bpf_map_lookup_elem(fd, &port, &listed) && listed)
			printf(" %u", port);
	}
	putchar('\n');
}

static unsigned long count_validated(int fd)
{
	struct bucket_key key, next;
	__u64 now = monotonic_ns(), expires;
	unsigned long live = 0;
	void *cursor = NULL;

	while (!bpf_map_get_next_key(fd, cursor, &next)) {
		key = next;
		cursor = &key;
		if (!bpf_map_lookup_elem(fd, &key, &expires) && expires > now)
			live++;
	}
	return live;
}

static void print_synproxy(void)
{
	struct xdp_synproxy_config config;
	int fd = try_open_map("xdp_synproxy_config"), cpus = libbpf_num_possible_cpus();
	unsigned long live;
	__u64 *values;

	if (fd < 0) {
		puts("synproxy: not in the loaded object");
		return;
	}
	read_synproxy(fd, &config);
	close(fd);
	printf("synproxy mode %s, %s, %s\n",
	       config.mode < ARRAY_SIZE(synproxy_modes) ? synproxy_modes[config.mode] : "unknown",
	       config.active ? "active" : "idle", config.handshake_ready ? "cookies" : "budget_only");
	printf("synproxy budget %llu pps, burst %llu\n", (unsigned long long)config.synack_max_pps,
	       (unsigned long long)config.synack_burst);
	printf("synproxy validated_ttl %llus\n", (unsigned long long)config.validated_ttl_secs);
	printf("synproxy validated_syn %llu pps, burst %llu\n",
	       (unsigned long long)(config.validated_syn_pps ?: SYNPROXY_VALIDATED_SYN_PPS),
	       (unsigned long long)(config.validated_syn_burst ?: SYNPROXY_VALIDATED_SYN_BURST));
	fd = open_map("xdp_synproxy_ports");
	print_ports(fd, "synproxy ports");
	close(fd);
	fd = open_map("xdp_syn_validated");
	live = count_validated(fd);
	close(fd);
	fd = open_map_if_pinned("xdp_syn_validated_v4");
	if (fd >= 0) {
		live += count_validated(fd);
		close(fd);
	}
	printf("synproxy validated %lu\n", live);

	if (cpus <= 0)
		fail("cannot count CPUs");
	values = calloc((size_t)cpus, sizeof(*values));
	if (!values)
		fail("out of memory");
	fd = open_map("xdp_synproxy_stats");
	for (size_t i = 0; i < ARRAY_SIZE(synproxy_stat_names); i++)
		printf("synproxy %-15s %llu\n", synproxy_stat_names[i].name,
		       (unsigned long long)percpu_total(fd, synproxy_stat_names[i].slot, values, cpus));
	close(fd);
	free(values);
}

static void read_quic(int fd, struct xdp_quic_config *config)
{
	__u32 zero = 0;

	if (bpf_map_lookup_elem(fd, &zero, config))
		fail("reading the QUIC configuration: %s", strerror(errno));
}

static void print_quic(void)
{
	struct xdp_quic_config config;
	struct siphash_key keys[2] = { 0 };
	int fd = try_open_map("xdp_quic_config");

	if (fd < 0) {
		puts("quic: not in the loaded object");
		return;
	}
	read_quic(fd, &config);
	close(fd);
	fd = open_map("xdp_quic_keys");
	for (__u32 slot = 0; slot < 2; slot++)
		bpf_map_lookup_elem(fd, &slot, &keys[slot]);
	close(fd);

	printf("quic %s, ports", config.enabled ? "on" : "off");
	for (int i = 0; i < QUIC_PORTS; i++)
		if (config.ports[i])
			printf(" %u", config.ports[i]);
	printf("\nquic initial %llu pps, burst %llu\n", (unsigned long long)config.initial_pps,
	       (unsigned long long)config.initial_burst);
	printf("quic unknown_version %llu pps, burst %llu\n",
	       (unsigned long long)config.unknown_version_pps,
	       (unsigned long long)config.unknown_version_burst);
	printf("quic cid %llu pps, burst %llu\n",
	       (unsigned long long)(config.cid_pps ?: QUIC_CID_PPS),
	       (unsigned long long)(config.cid_burst ?: QUIC_CID_BURST));
	printf("quic keys %s\n", keys[0].k0 || keys[0].k1 || keys[1].k0 || keys[1].k1 ?
					  "set, tags checked" :
					  "none, tags not checked");
}

/* What one online CPU gets of a per-CPU table: a spoofed flood evicts within that many sources. */
static void print_lru_share(void)
{
	struct bpf_map_info info = {};
	__u32 length = sizeof(info);
	int fd = try_open_map("xdp_bucket_rate"), possible = libbpf_num_possible_cpus();

	if (fd < 0)
		return;
	if (!bpf_map_get_info_by_fd(fd, &info, &length) && possible > 0)
		printf("per-CPU tables %u sources per CPU (%ld online, %d possible)\n",
		       info.max_entries / (__u32)possible, sysconf(_SC_NPROCESSORS_ONLN), possible);
	close(fd);
}

static void print_cidr_hint(void)
{
	struct cidr_hint_state state;
	__u32 zero = 0;
	int fd = try_open_map("xdp_cidr_hint_state");

	if (fd < 0)
		return;
	if (bpf_map_lookup_elem(fd, &zero, &state))
		fail("reading the CIDR hint: %s", strerror(errno));
	close(fd);
	printf("cidr hint %s\n", state.valid_until_ns > monotonic_ns() ?
					 "in use" :
					 "idle, every source is looked up in the trie (L7 keeps it in use)");
}

static void print_firewall(void);
static void print_stages(void);

static int cmd_status(void)
{
	print_links();
	print_presets();
	print_limits();
	print_guard();
	print_cidr_hint();
	print_lru_share();
	print_stats();
	print_synproxy();
	print_quic();
	print_firewall();
	print_stages();
	return 0;
}

static unsigned long long parse_count(const char *text)
{
	char *end;
	unsigned long long value;

	errno = 0;
	value = strtoull(text, &end, 10);
	if (errno || end == text || *end || *text == '-')
		fail("invalid value: %s", text);
	return value;
}

static unsigned long parse_port(const char *text)
{
	unsigned long long port = parse_count(text);

	if (!port || port > 65535)
		fail("invalid port: %s", text);
	return (unsigned long)port;
}

/* A zero burst under a non-zero rate passes one packet and drops every later one. */
static void parse_rate(int argc, char **argv, __u64 *rate, __u64 *burst)
{
	*rate = parse_count(argv[0]);
	if (*rate > LIMIT_MAX_PPS)
		fail("the rate must be at most %llu", LIMIT_MAX_PPS);
	*burst = argc > 1 ? parse_count(argv[1]) : *rate * 2;
	if (*rate && *burst < *rate)
		fail("the burst must be at least the rate");
	if (*burst > LIMIT_MAX_BURST)
		fail("the burst must be at most %llu", LIMIT_MAX_BURST);
}

/* These caps cannot be switched off: a zero in the map stands for the built-in default. */
static void parse_cap(int argc, char **argv, __u64 *rate, __u64 *burst)
{
	parse_rate(argc, argv, rate, burst);
	if (!*rate)
		fail("the rate must be at least 1");
}

static int cmd_synproxy(int argc, char **argv)
{
	struct xdp_synproxy_config config;
	int fd;

	if (argc < 2)
		usage();
	if (!strcmp(argv[1], "status") && argc == 2) {
		print_synproxy();
		return 0;
	}
	if (!strcmp(argv[1], "port")) {
		if (argc != 4 || (strcmp(argv[2], "add") && strcmp(argv[2], "del")))
			usage();
		fd = open_map("xdp_synproxy_ports");
		set_port(fd, parse_port(argv[3]), !strcmp(argv[2], "add"));
		close(fd);
		return 0;
	}

	fd = open_map("xdp_synproxy_config");
	read_synproxy(fd, &config);
	if (!strcmp(argv[1], "budget") && (argc == 3 || argc == 4)) {
		parse_rate(argc - 2, argv + 2, &config.synack_max_pps, &config.synack_burst);
	} else if (!strcmp(argv[1], "validated") && (argc == 3 || argc == 4)) {
		parse_cap(argc - 2, argv + 2, &config.validated_syn_pps, &config.validated_syn_burst);
	} else if (argc != 2) {
		usage();
	} else if (!strcmp(argv[1], "on")) {
		config.mode = SYNPROXY_ON;
		config.active = 1;
	} else if (!strcmp(argv[1], "off")) {
		config.mode = SYNPROXY_OFF;
		if (config.active)
			config.ack_until_ns = monotonic_ns() + SYNPROXY_ACK_GRACE_NS;
		config.active = 0;
	} else if (!strcmp(argv[1], "auto")) {
		config.mode = SYNPROXY_AUTO;
	} else {
		usage();
	}
	write_synproxy(fd, &config);
	close(fd);
	/* Attach may have run before the network came up, and the proxy leaves other addresses alone. */
	if ((!strcmp(argv[1], "on") || !strcmp(argv[1], "auto")) && pin_exists("xdp_local_addrs"))
		refresh_local_addresses();
	if (config.mode == SYNPROXY_AUTO)
		puts("auto: ditchddos switches the proxy on and off; without it the state stays as is");
	if (config.active && !config.handshake_ready)
		puts("budget_only: this kernel or attach cannot complete cookie handshakes");
	return 0;
}

static int cmd_quic(int argc, char **argv)
{
	struct xdp_quic_config config;
	int fd;

	if (argc < 2)
		usage();
	if (!strcmp(argv[1], "status") && argc == 2) {
		print_quic();
		return 0;
	}
	fd = open_map("xdp_quic_config");
	read_quic(fd, &config);
	if (!strcmp(argv[1], "on") && argc == 2) {
		config.enabled = 1;
	} else if (!strcmp(argv[1], "off") && argc == 2) {
		config.enabled = 0;
	} else if (!strcmp(argv[1], "ports") && argc >= 3 && argc - 2 <= QUIC_PORTS) {
		memset(config.ports, 0, sizeof(config.ports));
		for (int i = 2; i < argc; i++)
			config.ports[i - 2] = (__u16)parse_port(argv[i]);
	} else if (!strcmp(argv[1], "initial") && (argc == 3 || argc == 4)) {
		parse_rate(argc - 2, argv + 2, &config.initial_pps, &config.initial_burst);
	} else if (!strcmp(argv[1], "unknown") && (argc == 3 || argc == 4)) {
		parse_rate(argc - 2, argv + 2, &config.unknown_version_pps,
			   &config.unknown_version_burst);
	} else if (!strcmp(argv[1], "cid") && (argc == 3 || argc == 4)) {
		parse_cap(argc - 2, argv + 2, &config.cid_pps, &config.cid_burst);
	} else {
		usage();
	}
	if (bpf_map_update_elem(fd, &(__u32){ 0 }, &config, BPF_ANY))
		fail("writing the QUIC configuration: %s", strerror(errno));
	close(fd);
	return 0;
}

#define FIREWALL_ROLLBACK_DIR "/run/ditchddos-xdp"
#define FIREWALL_ROLLBACK FIREWALL_ROLLBACK_DIR "/firewall-rollback"
#define FIREWALL_CONFIRM_SECS 120

static unsigned int firewall_confirm_secs(void)
{
	const char *text = getenv("DITCHDDOS_FIREWALL_CONFIRM_SECS");
	unsigned long seconds = text ? strtoul(text, NULL, 10) : 0;

	return seconds && seconds <= 3600 ? (unsigned int)seconds : FIREWALL_CONFIRM_SECS;
}

static const char *const firewall_modes[] = { "no_block", "allow_selected", "deny_selected" };
static const char *const firewall_icmp[] = { "allow", "limit", "deny" };

static void ephemeral_range(__u16 *low, __u16 *high)
{
	FILE *file = fopen("/proc/sys/net/ipv4/ip_local_port_range", "r");
	unsigned int first = 32768, last = 60999;

	if (file) {
		if (fscanf(file, "%u %u", &first, &last) != 2 || !first || first > last ||
		    last > 65535) {
			first = 32768;
			last = 60999;
		}
		fclose(file);
	}
	*low = (__u16)first;
	*high = (__u16)last;
}

static void read_firewall(int fd, struct xdp_fw_config *config)
{
	if (bpf_map_lookup_elem(fd, &(__u32){ 0 }, config))
		fail("reading the firewall: %s", strerror(errno));
}

static void write_firewall(int fd, const struct xdp_fw_config *config)
{
	if (bpf_map_update_elem(fd, &(__u32){ 0 }, config, BPF_ANY))
		fail("writing the firewall: %s", strerror(errno));
}

/* What attach knows and L7 does not: whether TC egress records flows, and the ephemeral range. */
static void refresh_firewall_kernel(int flows_ready)
{
	struct xdp_fw_config config;
	int fd = open_map("xdp_fw_config");

	read_firewall(fd, &config);
	config.flows_ready = (__u32)flows_ready;
	ephemeral_range(&config.ephemeral_low, &config.ephemeral_high);
	if (!config.flow_ttl_secs)
		config.flow_ttl_secs = 300;
	write_firewall(fd, &config);
	close(fd);
}

/* A listener on the port in /proc/net/tcp or tcp6, state 0A. */
static int tcp_listening(unsigned long port)
{
	static const char *const tables[] = { "/proc/net/tcp", "/proc/net/tcp6" };
	char line[512];

	for (size_t i = 0; i < ARRAY_SIZE(tables); i++) {
		FILE *file = fopen(tables[i], "r");

		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			char local[64];
			unsigned int state;
			char *colon;

			if (sscanf(line, " %*s %63s %*s %x", local, &state) != 2 || state != 0x0a)
				continue;
			colon = strrchr(local, ':');
			if (colon && strtoul(colon + 1, NULL, 16) == port) {
				fclose(file);
				return 1;
			}
		}
		fclose(file);
	}
	return 0;
}

static void parse_port_range(const char *text, unsigned long *first, unsigned long *last)
{
	char copy[32];
	char *dash;

	if (strlen(text) >= sizeof(copy))
		fail("invalid port range: %s", text);
	strcpy(copy, text);
	dash = strchr(copy, '-');
	if (dash)
		*dash = '\0';
	*first = parse_port(copy);
	*last = dash ? parse_port(dash + 1) : *first;
	if (*last < *first)
		fail("invalid port range: %s", text);
}

static __u32 firewall_proto_bits(const char *proto)
{
	if (!strcmp(proto, "tcp"))
		return FW_PORT_TCP;
	if (!strcmp(proto, "udp"))
		return FW_PORT_UDP;
	if (!strcmp(proto, "tcp_udp"))
		return FW_PORT_TCP | FW_PORT_UDP;
	fail("unknown protocol %s (tcp, udp or tcp_udp)", proto);
	return 0;
}

static void firewall_source_key(struct fw_src_key *key, const struct network *network, __u8 kind,
				__u16 port)
{
	memset(key, 0, sizeof(*key));
	key->kind = kind;
	key->port = port;
	if (network->family == AF_INET) {
		key->addr[10] = key->addr[11] = 0xff;
		memcpy(&key->addr[12], network->addr, 4);
		key->prefixlen = FW_SRC_KEY_FIXED_BITS + 96 + network->prefixlen;
	} else {
		memcpy(key->addr, network->addr, 16);
		key->prefixlen = FW_SRC_KEY_FIXED_BITS + network->prefixlen;
	}
}

static void format_source_key(const struct fw_src_key *key, char *text, size_t size)
{
	static const __u8 mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
	char address[INET6_ADDRSTRLEN];
	__u32 bits = key->prefixlen - FW_SRC_KEY_FIXED_BITS;

	if (bits >= 96 && !memcmp(key->addr, mapped, sizeof(mapped))) {
		format_address(AF_INET, &key->addr[12], address, sizeof(address));
		snprintf(text, size, "%s/%u", address, bits - 96);
	} else {
		format_address(AF_INET6, key->addr, address, sizeof(address));
		snprintf(text, size, "%s/%u", address, bits);
	}
}

/*
 * The state before a stricter change, restored by a timer unless `firewall confirm` comes first.
 * The first line holds the token of the timer that may restore it, so a later change re-arms it.
 */
static void save_rollback(unsigned long long token)
{
	struct xdp_fw_config config;
	struct fw_src_key key, next;
	FILE *old = fopen(FIREWALL_ROLLBACK, "r"), *file;
	char path[] = FIREWALL_ROLLBACK ".XXXXXX", line[256];
	int config_fd, ports_fd, rules_fd, temp;
	void *previous = NULL;

	if (mkdir(FIREWALL_ROLLBACK_DIR, 0700) && errno != EEXIST)
		fail("creating %s: %s", FIREWALL_ROLLBACK_DIR, strerror(errno));
	temp = mkstemp(path);
	if (temp < 0 || !(file = fdopen(temp, "w")))
		fail("writing %s: %s", path, strerror(errno));
	fprintf(file, "token %llu\n", token);
	if (old) {
		if (fgets(line, sizeof(line), old))
			while (fgets(line, sizeof(line), old))
				fputs(line, file);
		fclose(old);
	} else {
		config_fd = open_map("xdp_fw_config");
		ports_fd = open_map("xdp_fw_ports");
		rules_fd = open_map("xdp_fw_src_rules");
		read_firewall(config_fd, &config);
		fprintf(file, "config %u %u %u %u\n", config.mode, config.state, config.icmp,
			config.ssh_port);
		for (__u32 port = 0; port < PORT_SLOTS; port++) {
			__u32 cell = 0;

			if (!bpf_map_lookup_elem(ports_fd, &port, &cell) && (cell & 0xff))
				fprintf(file, "port %u %u\n", port, cell & 0xff);
		}
		while (!bpf_map_get_next_key(rules_fd, previous, &next)) {
			key = next;
			previous = &key;
			if (key.kind != IPPROTO_TCP && key.kind != IPPROTO_UDP &&
			    key.kind != FW_SRC_ADMIN)
				continue;
			fprintf(file, "rule %u %u %u", key.prefixlen, key.kind, key.port);
			for (int i = 0; i < 16; i++)
				fprintf(file, " %u", key.addr[i]);
			fputc('\n', file);
		}
		close(config_fd);
		close(ports_fd);
		close(rules_fd);
	}
	if (fclose(file) || rename(path, FIREWALL_ROLLBACK))
		fail("writing %s: %s", FIREWALL_ROLLBACK, strerror(errno));
}

static void delete_firewall_rules(int rules_fd)
{
	struct fw_src_key key, next;
	void *previous = NULL;

	while (!bpf_map_get_next_key(rules_fd, previous, &next)) {
		key = next;
		if ((key.kind == IPPROTO_TCP || key.kind == IPPROTO_UDP || key.kind == FW_SRC_ADMIN) &&
		    !bpf_map_delete_elem(rules_fd, &key)) {
			previous = NULL;
			continue;
		}
		previous = &key;
	}
}

/* Restores the saved state if `token` still owns it. Returns whether it did. */
static int restore_rollback(unsigned long long token)
{
	FILE *file = fopen(FIREWALL_ROLLBACK, "r");
	unsigned long long owner;
	char line[256];
	int config_fd, ports_fd, rules_fd;
	struct xdp_fw_config config;

	if (!file)
		return 0;
	if (!fgets(line, sizeof(line), file) || sscanf(line, "token %llu", &owner) != 1 ||
	    owner != token) {
		fclose(file);
		return 0;
	}
	config_fd = open_map("xdp_fw_config");
	ports_fd = open_map("xdp_fw_ports");
	rules_fd = open_map("xdp_fw_src_rules");
	read_firewall(config_fd, &config);
	for (__u32 port = 0; port < PORT_SLOTS; port++) {
		__u32 cell;

		if (!bpf_map_lookup_elem(ports_fd, &port, &cell) && (cell & 0xff)) {
			cell &= ~0xffU;
			bpf_map_update_elem(ports_fd, &port, &cell, BPF_ANY);
		}
	}
	delete_firewall_rules(rules_fd);
	while (fgets(line, sizeof(line), file)) {
		unsigned int a, b, c, d, addr[16];
		struct fw_src_key key = { 0 };
		__u8 one = 1;

		if (sscanf(line, "config %u %u %u %u", &a, &b, &c, &d) == 4) {
			config.mode = a;
			config.state = b;
			config.icmp = c;
			config.ssh_port = (__u16)d;
		} else if (sscanf(line, "port %u %u", &a, &b) == 2 && a < PORT_SLOTS) {
			__u32 cell = 0;

			bpf_map_lookup_elem(ports_fd, &a, &cell);
			cell = (cell & ~0xffU) | (b & 0xff);
			bpf_map_update_elem(ports_fd, &a, &cell, BPF_ANY);
		} else if (sscanf(line,
				  "rule %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u %u",
				  &a, &b, &c, &addr[0], &addr[1], &addr[2], &addr[3], &addr[4],
				  &addr[5], &addr[6], &addr[7], &addr[8], &addr[9], &addr[10],
				  &addr[11], &addr[12], &addr[13], &addr[14], &addr[15]) == 19) {
			key.prefixlen = a;
			key.kind = (__u8)b;
			key.port = (__u16)c;
			for (int i = 0; i < 16; i++)
				key.addr[i] = (__u8)addr[i];
			bpf_map_update_elem(rules_fd, &key, &one, BPF_ANY);
		}
	}
	write_firewall(config_fd, &config);
	fclose(file);
	unlink(FIREWALL_ROLLBACK);
	close(config_fd);
	close(ports_fd);
	close(rules_fd);
	return 1;
}

static unsigned long long rollback_token;
static int rollback_started;

/* A change that failed half way is undone at exit, as a timer would undo it. */
static void undo_unarmed_rollback(void)
{
	if (rollback_token && !rollback_started)
		restore_rollback(rollback_token);
}

static void prepare_rollback(void)
{
	if (getrandom(&rollback_token, sizeof(rollback_token), 0) != sizeof(rollback_token))
		rollback_token = (unsigned long long)time(NULL) ^ (unsigned long long)getpid();
	save_rollback(rollback_token);
	atexit(undo_unarmed_rollback);
}

/* Detached, so that the shell that made the change may go away, which is the case it guards. */
static void start_rollback(unsigned int seconds)
{
	pid_t child;

	rollback_started = 1;
	child = fork();
	if (child < 0)
		fail("starting the rollback timer: %s", strerror(errno));
	if (child) {
		printf("firewall: confirm within %u s with `ditchddos-xdp firewall confirm`, or the "
		       "previous rules come back\n",
		       seconds);
		return;
	}
	setsid();
	if (fork())
		_exit(0);
	for (int fd = 0; fd < 3; fd++) {
		int null = open("/dev/null", O_RDWR);

		if (null >= 0 && null != fd) {
			dup2(null, fd);
			close(null);
		}
	}
	sleep(seconds);
	_exit(restore_rollback(rollback_token) ? 0 : 1);
}

static void print_firewall(void)
{
	struct xdp_fw_config config;
	struct stat st;
	int fd = open_map_if_pinned("xdp_fw_config");

	if (fd < 0) {
		puts("firewall: unavailable (pins from an older ditchddos-l3; attach again)");
		return;
	}
	read_firewall(fd, &config);
	close(fd);
	printf("firewall: %s, %s", firewall_modes[config.mode < 3 ? config.mode : 0],
	       config.mode == FW_MODE_NO_BLOCK ? "nothing filtered" :
	       config.state == FW_STATE_ENFORCED ? "enforced" :
	       "pending (no SSH port configured)");
	if (config.ssh_port)
		printf(", ssh port %u", config.ssh_port);
	printf(", icmp %s, replies by %s\n", firewall_icmp[config.icmp < 3 ? config.icmp : 0],
	       config.flows_ready ? "recorded flows" : "the ephemeral range");
	if (!stat(FIREWALL_ROLLBACK, &st))
		printf("firewall: a change waits for `ditchddos-xdp firewall confirm`\n");
}

static const char *service_name(__u32 kind);

static void list_firewall(void)
{
	struct fw_src_key key, next;
	void *previous = NULL;
	int ports_fd = open_map("xdp_fw_ports"), rules_fd = open_map("xdp_fw_src_rules");
	char source[INET6_ADDRSTRLEN + 24];

	print_firewall();
	for (__u32 port = 0; port < PORT_SLOTS; port++) {
		__u32 cell = 0;

		if (bpf_map_lookup_elem(ports_fd, &port, &cell) || !cell)
			continue;
		printf("port %u:%s%s%s%s%s%s", port, cell & FW_PORT_TCP ? " tcp" : "",
		       cell & FW_PORT_UDP ? " udp" : "", cell & FW_PORT_TCP_SCOPED ? " tcp-scoped" : "",
		       cell & FW_PORT_UDP_SCOPED ? " udp-scoped" : "",
		       cell & FW_PORT_TCP_ALWAYS ? " tcp-always" : "",
		       cell & FW_PORT_UDP_ALWAYS ? " udp-always" : "");
		if ((cell >> FW_PORT_TCP_KIND_SHIFT) & 0xff)
			printf(" tcp-service %s", service_name((cell >> FW_PORT_TCP_KIND_SHIFT) & 0xff));
		if ((cell >> FW_PORT_UDP_KIND_SHIFT) & 0xff)
			printf(" udp-service %s", service_name((cell >> FW_PORT_UDP_KIND_SHIFT) & 0xff));
		putchar('\n');
	}
	while (!bpf_map_get_next_key(rules_fd, previous, &next)) {
		key = next;
		previous = &key;
		format_source_key(&key, source, sizeof(source));
		if (key.kind == FW_SRC_ADMIN)
			printf("admin %s\n", source);
		else if (key.kind == IPPROTO_TCP || key.kind == IPPROTO_UDP)
			printf("rule %s %u from %s\n", key.kind == IPPROTO_TCP ? "tcp" : "udp",
			       key.port, source);
		else
			printf("service source kind %u port %u from %s\n", key.kind, key.port, source);
	}
	close(ports_fd);
	close(rules_fd);
}

static void firewall_rule(const char *proto, const char *ports, const char *source, int add)
{
	unsigned long first, last;
	__u32 bits = firewall_proto_bits(proto);
	int ports_fd = open_map("xdp_fw_ports"), rules_fd = -1;
	struct network network;
	__u8 one = 1;

	parse_port_range(ports, &first, &last);
	if (source) {
		if (parse_network(source, &network))
			fail("not a network: %s", source);
		if (last - first >= 1024)
			fail("a rule with sources covers at most 1024 ports");
		rules_fd = open_map("xdp_fw_src_rules");
		bits = (bits & FW_PORT_TCP ? FW_PORT_TCP_SCOPED : 0) |
		       (bits & FW_PORT_UDP ? FW_PORT_UDP_SCOPED : 0);
	}
	for (unsigned long port = first; port <= last; port++) {
		__u32 key = (__u32)port, cell = 0;

		bpf_map_lookup_elem(ports_fd, &key, &cell);
		cell = add ? cell | bits : cell & ~bits;
		if (source) {
			struct fw_src_key rule;

			for (int udp = 0; udp < 2; udp++) {
				__u32 scoped = udp ? FW_PORT_UDP_SCOPED : FW_PORT_TCP_SCOPED;

				if (!(bits & scoped))
					continue;
				firewall_source_key(&rule, &network, udp ? IPPROTO_UDP : IPPROTO_TCP,
						    (__u16)port);
				if (add && bpf_map_update_elem(rules_fd, &rule, &one, BPF_ANY))
					fail("adding the rule: %s", strerror(errno));
				if (!add)
					bpf_map_delete_elem(rules_fd, &rule);
			}
			/* Another source may still hold the port. */
			if (!add)
				cell |= bits;
		}
		if (bpf_map_update_elem(ports_fd, &key, &cell, BPF_ANY))
			fail("writing port %lu: %s", port, strerror(errno));
	}
	close(ports_fd);
	if (rules_fd >= 0)
		close(rules_fd);
}

static int cmd_firewall(int argc, char **argv)
{
	struct xdp_fw_config config, before;
	int fd, force = 0;

	if (argc < 2)
		usage();
	if (!strcmp(argv[1], "status") && argc == 2) {
		print_firewall();
		return 0;
	}
	if (!strcmp(argv[1], "list") && argc == 2) {
		list_firewall();
		return 0;
	}
	if (!strcmp(argv[1], "confirm") && argc == 2) {
		if (unlink(FIREWALL_ROLLBACK) && errno != ENOENT)
			fail("removing %s: %s", FIREWALL_ROLLBACK, strerror(errno));
		puts("firewall: confirmed");
		return 0;
	}
	if (argc > 2 && !strcmp(argv[argc - 1], "-f")) {
		force = 1;
		argc--;
	}

	fd = open_map("xdp_fw_config");
	read_firewall(fd, &before);
	config = before;
	if (before.state == FW_STATE_ENFORCED || !strcmp(argv[1], "ssh"))
		prepare_rollback();

	if (!strcmp(argv[1], "mode") && argc == 3) {
		unsigned int mode;

		for (mode = 0; mode < ARRAY_SIZE(firewall_modes); mode++)
			if (!strcmp(argv[2], firewall_modes[mode]))
				break;
		if (mode == ARRAY_SIZE(firewall_modes))
			usage();
		config.mode = mode;
	} else if (!strcmp(argv[1], "ssh") && argc == 3) {
		unsigned long port = parse_port(argv[2]);
		int ports_fd = open_map("xdp_fw_ports");
		__u32 key, cell = 0;

		if (!tcp_listening(port) && !force)
			fail("nothing listens on TCP port %lu; add -f to set it anyway", port);
		if (config.ssh_port && config.ssh_port != port) {
			key = config.ssh_port;
			bpf_map_lookup_elem(ports_fd, &key, &cell);
			cell &= ~(__u32)FW_PORT_TCP_ALWAYS;
			bpf_map_update_elem(ports_fd, &key, &cell, BPF_ANY);
		}
		key = (__u32)port;
		cell = 0;
		bpf_map_lookup_elem(ports_fd, &key, &cell);
		cell |= FW_PORT_TCP_ALWAYS;
		if (bpf_map_update_elem(ports_fd, &key, &cell, BPF_ANY))
			fail("writing port %lu: %s", port, strerror(errno));
		close(ports_fd);
		config.ssh_port = (__u16)port;
		config.state = FW_STATE_ENFORCED;
	} else if (!strcmp(argv[1], "icmp") && argc == 3) {
		unsigned int mode;

		for (mode = 0; mode < ARRAY_SIZE(firewall_icmp); mode++)
			if (!strcmp(argv[2], firewall_icmp[mode]))
				break;
		if (mode == ARRAY_SIZE(firewall_icmp))
			usage();
		config.icmp = mode;
	} else if ((!strcmp(argv[1], "allow") || !strcmp(argv[1], "deny")) &&
		   (argc == 4 || argc == 5)) {
		__u32 wanted = !strcmp(argv[1], "allow") ? FW_MODE_ALLOW_SELECTED :
							    FW_MODE_DENY_SELECTED;

		if (config.mode != FW_MODE_NO_BLOCK && config.mode != wanted)
			fail("the firewall is in %s; switch the mode first", firewall_modes[config.mode]);
		if (wanted == FW_MODE_DENY_SELECTED && config.ssh_port && strcmp(argv[2], "udp")) {
			unsigned long first, last;

			parse_port_range(argv[3], &first, &last);
			if (config.ssh_port >= first && config.ssh_port <= last)
				fail("the SSH port %u cannot be closed", config.ssh_port);
		}
		firewall_rule(argv[2], argv[3], argc == 5 ? argv[4] : NULL, 1);
		config.mode = wanted;
	} else if (!strcmp(argv[1], "del") && (argc == 4 || argc == 5)) {
		firewall_rule(argv[2], argv[3], argc == 5 ? argv[4] : NULL, 0);
	} else if (!strcmp(argv[1], "admin") && argc == 4 &&
		   (!strcmp(argv[2], "add") || !strcmp(argv[2], "del"))) {
		struct network network;
		struct fw_src_key key;
		int rules_fd = open_map("xdp_fw_src_rules");
		__u8 one = 1;

		if (parse_network(argv[3], &network))
			fail("not a network: %s", argv[3]);
		firewall_source_key(&key, &network, FW_SRC_ADMIN, 0);
		if (!strcmp(argv[2], "add") ? bpf_map_update_elem(rules_fd, &key, &one, BPF_ANY) :
					      bpf_map_delete_elem(rules_fd, &key))
			fail("writing the admin list: %s", strerror(errno));
		close(rules_fd);
	} else {
		usage();
	}
	if (!config.ssh_port)
		config.state = FW_STATE_PENDING;
	write_firewall(fd, &config);
	close(fd);
	if (rollback_token) {
		if (config.state == FW_STATE_ENFORCED && config.mode != FW_MODE_NO_BLOCK)
			start_rollback(firewall_confirm_secs());
		else {
			rollback_started = 1;
			unlink(FIREWALL_ROLLBACK);
		}
	}
	print_firewall();
	return 0;
}

#include "ditchddos_xdp_stages.h"

struct capture_session {
	FILE *out;
	long long offset_ns; /* realtime minus monotonic */
	unsigned long long packets;
};

static long long clock_ns(clockid_t clock)
{
	struct timespec now;

	clock_gettime(clock, &now);
	return (long long)now.tv_sec * 1000000000LL + now.tv_nsec;
}

/* Classic pcap with nanosecond timestamps, which tcpdump and Wireshark both read. */
static int write_record(void *ctx, void *data, size_t size)
{
	struct capture_session *session = ctx;
	const struct capture_record *record = data;
	unsigned long long wall;
	__u32 header[4];

	if (size < sizeof(*record))
		return 0;
	wall = (unsigned long long)((long long)record->ts_ns + session->offset_ns);
	header[0] = (__u32)(wall / 1000000000ULL);
	header[1] = (__u32)(wall % 1000000000ULL);
	header[2] = record->caplen > CAPTURE_BYTES ? CAPTURE_BYTES : record->caplen;
	header[3] = record->len;
	if (fwrite(header, sizeof(header), 1, session->out) != 1 ||
	    fwrite(record->data, header[2], 1, session->out) != 1)
		return -1;
	session->packets++;
	return 0;
}

static __u32 capture_preset(const char *name)
{
	for (size_t i = 0; i < ARRAY_SIZE(stat_names); i++) {
		const char *stat = stat_names[i].name;

		if (!strncmp(stat, "drop_", 5))
			stat += 5;
		if (!strcmp(stat, name))
			return stat_names[i].slot;
	}
	fail("unknown drop counter: %s", name);
	return 0;
}

static int cmd_capture(int argc, char **argv)
{
	struct xdp_capture_config config = { .enabled = 1, .which = CAPTURE_DROPPED,
					     .sample_one_in = 1, .max_pps = 2000 };
	struct capture_session session = { 0 };
	const struct { __u32 magic; __u16 major, minor; __s32 zone; __u32 sigfigs, snaplen, link; }
		header = { 0xa1b23c4d, 2, 4, 0, 0, CAPTURE_BYTES, 1 };
	const char *path = NULL;
	unsigned long long seconds = 10;
	struct ring_buffer *ring;
	long long deadline;
	int opt, config_fd, ring_fd;

	optind = 1;
	while ((opt = getopt(argc, argv, "s:w:d:P:p:r:n:m:")) != -1) {
		if (opt == 's')
			seconds = parse_count(optarg);
		else if (opt == 'w')
			path = optarg;
		else if (opt == 'd')
			config.which = !strcmp(optarg, "pass") ? CAPTURE_PASSED :
				       !strcmp(optarg, "both") ? CAPTURE_DROPPED | CAPTURE_PASSED :
				       !strcmp(optarg, "drop") ? CAPTURE_DROPPED :
								 (fail("-d takes drop, pass or both"), 0);
		else if (opt == 'P')
			config.preset = capture_preset(optarg);
		else if (opt == 'p')
			config.port = (__u16)parse_port(optarg);
		else if (opt == 'r')
			config.proto = !strcmp(optarg, "tcp") ? IPPROTO_TCP :
				       !strcmp(optarg, "udp") ? IPPROTO_UDP :
				       !strcmp(optarg, "icmp") ? IPPROTO_ICMP :
								 (__u8)parse_count(optarg);
		else if (opt == 'n')
			config.sample_one_in = (__u32)parse_count(optarg);
		else if (opt == 'm')
			config.max_pps = parse_count(optarg);
		else
			usage();
	}
	if (!path || !seconds || seconds > 3600 || !config.sample_one_in || !config.max_pps)
		usage();

	config_fd = open_map("xdp_capture_config");
	ring_fd = open_map("xdp_capture");
	session.out = !strcmp(path, "-") ? stdout : fopen(path, "wb");
	if (!session.out)
		fail("opening %s: %s", path, strerror(errno));
	if (fwrite(&header, sizeof(header), 1, session.out) != 1)
		fail("writing %s: %s", path, strerror(errno));
	ring = ring_buffer__new(ring_fd, write_record, &session, NULL);
	if (!ring)
		fail("reading the capture ring: %s", strerror(errno));
	ring_buffer__consume(ring);
	session.packets = 0;

	session.offset_ns = clock_ns(CLOCK_REALTIME) - clock_ns(CLOCK_MONOTONIC);
	config.until_ns = (__u64)clock_ns(CLOCK_MONOTONIC) + seconds * 1000000000ULL;
	if (bpf_map_update_elem(config_fd, &(__u32){ 0 }, &config, BPF_ANY))
		fail("starting the capture: %s", strerror(errno));
	deadline = clock_ns(CLOCK_MONOTONIC) + (long long)seconds * 1000000000LL;
	while (clock_ns(CLOCK_MONOTONIC) < deadline) {
		if (ring_buffer__poll(ring, 100) < 0 && errno != EINTR)
			break;
	}
	memset(&config, 0, sizeof(config));
	bpf_map_update_elem(config_fd, &(__u32){ 0 }, &config, BPF_ANY);
	ring_buffer__consume(ring);
	ring_buffer__free(ring);
	if (session.out != stdout && fclose(session.out))
		fail("writing %s: %s", path, strerror(errno));
	fprintf(stderr, "captured %llu packets\n", session.packets);
	close(config_fd);
	close(ring_fd);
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
		if (limit->max && value > limit->max)
			fail("%s must be at most %llu", limit->name, limit->max);
		*(__u64 *)((char *)&current + limit->offset) = value;
	}
	/* A new ban prefix changes which keys are single addresses; L7 walks the bans again. */
	current.v6_prefix_bans_only = 0;
	if (bpf_map_update_elem(fd, &zero, &current, BPF_ANY))
		fail("writing limits: %s", strerror(errno));
	close(fd);
	return 0;
}

static int cmd_guard(int argc, char **argv)
{
	struct xdp_source_guard current;
	__u32 zero = 0;
	int fd;

	if (argc == 1) {
		print_guard();
		return 0;
	}
	if (argc % 2 == 0)
		usage();

	fd = open_map("xdp_source_guard");
	if (bpf_map_lookup_elem(fd, &zero, &current))
		fail("reading the source guard: %s", strerror(errno));
	for (int i = 1; i < argc; i += 2) {
		const struct guard_field *field = NULL;
		unsigned long long value = parse_count(argv[i + 1]);

		for (size_t j = 0; j < ARRAY_SIZE(guard_fields); j++)
			if (!strcmp(guard_fields[j].name, argv[i]))
				field = &guard_fields[j];
		if (!field)
			fail("unknown guard field: %s", argv[i]);
		if (value > field->max)
			fail("%s must be at most %llu", field->name, field->max);
		*(__u64 *)((char *)&current + field->offset) = value;
	}
	if (current.pps && current.pps_burst < current.pps)
		fail("pps_burst must be at least pps");
	if (bpf_map_update_elem(fd, &zero, &current, BPF_ANY))
		fail("writing the source guard: %s", strerror(errno));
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

	if (argc != 3)
		usage();
	preset = find_preset(argv[1]);
	for (size_t i = 0; !preset && i < ARRAY_SIZE(observable); i++)
		if (!strcmp(observable[i].name, argv[1]))
			preset = &observable[i];
	if (!preset)
		fail("unknown preset: %s", argv[1]);

	enabled = parse_state(argv[2]);
	if (!enabled && preset->id >= PRESET_FIREWALL)
		fail("%s is switched off by its own command; here it takes on or observe", preset->name);
	/* Lists of bans drop in either state: a ban is a decision that was made already. */
	if (enabled == PRESET_OBSERVE && preset->id < PRESET_GEOBLOCK)
		fail("%s is a ban list, which cannot only observe", preset->name);
	if (enabled == PRESET_OBSERVE && !pin_exists("xdp_observed"))
		fail("the attached filter is older and would drop; attach again first");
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

static int open_autobans(int family)
{
	return open_map_if_pinned(family == AF_INET ? "xdp_autoban_v4" : "xdp_autoban_v6");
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

/* The filter skips single-address IPv6 bans while this flag says there are none. */
static void clear_prefix_bans_only(void)
{
	struct xdp_limits current;
	__u32 zero = 0;
	int fd = open_map("xdp_limits");

	if (!bpf_map_lookup_elem(fd, &zero, &current) && current.v6_prefix_bans_only) {
		current.v6_prefix_bans_only = 0;
		if (bpf_map_update_elem(fd, &zero, &current, BPF_ANY))
			fail("writing limits: %s", strerror(errno));
	}
	close(fd);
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
	/* After the write: a walk by L7 that sets the flag again then sees this ban. */
	if (address.family == AF_INET6)
		clear_prefix_bans_only();
	return 0;
}

/* Removes the ban stored for exactly this network, or for one address when it is one. */
static int remove_ban(const struct network *network, int fd)
{
	int whole = network->prefixlen == (network->family == AF_INET ? 32 : 128);
	char text[INET6_ADDRSTRLEN + 4];
	struct ban_entry ban;

	if (fd < 0)
		return 0;
	if (!whole && (bpf_map_lookup_elem(fd, network->addr, &ban) ||
		       !(ban.flags & BAN_FLAG_PREFIX) || ban.prefixlen != network->prefixlen))
		return 0;
	if (!bpf_map_delete_elem(fd, network->addr))
		return 1;
	if (errno != ENOENT) {
		format_network(network, text, sizeof(text));
		fail("unbanning %s: %s", text, strerror(errno));
	}
	return 0;
}

static int cmd_unban(int argc, char **argv)
{
	struct network target;
	struct xdp_limits limits;
	char text[INET6_ADDRSTRLEN + 4];
	__u32 zero = 0;
	int bans, autobans, limits_fd, removed;

	if (argc != 2)
		usage();
	if (parse_network(argv[1], &target) || (target.family == AF_INET && target.prefixlen != 32))
		fail("not an IP address or a banned IPv6 network: %s", argv[1]);
	bans = open_banlist(target.family);
	autobans = open_autobans(target.family);
	removed = remove_ban(&target, bans);
	removed |= remove_ban(&target, autobans);
	/* The filter bans the network of an IPv6 source, which keeps every address of it out. */
	if (target.family == AF_INET6 && target.prefixlen == 128) {
		limits_fd = open_map("xdp_limits");
		if (!bpf_map_lookup_elem(limits_fd, &zero, &limits) && limits.v6_ban_prefix &&
		    limits.v6_ban_prefix < 128) {
			target.prefixlen = (__u32)limits.v6_ban_prefix;
			mask_addr(target.addr, target.prefixlen);
			if (remove_ban(&target, bans) | remove_ban(&target, autobans)) {
				format_network(&target, text, sizeof(text));
				printf("unbanned its network %s\n", text);
				removed = 1;
			}
		}
		close(limits_fd);
	}
	close(bans);
	if (autobans >= 0)
		close(autobans);
	if (!removed) {
		fprintf(stderr, "%s is not banned\n", argv[1]);
		return 1;
	}
	return 0;
}

static int ban_is_live(const struct ban_entry *ban, __u64 now)
{
	return !ban->expires_at_ns || ban->expires_at_ns > now;
}

static const char *stat_name_of(__u32 slot)
{
	for (size_t i = 0; i < ARRAY_SIZE(stat_names); i++)
		if (stat_names[i].slot == slot)
			return stat_names[i].name;
	return "unknown";
}

static void list_map(int fd, int family)
{
	__u8 key[16] = { 0 }, next[16] = { 0 };
	void *cursor = NULL;
	__u64 now = monotonic_ns();

	while (!bpf_map_get_next_key(fd, cursor, next)) {
		struct ban_entry ban;
		char text[INET6_ADDRSTRLEN + 4];

		memcpy(key, next, sizeof(key));
		cursor = key;
		if (bpf_map_lookup_elem(fd, key, &ban) || !ban_is_live(&ban, now))
			continue;
		format_address(family, key, text, sizeof(text));
		if (ban.flags & BAN_FLAG_PREFIX)
			snprintf(text + strlen(text), sizeof(text) - strlen(text), "/%u", ban.prefixlen);
		if (ban.expires_at_ns)
			printf("%-40s %-10s %10llus %12llu dropped%s%s\n", text,
			       ban_preset_name(ban.preset_id),
			       (unsigned long long)((ban.expires_at_ns - now) / NSEC_PER_SEC),
			       (unsigned long long)ban.dropped_packets,
			       ban.flags & BAN_FLAG_AUTO ? " auto:" : "",
			       ban.flags & BAN_FLAG_AUTO ? stat_name_of(ban.cause) : "");
		else
			printf("%-40s %-10s  permanent %12llu dropped\n", text,
			       ban_preset_name(ban.preset_id),
			       (unsigned long long)ban.dropped_packets);
	}
}

static void list_family(int family)
{
	int fd = open_banlist(family);

	list_map(fd, family);
	close(fd);
	fd = open_autobans(family);
	if (fd >= 0) {
		list_map(fd, family);
		close(fd);
	}
}

static int cmd_bans(void)
{
	list_family(AF_INET);
	list_family(AF_INET6);
	return 0;
}

static unsigned long flush_map(int fd, __u8 preset_id)
{
	__u8 key[16] = { 0 }, next[16] = { 0 };
	unsigned long removed = 0;
	int have_key;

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
	return removed;
}

static unsigned long flush_family(int family, __u8 preset_id)
{
	int fd = open_banlist(family);
	unsigned long removed = flush_map(fd, preset_id);

	close(fd);
	fd = open_autobans(family);
	if (fd >= 0) {
		removed += flush_map(fd, preset_id);
		close(fd);
	}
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
	else if (!strcmp(kind, "trust"))
		rule.action = CIDR_ACTION_TRUST;
	else if (!strcmp(kind, "geoblock"))
		rule.preset_id = PRESET_GEOBLOCK;
	else if (!strcmp(kind, "malicious"))
		rule.preset_id = PRESET_MALICIOUS;
	else if (!strcmp(kind, "asn"))
		rule.preset_id = PRESET_ASN;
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
	if (id == CIDR_SET_LOCAL || id == CIDR_SET_LOCAL_LISTS)
		fail("invalid set id: %s (it marks the local address space that attach trusts)", text);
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
	char *line = NULL;
	size_t capacity = 0;
	unsigned long loaded = 0, invalid = 0;
	int full = 0;

	if (!file)
		fail("opening %s: %s", path, strerror(errno));
	while (getline(&line, &capacity, file) != -1) {
		char *entry = trim_line(line);
		struct network network;

		if (!*entry)
			continue;
		if (parse_network(entry, &network) || !network.prefixlen) {
			invalid++;
			continue;
		}
		if (cidr_update(fd_v4, fd_v6, &network, rule, BPF_ANY)) {
			if (errno != ENOSPC)
				fail("loading %s: %s", entry, strerror(errno));
			full = 1;
			break;
		}
		loaded++;
	}
	free(line);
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
	fd_v4 = open_cidr("xdp_cidr_v4");
	fd_v6 = open_cidr("xdp_cidr_v6");

	if (!strcmp(argv[1], "add") && (argc == 4 || argc == 5)) {
		if (parse_network(argv[3], &network))
			fail("not a prefix: %s", argv[3]);
		if (!network.prefixlen)
			fail("%s is every address; add its two halves (/1) if that is what you want",
			     argv[3]);
		rule = cidr_rule_for(argv[2], argc == 5 ? parse_set_id(argv[4]) : 0);
		if (cidr_update(fd_v4, fd_v6, &network, &rule, BPF_ANY))
			fail("adding %s: %s", argv[3], strerror(errno));
	} else if (!strcmp(argv[1], "del") && argc == 3) {
		if (parse_network(argv[2], &network))
			fail("not a prefix: %s", argv[2]);
		if (cidr_update(fd_v4, fd_v6, &network, NULL, BPF_ANY))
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

	if (argc > 1 && (!strcmp(argv[1], "--help") || !strcmp(argv[1], "-h")))
		return cmd_help(1, argv);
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
	if (!strcmp(command, "help"))
		return cmd_help(argc, argv);
	current_command = command;

	if (!strcmp(command, "attach"))
		return cmd_attach(argc, argv);
	if (!strcmp(command, "detach"))
		return cmd_detach(argc, argv);
	if (!strcmp(command, "status"))
		return cmd_status();
	if (!strcmp(command, "limit"))
		return cmd_limit(argc, argv);
	if (!strcmp(command, "guard"))
		return cmd_guard(argc, argv);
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
	if (!strcmp(command, "synproxy"))
		return cmd_synproxy(argc, argv);
	if (!strcmp(command, "quic"))
		return cmd_quic(argc, argv);
	if (!strcmp(command, "firewall"))
		return cmd_firewall(argc, argv);
	if (!strcmp(command, "target"))
		return cmd_target(argc, argv);
	if (!strcmp(command, "service"))
		return cmd_service(argc, argv);
	if (!strcmp(command, "tcpstate"))
		return cmd_tcpstate(argc, argv);
	if (!strcmp(command, "signature"))
		return cmd_signature(argc, argv);
	if (!strcmp(command, "capture"))
		return cmd_capture(argc, argv);
	usage();
	return 2;
}
