/*
 * The programs xdp_filter tail-calls: the filter again under a target's profile, and a second one
 * for what needs more than the first can hold. Included by ditchddos_kern.bpf.c alone.
 *
 * Where the shapes and default rates of the service filters come from is in docs/services.md.
 */

#define OOB_HEADER 0xffffffffU
/* How far ahead of its first bytes a client may send. */
#define FIRST_BYTES_WINDOW (1U << 20)
#define TS3_CLIENT_HEADER 18
#define TS3_COMMAND_OFFSET 17
#define LITENETLIB_PROPERTIES 19
#define LITENETLIB_CHANNEL_HEADER 4
#define LITENETLIB_FRAGMENT_HEADER 10
#define QUIC_INITIAL_MIN 1200
#define RDPUDP_SYN 0x1
#define RDPUDP_ACK 0x4
/* A SYN is padded to the smaller of its two MTU fields, each from 1132 to 1232. */
#define RDPUDP_SYN_MIN 1132
#define RDPUDP_SYN_MAX 1232
#define MUMBLE_MIN 5
#define MUMBLE_MAX 1024
#define STUN_HEADER 20
#define MINECRAFT_HOST_LEGACY (255 * 3)
#define MINECRAFT_HOST_MAX (1024 * 3)
#define MINECRAFT_LONG_HOST_VERSION 778
#define MINECRAFT_MAX_LENGTH (5 + 5 + 5 + MINECRAFT_HOST_MAX + 2 + 5)

static __always_inline void address_at(__u8 *out, const void *l3, int is_v4, int source,
				       const void *data_end)
{
	struct bucket_key key;

	if (!address_key(&key, l3, is_v4, source, data_end))
		__builtin_memcpy(out, key.addr, 16);
}

/*
 * The profile of the target a packet is addressed to, 0 for none. Later fragments carry no ports,
 * so only a rule for every port takes those. A packet whose IPv6 chain hides where it goes could
 * be for any rule, so it gets the first.
 */
__noinline int find_target(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *l3 = eth + 1;
	struct target_key key = { .prefixlen = 128 };
	struct target_entry *entry;
	__u32 port = 0, has_port = 0;
	__u32 hidden = 0, l3_offset = sizeof(*eth);
	__u8 proto, *l4;
	__u16 type;
	int is_v4;

	if (l3 > data_end)
		return 0;
	type = eth->h_proto;
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		struct vlan_tag *tag = l3;

		if (type != bpf_htons(ETH_P_8021Q) && type != bpf_htons(ETH_P_8021AD) &&
		    type != bpf_htons(ETH_P_QINQ1))
			break;
		if ((void *)(tag + 1) > data_end)
			return 0;
		type = tag->encapsulated_proto;
		l3 = tag + 1;
		l3_offset += sizeof(*tag);
	}
	if (type == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return 0;
		is_v4 = 1;
		proto = ip->protocol;
		l4 = l3 + (((__u32)ip->ihl * 4) & 63);
		has_port = !(ip->frag_off & bpf_htons(0x1fff));
	} else if (type == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return 0;
		is_v4 = 0;
		proto = ip->nexthdr;
		l4 = (__u8 *)(ip + 1);
		has_port = 1;
		if (v6_is_extension(proto)) {
			__u32 chain = walk_v6_chain(ctx, l3_offset, 0);

			proto = (chain >> CHAIN_PROTO_SHIFT) & 0xff;
			l4 += chain & (V6_MAX_CHAIN - 1);
			has_port = ((chain >> CHAIN_FRAGMENT_SHIFT) & 3) != FRAGMENT_LATER;
			hidden = chain & CHAIN_NO_TRANSPORT;
		}
	} else {
		return 0;
	}
	address_at(key.addr, l3, is_v4, 0, data_end);
	entry = bpf_map_lookup_elem(&xdp_targets, &key);
	if (!entry)
		return 0;
	if (hidden)
		return entry->rules[0].profile & (PROFILE_SLOTS - 1);
	if (has_port && (proto == IPPROTO_TCP || proto == IPPROTO_UDP) && (void *)(l4 + 4) <= data_end)
		port = ((__u32)l4[2] << 8) | l4[3];
	else
		has_port = 0;

#pragma clang loop unroll(full)
	for (int i = 0; i < TARGET_RULES; i++) {
		struct target_rule *rule = &entry->rules[i];

		if (!rule->profile)
			return 0;
		if (rule->proto && rule->proto != proto)
			continue;
		if (has_port ? port < rule->port_low || port > rule->port_high :
			       rule->port_low || rule->port_high != 65535)
			continue;
		return rule->profile & (PROFILE_SLOTS - 1);
	}
	return 0;
}

static __always_inline void target_count(__u32 profile, int verdict, __u64 bytes)
{
	struct xdp_target_stats *stats = bpf_map_lookup_elem(&xdp_target_stats, &profile);

	if (!stats)
		return;
	if (verdict == XDP_DROP) {
		stats->dropped_packets++;
		stats->dropped_bytes += bytes;
	} else {
		stats->passed_packets++;
		stats->passed_bytes += bytes;
	}
}

static __always_inline void service_count(__u32 kind, __u32 reason)
{
	__u32 slot = SERVICE_STAT(kind & (SERVICE_KINDS - 1), reason);
	__u64 *counter = bpf_map_lookup_elem(&xdp_service_stats, &slot);

	if (counter)
		(*counter)++;
}

static __always_inline int service_over_rate(const struct xdp_service_config *config,
					     struct proto_bucket_key *key, __u32 kind, __u64 now)
{
	struct synack_budget *budget;
	__u64 burst = config->burst;

	if (config->rate_milli) {
		if (burst > LIMIT_MAX_BURST / MILLI_TOKENS)
			burst = LIMIT_MAX_BURST / MILLI_TOKENS;
		key->kind = kind;
		if (over_limit(&xdp_bucket_proto, key, config->rate_milli, burst * MILLI_TOKENS,
			       MILLI_TOKENS, now))
			return 1;
	}
	if (!config->total_pps)
		return 0;
	budget = bpf_map_lookup_elem(&xdp_service_budget, &kind);
	return budget && !host_budget_take(budget, config->total_pps, config->total_burst, now);
}

static __always_inline int raknet_magic(const __u8 *at, const void *data_end)
{
	const __u32 *m = (const void *)at;

	if ((const void *)(m + 4) > data_end)
		return 0;
	return m[0] == bpf_htonl(0x00ffff00) && m[1] == bpf_htonl(0xfefefefe) &&
	       m[2] == bpf_htonl(0xfdfdfdfd) && m[3] == bpf_htonl(0x12345678);
}

/* Packet types moved between LiteNetLib versions, so only what holds in all of them is checked. */
static __always_inline int litenetlib_shape_ok(const __u8 *p, __u32 length, const void *data_end)
{
	__u32 property;

	if ((const void *)(p + 1) > data_end)
		return 0;
	property = p[0] & 0x1f;
	if (property >= LITENETLIB_PROPERTIES)
		return 0;
	if (p[0] & 0x80)
		return length >= LITENETLIB_FRAGMENT_HEADER;
	return (property != 1 && property != 2) || length >= LITENETLIB_CHANNEL_HEADER;
}

static __always_inline int quic_shape(const __u8 *p, __u32 length, const void *data_end)
{
	__u32 version;

	if (!(p[0] & 0x80))
		return 0;
	if (length < 7 || (const void *)(p + 5) > data_end)
		return 1;
	__builtin_memcpy(&version, p + 1, 4);
	/* Version negotiation comes from servers alone. */
	if (!version)
		return 1;
	if (!(version == bpf_htonl(1) && !(p[0] & 0x30)) &&
	    !(version == bpf_htonl(0x6b3343cf) && (p[0] & 0x30) == 0x10))
		return 0;
	return length < QUIC_INITIAL_MIN ? 1 : 2;
}

/* 1 = a shape the server would refuse, 0 = fine, 2 = fine and metered as a query or handshake. */
static __always_inline int service_shape(__u32 kind, const __u8 *p, __u32 length, const void *data_end)
{
	__u32 head;

	if (kind == SERVICE_UDP)
		return 0;
	if (kind == SERVICE_CS2 || kind == SERVICE_CSGO)
		kind = SERVICE_SOURCE;
	if (!length)
		return kind != SERVICE_SOURCE && kind != SERVICE_FIVEM;
	if (kind == SERVICE_SCPSL)
		return !litenetlib_shape_ok(p, length, data_end);
	if ((const void *)(p + 4) > data_end || length < 4)
		return kind == SERVICE_SIP || kind == SERVICE_SOURCE || kind == SERVICE_FIVEM ? 0 : 1;
	__builtin_memcpy(&head, p, 4);

	switch (kind) {
	case SERVICE_SOURCE:
		if (head != OOB_HEADER)
			return 0;
		/* A2S_INFO is its type byte and "Source Engine Query" with its NUL. */
		return (const void *)(p + 5) <= data_end && p[4] == 'T' && length < 25 ? 1 : 2;
	case SERVICE_FIVEM:
		return head == OOB_HEADER ? 2 : 0;
	case SERVICE_RAKNET:
		if (p[0] == 0x01 || p[0] == 0x02)
			return length >= 25 && raknet_magic(p + 9, data_end) ? 2 : 1;
		if (p[0] == 0x05 || p[0] == 0x07)
			return length >= 17 && raknet_magic(p + 1, data_end) ? 2 : 1;
		return !(p[0] & 0x80);
	case SERVICE_WEBRTC:
		/* RFC 7983: 0-3 is STUN, 20-63 DTLS. */
		if (p[0] <= 3) {
			if ((const void *)(p + STUN_HEADER) > data_end || length < STUN_HEADER ||
			    (p[3] & 3) || p[4] != 0x21 || p[5] != 0x12 || p[6] != 0xa4 || p[7] != 0x42)
				return 1;
			return (((__u32)p[2] << 8) | p[3]) + STUN_HEADER == length ? 2 : 1;
		}
		/* A DTLS 1.3 record starts 001; the older ones carry version 254.x. */
		if ((p[0] & 0xe0) == 0x20)
			return 0;
		return p[0] >= 20 && p[0] <= 26 && p[1] == 0xfe && length >= 13 ? 0 : 1;
	case SERVICE_TEAMSPEAK:
		if (head != bpf_htonl(0x54533349)) /* "TS3I" */
			return 0;
		if ((const void *)(p + TS3_CLIENT_HEADER) > data_end || length < TS3_CLIENT_HEADER ||
		    p[4] != 'N' || p[5] != 'I' || p[6] != 'T' || p[7] != '1' || p[8] || p[9] != 101 ||
		    p[10] || p[11] || p[12] != 0x88)
			return 1;
		/* A client sends only the even commands: get cookie, get puzzle, solve puzzle. */
		if (p[TS3_COMMAND_OFFSET] == 0)
			return length >= TS3_CLIENT_HEADER + 16 ? 2 : 1;
		if (p[TS3_COMMAND_OFFSET] == 2)
			return length >= TS3_CLIENT_HEADER + 20 ? 2 : 1;
		return p[TS3_COMMAND_OFFSET] != 4;
	case SERVICE_OPENVPN: {
		__u32 opcode = p[0] >> 3;

		/* 2 and 8 are the server's own resets: reflection, or junk. */
		if (!opcode || opcode > 13 || opcode == 2 || opcode == 8)
			return 1;
		if (opcode != 1 && opcode != 7 && opcode != 10)
			return 0;
		return length >= 14 && !(p[0] & 7) ? 2 : 1;
	}
	case SERVICE_DNS:
		/* One question, no answers. A response at a server's port is reflection. */
		if (length < DNS_HEADER || (const void *)(p + DNS_HEADER) > data_end)
			return 1;
		return (p[2] & 0xf8) || p[4] || p[5] != 1 || p[6] || p[7] ? 1 : 2;
	case SERVICE_WIREGUARD:
		if (!wireguard_shape_ok(p, length, (void *)data_end))
			return 1;
		return p[0] == 1 ? 2 : 0;
	case SERVICE_QUIC:
		return quic_shape(p, length, data_end);
	case SERVICE_RDP_UDP:
		/* Only the SYN has a fixed form: RDP-UDP 2 replaces the header after the handshake. */
		if (head != OOB_HEADER || (const void *)(p + 8) > data_end || !(p[7] & RDPUDP_SYN))
			return 0;
		return (p[7] & RDPUDP_ACK) || length < RDPUDP_SYN_MIN ||
				       length > RDPUDP_SYN_MAX ?
			       1 :
			       2;
	case SERVICE_MUMBLE:
		return length < MUMBLE_MIN || length > MUMBLE_MAX;
	case SERVICE_SIP:
		if (head == bpf_htonl(0x0d0a0d0a) || head == bpf_htonl(0x5349502f)) /* keepalive, "SIP/" */
			return 0;
		switch (bpf_ntohl(head)) {
		case 0x494e5649: /* INVI */
		case 0x41434b20: /* ACK  */
		case 0x42594520: /* BYE  */
		case 0x43414e43: /* CANC */
		case 0x52454749: /* REGI */
		case 0x4f505449: /* OPTI */
		case 0x50524143: /* PRAC */
		case 0x53554253: /* SUBS */
		case 0x4e4f5449: /* NOTI */
		case 0x5055424c: /* PUBL */
		case 0x494e464f: /* INFO */
		case 0x52454645: /* REFE */
		case 0x4d455353: /* MESS */
		case 0x55504441: /* UPDA */
			return 2;
		}
		return 1;
	}
	return 0;
}

static __always_inline int method_byte(__u8 byte)
{
	return (byte >= 'A' && byte <= 'Z') || byte == '-';
}

static __always_inline int first_data_judged(__u32 kind)
{
	return kind == SERVICE_MINECRAFT || kind == SERVICE_DNS_TCP || kind == SERVICE_TLS ||
	       kind == SERVICE_HTTP || kind == SERVICE_REDIS || kind == SERVICE_RDP;
}

/* Whether a client of the service could open with these bytes. Too few of them pass. */
__noinline int first_data(struct xdp_md *ctx, __u32 payload_offset, __u32 length, __u32 kind)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	const __u8 *p = data + (payload_offset & 2047);
	__u32 size;

	if ((const void *)(p + 6) > data_end || length < 6)
		return 1;
	switch (kind) {
	case SERVICE_DNS_TCP:
		size = ((__u32)p[0] << 8) | p[1];
		return size >= DNS_HEADER && !(p[4] & 0x80);
	case SERVICE_TLS:
		size = ((__u32)p[3] << 8) | p[4];
		return p[0] == TLS_CONTENT_HANDSHAKE && p[1] == 3 && p[2] >= 1 && p[2] <= 3 && size &&
		       size <= TLS_MAX_RECORD && p[5] == TLS_HANDSHAKE_CLIENT_HELLO;
	case SERVICE_HTTP:
		/* An empty line may come first, and so does the binary PROXY header. */
		if (p[0] == 0x0d && p[1] == 0x0a)
			return 1;
		return method_byte(p[0]) && method_byte(p[1]) && method_byte(p[2]) &&
		       (method_byte(p[3]) || p[3] == ' ');
	case SERVICE_REDIS:
		if (p[0] == '*')
			return p[1] >= '1' && p[1] <= '9';
		return (p[0] | 0x20) >= 'a' && (p[0] | 0x20) <= 'z'; /* an inline command */
	case SERVICE_RDP:
		size = ((__u32)p[2] << 8) | p[3];
		return p[0] == 3 && !p[1] && size >= 11 && (p[5] & 0xf0) == 0xe0;
	}
	return 1;
}

/* Reads one VarInt of at most five bytes at *offset past p, or returns -1. */
static __always_inline int read_varint(const __u8 *p, __u32 *offset, __u32 *value,
				       const void *data_end)
{
	__u32 at = *offset, result = 0;

#pragma clang loop unroll(full)
	for (int i = 0; i < 5; i++) {
		const __u8 *byte = p + (at & 31);
		__u8 b;

		if ((const void *)(byte + 1) > data_end)
			return -1;
		b = *byte;
		at++;
		result |= (__u32)(b & 0x7f) << (7 * i);
		if (!(b & 0x80)) {
			*offset = at;
			*value = result;
			return 0;
		}
	}
	return -1;
}

/*
 * The first packet of a Java Edition connection: length, id 0, protocol version, host, port and
 * intent. The declared length has to add up, so nothing past the fixed fields needs a walk.
 */
__noinline int minecraft_handshake(struct xdp_md *ctx, __u32 payload_offset)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	const __u8 *p = data + (payload_offset & 2047), *intent;
	__u32 offset = 0, length = 0, id = 0, version = 0, host = 0, body, limit;

	if (read_varint(p, &offset, &length, data_end) || length > MINECRAFT_MAX_LENGTH)
		return 0;
	body = offset;
	if (read_varint(p, &offset, &id, data_end) || id)
		return 0;
	if (read_varint(p, &offset, &version, data_end) ||
	    read_varint(p, &offset, &host, data_end))
		return 0;
	/* Snapshots number themselves from bit 30, and as signed values they are above every release. */
	limit = version >= MINECRAFT_LONG_HOST_VERSION ? MINECRAFT_HOST_MAX : MINECRAFT_HOST_LEGACY;
	if (host > limit || length != (offset - body) + host + 3)
		return 0;
	/* In assembly, since the compiler drops masks that the checks above make redundant. */
	asm volatile("%[offset] &= 31; %[host] &= 4095"
		     : [offset] "+r"(offset), [host] "+r"(host));
	intent = p + offset + host + 2;
	/* A long host can put the intent in the next segment. */
	if ((const void *)(intent + 1) > data_end)
		return 1;
	return *intent >= 1 && *intent <= 3;
}

static __always_inline int flow_key(struct tcp_flow_key *key, const void *l3, int is_v4,
				    const struct tcphdr *th, int inbound, const void *data_end)
{
	__builtin_memset(key, 0, sizeof(*key));
	address_at(key->remote, l3, is_v4, inbound, data_end);
	address_at(key->local, l3, is_v4, !inbound, data_end);
	key->remote_port = inbound ? th->source : th->dest;
	key->local_port = inbound ? th->dest : th->source;
	return 0;
}

/* The bytes an IP packet carries past its TCP header, from the headers and not a padded frame. */
static __always_inline __u32 tcp_payload(const void *l3, int is_v4, const struct tcphdr *th,
					 __u32 l3_offset, __u32 l4_offset, const void *data_end)
{
	__u32 total, headers = l4_offset - l3_offset + (__u32)th->doff * 4;

	if (is_v4) {
		const struct iphdr *ip = l3;

		if ((const void *)(ip + 1) > data_end)
			return 0;
		total = bpf_ntohs(ip->tot_len);
	} else {
		const struct ipv6hdr *ip = l3;

		if ((const void *)(ip + 1) > data_end)
			return 0;
		total = ip->payload_len ? (__u32)bpf_ntohs(ip->payload_len) + sizeof(*ip) : 0;
	}
	/* What the header does not say, the frame does, as in filter_v4 and filter_v6. */
	if (!total)
		total = (__u32)((long)data_end - (long)l3);
	return total > headers ? total - headers : 0;
}

/* The filters of declared services past PROTO_KINDS. */
__noinline int judge_service(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 meta)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	__u8 *l4 = data + (l4_offset & L4_OFFSET_MASK), proto = meta & 0xff;
	void *l3 = data + (l3_offset & 31);
	int is_v4 = !!(meta & FW_META_V4), shape;
	struct xdp_service_config *config;
	struct proto_bucket_key key = {};
	struct stage_scratch *scratch;
	__u64 now = bpf_ktime_get_coarse_ns();
	__u32 port, kind, *cell;

	if (!ctx || (proto != IPPROTO_TCP && proto != IPPROTO_UDP) || (void *)(l4 + 8) > data_end)
		return NOT_DROPPED;
	port = ((__u32)l4[2] << 8) | l4[3];
	cell = bpf_map_lookup_elem(&xdp_fw_ports, &port);
	if (!cell)
		return NOT_DROPPED;
	kind = (*cell >> (proto == IPPROTO_TCP ? FW_PORT_TCP_KIND_SHIFT : FW_PORT_UDP_KIND_SHIFT)) &
	       0xff;
	if (kind < PROTO_KINDS || kind >= SERVICE_KINDS)
		return NOT_DROPPED;
	config = bpf_map_lookup_elem(&xdp_service_config, &kind);
	if (!config || packet_source(key.addr, data, data_end, l3_offset, is_v4))
		return NOT_DROPPED;
	mask_rate_key(&key, is_v4);

	if (config->all_pps) {
		key.kind = kind | SERVICE_BUCKET_ALL;
		if (over_packet_limit(&xdp_bucket_proto, &key, config->all_pps, config->all_burst, now)) {
			service_count(kind, PROTO_REASON_RATE);
			return PRESET_PROTOCOL;
		}
	}

	if (proto == IPPROTO_UDP) {
		__u32 length = ((__u32)l4[4] << 8) | l4[5];

		shape = service_shape(kind, l4 + 8, length > 8 ? length - 8 : 0, data_end);
		if (shape == 1) {
			service_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		if (shape == 2 && service_over_rate(config, &key, kind, now)) {
			service_count(kind, PROTO_REASON_RATE);
			return PRESET_PROTOCOL;
		}
		return NOT_DROPPED;
	}

	{
		struct tcphdr *th = (void *)l4;
		__u32 payload, sequence, *expected, payload_offset, ahead;
		int judged;

		scratch = stage_scratch();
		if (!scratch || (void *)(th + 1) > data_end)
			return NOT_DROPPED;
		payload = tcp_payload(l3, is_v4, th, l3_offset & 31, l4_offset & L4_OFFSET_MASK, data_end);
		sequence = bpf_ntohl(th->seq);
		judged = first_data_judged(kind);
		payload_offset = (l4_offset & L4_OFFSET_MASK) + (__u32)th->doff * 4;
		if (judged)
			flow_key(&scratch->flow, l3, is_v4, th, 1, data_end);
		if (th->syn && !th->ack) {
			/* Minecraft has no Fast Open; with the others it carries the same first bytes. */
			if (judged && payload &&
			    (kind == SERVICE_MINECRAFT ||
			     !first_data(ctx, payload_offset, payload, kind))) {
				service_count(kind, PROTO_REASON_SHAPE);
				return PRESET_PROTOCOL;
			}
			if (service_over_rate(config, &key, kind, now)) {
				service_count(kind, PROTO_REASON_RATE);
				return PRESET_PROTOCOL;
			}
			if (judged && !payload) {
				sequence++;
				bpf_map_update_elem(&xdp_service_pending, &scratch->flow, &sequence,
						    BPF_ANY);
			}
			return NOT_DROPPED;
		}
		if (!judged || !payload)
			return NOT_DROPPED;
		expected = bpf_map_lookup_elem(&xdp_service_pending, &scratch->flow);
		if (!expected)
			return NOT_DROPPED;
		/*
		 * Far from the SYN, which was then forged onto a live connection. The entry stays, and a
		 * segment that reaches into the first bytes is still judged, so this opens no way past.
		 */
		ahead = sequence - *expected;
		if (ahead >= FIRST_BYTES_WINDOW && -ahead >= payload)
			return NOT_DROPPED;
		/* Out of order before the first bytes: the client sends it again behind them. */
		if (ahead ||
		    !(kind == SERVICE_MINECRAFT ? minecraft_handshake(ctx, payload_offset) :
						  first_data(ctx, payload_offset, payload, kind))) {
			service_count(kind, PROTO_REASON_SHAPE);
			return PRESET_PROTOCOL;
		}
		bpf_map_delete_elem(&xdp_service_pending, &scratch->flow);
	}
	return NOT_DROPPED;
}

/* What the listener behind a segment makes of it: 1 when a socket or a valid cookie accounts for it. */
static __always_inline int socket_expects(struct xdp_md *ctx, const void *l3, struct tcphdr *th,
					  int is_v4, const void *data_end)
{
	struct bpf_sock_tuple tuple = {};
	struct bpf_sock *skc;
	int known;

	if (is_v4) {
		const struct iphdr *ip = l3;

		if ((const void *)(ip + 1) > data_end)
			return 1;
		tuple.ipv4.saddr = ip->saddr;
		tuple.ipv4.daddr = ip->daddr;
		tuple.ipv4.sport = th->source;
		tuple.ipv4.dport = th->dest;
		skc = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
	} else {
		const struct ipv6hdr *ip = l3;

		if ((const void *)(ip + 1) > data_end)
			return 1;
		__builtin_memcpy(tuple.ipv6.saddr, &ip->saddr, 16);
		__builtin_memcpy(tuple.ipv6.daddr, &ip->daddr, 16);
		tuple.ipv6.sport = th->source;
		tuple.ipv6.dport = th->dest;
		skc = bpf_skc_lookup_tcp(ctx, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
	}
	if (!skc)
		return 0;
	known = skc->state != BPF_TCP_LISTEN;
	/* One bound for both families, which an IPv4 packet with its TCP header meets as well: the
	 * verifier forgets which family an earlier check was for. */
	if (!known && l3 + sizeof(struct ipv6hdr) <= data_end && (void *)(th + 1) <= data_end)
		known = !bpf_tcp_check_syncookie(skc, (void *)l3,
						 is_v4 ? sizeof(struct iphdr) : sizeof(struct ipv6hdr),
						 th, sizeof(*th));
	bpf_sk_release(skc);
	return known;
}

/*
 * A TCP segment other than a SYN belongs to a socket of this host, to a cookie either SYN proxy
 * just issued, or to a forwarded connection that TC egress saw the server answer. The rest passes
 * at unknown_pps, for the resets that end connections lost in a restart, and drops above it.
 */
__noinline int judge_tcp_state(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 is_v4)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct xdp_stage_config *config = stage_config();
	struct stage_scratch *scratch = stage_scratch();
	struct synack_budget *budget;
	struct xdp_fw_config *firewall;
	struct tcp_half *half;
	__u32 *mark, zero = 0;
	__u64 *seen, now = bpf_ktime_get_coarse_ns();
	struct tcphdr *th;
	void *l3;

	if (!ctx || !config || !scratch)
		return NOT_DROPPED;
	mark = (void *)(long)ctx->data_meta;
	/* synproxy_ack has just found the socket or a valid cookie. */
	if ((void *)(mark + 1) <= data && (*mark == ACK_META_ASSIGN || *mark == ACK_META_SOCKET))
		return NOT_DROPPED;
	l3 = data + (l3_offset & 31);
	th = data + (l4_offset & L4_OFFSET_MASK);
	if ((void *)(th + 1) > data_end || (th->syn && !th->ack))
		return NOT_DROPPED;
	if (socket_expects(ctx, l3, th, is_v4, data_end))
		return NOT_DROPPED;

	flow_key(&scratch->flow, l3, is_v4, th, 1, data_end);
	/* Without the TC program nothing records what this host forwards. */
	firewall = bpf_map_lookup_elem(&xdp_fw_config, &zero);
	if ((!firewall || !firewall->flows_ready) &&
	    !address_is_local((const struct bucket_key *)scratch->flow.local))
		return NOT_DROPPED;
	seen = bpf_map_lookup_elem(&xdp_tcp_flows, &scratch->flow);
	if (seen && now - *seen < (config->flow_idle_secs ?: 7200) * NSEC_PER_SEC)
		return NOT_DROPPED;
	half = bpf_map_lookup_elem(&xdp_tcp_half, &scratch->flow);
	if (half && th->ack && bpf_ntohl(th->ack_seq) == half->expected_ack) {
		bpf_map_update_elem(&xdp_tcp_flows, &scratch->flow, &now, BPF_ANY);
		bpf_map_delete_elem(&xdp_tcp_half, &scratch->flow);
		return NOT_DROPPED;
	}
	budget = bpf_map_lookup_elem(&xdp_unknown_budget, &zero);
	if (budget && host_budget_take(budget, config->unknown_pps, config->unknown_burst, now))
		return NOT_DROPPED;
	return PRESET_TCP_STATE;
}

/* A target's own source lists. */
static __always_inline int target_refuses(struct stage_scratch *scratch, const struct xdp_profile *profile,
					  const void *l3, int is_v4, const void *data_end)
{
	__u8 *listed;

	if (!(profile->flags & PROFILE_LISTS))
		return 0;
	scratch->list_key.prefixlen = TARGET_LIST_FIXED_BITS + 128;
	scratch->list_key.profile = scratch->profile;
	address_at(scratch->list_key.addr, l3, is_v4, 1, data_end);
	listed = bpf_map_lookup_elem(&xdp_target_lists, &scratch->list_key);
	if (profile->flags & PROFILE_ALLOW_ONLY)
		return !listed || *listed != TARGET_LIST_ALLOW;
	return listed && *listed == TARGET_LIST_DENY;
}

/* Fills scratch->words with the packet as signatures see it. */
__noinline int describe_packet(struct xdp_md *ctx, __u32 l3_offset, __u32 l4_offset, __u32 meta)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct stage_scratch *scratch = stage_scratch();
	__u8 *l3 = data + (l3_offset & 31), *l4 = data + (l4_offset & L4_OFFSET_MASK), *w;
	__u32 payload = 0, proto = meta & 0xff;

	if (!ctx || !scratch || (void *)(l3 + 20) > data_end)
		return -1;
	__builtin_memset(scratch->words, 0, sizeof(scratch->words));
	w = (__u8 *)scratch->words;
	w[0] = (__u8)proto;
	if (meta & FW_META_V4) {
		w[2] = l3[8];
		w[4] = l3[2];
		w[5] = l3[3];
	} else {
		__u32 total = (((__u32)l3[4] << 8) | l3[5]) + sizeof(struct ipv6hdr);

		w[2] = l3[7];
		w[4] = (__u8)(total >> 8);
		w[5] = (__u8)total;
	}
	if (proto == IPPROTO_TCP) {
		if ((void *)(l4 + sizeof(struct tcphdr)) > data_end)
			return 0;
		w[1] = l4[13];
		w[6] = l4[14];
		w[7] = l4[15];
		payload = ((__u32)l4[12] >> 4) * 4;
	} else if (proto == IPPROTO_UDP) {
		payload = 8;
	}
	if (payload) {
		if ((void *)(l4 + 4) > data_end)
			return 0;
		__builtin_memcpy(w + 8, l4, 4);
	}
	l4 += payload & 63;
	/* A short frame's padding is no payload, but it is zero and reads as the end does. */
#pragma clang loop unroll(full)
	for (int i = 0; i < 8; i++) {
		if ((void *)(l4 + i + 1) > data_end)
			break;
		w[16 + i] = l4[i];
	}
	return 0;
}

/* The drop counter of a signature that matches, after counting the match. */
__noinline int judge_signatures(__u32 profile)
{
	struct stage_scratch *scratch = stage_scratch();
	__u64 now = bpf_ktime_get_coarse_ns();

	if (!scratch)
		return NOT_DROPPED;
#pragma clang loop unroll(disable)
	for (__u32 i = 0; i < SIGNATURE_SLOTS; i++) {
		__u32 slot = i;
		struct xdp_signature *s = bpf_map_lookup_elem(&xdp_signatures, &slot);
		__u64 differs, *hits;

		if (!s || s->action == SIGNATURE_OFF)
			continue;
		if ((s->until_ns && now >= s->until_ns) || (s->profile && s->profile != profile))
			continue;
		differs = ((scratch->words[0] ^ s->value[0]) & s->mask[0]) |
			  ((scratch->words[1] ^ s->value[1]) & s->mask[1]) |
			  ((scratch->words[2] ^ s->value[2]) & s->mask[2]);
		/* An empty mask would match everything. */
		if (differs || !(s->mask[0] | s->mask[1] | s->mask[2]))
			continue;
		hits = bpf_map_lookup_elem(&xdp_signature_stats, &slot);
		if (hits)
			(*hits)++;
		if (s->action == SIGNATURE_DROP)
			return PRESET_SIGNATURE;
	}
	return NOT_DROPPED;
}

static __always_inline void sample_packet(const struct xdp_stage_config *config,
					  const struct stage_scratch *scratch, const void *l3, int is_v4,
					  const void *data_end)
{
	struct synack_budget *budget;
	struct packet_sample *sample;
	__u64 now = bpf_ktime_get_coarse_ns();
	__u32 zero = 0;

	if (now >= config->sample_until_ns ||
	    (config->sample_one_in > 1 && bpf_get_prandom_u32() % config->sample_one_in))
		return;
	budget = bpf_map_lookup_elem(&xdp_sample_budget, &zero);
	if (!budget || !host_budget_take(budget, config->sample_max_pps, config->sample_max_pps, now))
		return;
	sample = bpf_ringbuf_reserve(&xdp_samples, sizeof(*sample), 0);
	if (!sample)
		return;
	__builtin_memcpy(sample->words, scratch->words, sizeof(sample->words));
	__builtin_memset(sample->source, 0, sizeof(sample->source) + sizeof(sample->dest));
	address_at(sample->source, l3, is_v4, 1, data_end);
	address_at(sample->dest, l3, is_v4, 0, data_end);
	sample->profile = scratch->profile;
	sample->reserved = 0;
	bpf_ringbuf_submit(sample, 0);
}

static __always_inline void run_capture(struct xdp_md *ctx, int verdict)
{
	__u32 zero = 0;
	struct xdp_capture_config *capture = bpf_map_lookup_elem(&xdp_capture_config, &zero);

	if (capture && capture->enabled)
		capture_packet(ctx, verdict);
}

static __always_inline __u32 judge_stage(struct xdp_md *ctx, struct xdp_stage_config *config,
					 struct stage_scratch *scratch)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	__u32 l3_offset = scratch->l3_offset & 31, l4_offset = scratch->l4_offset & L4_OFFSET_MASK;
	__u32 meta = scratch->meta, profile_id = scratch->profile & (PROFILE_SLOTS - 1), slot;
	__u32 profile_flags = 0;
	int is_v4 = !!(meta & FW_META_V4);

	if (profile_id) {
		struct xdp_profile *profile = profile_of(profile_id);

		if (profile) {
			profile_flags = profile->flags;
			if (target_refuses(scratch, profile, data + l3_offset, is_v4, data_end)) {
				slot = settle(PRESET_TARGET, profile_id);
				if (slot != NOT_DROPPED)
					return slot;
			}
		}
	}
	/* A later fragment has no transport header to judge. */
	if (meta & FW_META_LATER)
		return NOT_DROPPED;
	if (config->flags & (STAGE_FLAG_SIGNATURES | STAGE_FLAG_SAMPLES)) {
		if (!describe_packet(ctx, l3_offset, l4_offset, meta) &&
		    (config->flags & STAGE_FLAG_SIGNATURES)) {
			slot = settle(judge_signatures(profile_id), profile_id);
			if (slot != NOT_DROPPED)
				return slot;
		}
	}
	if (config->flags & STAGE_FLAG_SERVICES) {
		slot = settle(judge_service(ctx, l3_offset, l4_offset, meta), profile_id);
		if (slot != NOT_DROPPED)
			return slot;
	}
	if ((config->flags & STAGE_FLAG_TCP_STATE) && (meta & 0xff) == IPPROTO_TCP &&
	    !(profile_flags & PROFILE_NO_TCP_STATE)) {
		slot = settle(judge_tcp_state(ctx, l3_offset, l4_offset, is_v4), profile_id);
		if (slot != NOT_DROPPED)
			return slot;
	}
	if (config->flags & STAGE_FLAG_SAMPLES) {
		data = (void *)(long)ctx->data;
		data_end = (void *)(long)ctx->data_end;
		sample_packet(config, scratch, data + l3_offset, is_v4, data_end);
	}
	return NOT_DROPPED;
}

/* The first program counted this packet as passed, on this CPU, before it called us. */
static __always_inline void take_back_pass(__u32 meta)
{
	__u32 slot = meta & FW_META_EXEMPT ? STAT_WHITELISTED : STAT_PASSED;
	__u64 *counter = bpf_map_lookup_elem(&xdp_stats, &slot);

	if (counter)
		(*counter)--;
}

SEC("xdp")
int xdp_services(struct xdp_md *ctx)
{
	struct xdp_stage_config *config = stage_config();
	struct stage_scratch *scratch = stage_scratch();
	__u32 slot;
	int verdict = XDP_PASS;

	if (!config || !scratch)
		return XDP_PASS;
	slot = judge_stage(ctx, config, scratch);
	if (slot != NOT_DROPPED) {
		take_back_pass(scratch->meta);
		count(slot);
		verdict = XDP_DROP;
	}
	if (scratch->profile)
		target_count(scratch->profile, verdict, (__u64)(ctx->data_end - ctx->data));
	run_capture(ctx, verdict);
	return verdict;
}

int xdp_filter_target(struct xdp_md *ctx);

struct {
	__uint(type, BPF_MAP_TYPE_PROG_ARRAY);
	__uint(max_entries, STAGE_SLOTS);
	__uint(key_size, sizeof(__u32));
	__uint(pinning, LIBBPF_PIN_BY_NAME);
	__array(values, int(void *));
} xdp_programs SEC(".maps") = {
	.values = {
		[STAGE_TARGET] = (void *)&xdp_filter_target,
		[STAGE_SERVICES] = (void *)&xdp_services,
	},
};

/* Runs the filter and what follows it. A stage that is not there leaves the verdict as it is. */
static __always_inline int filter_with(struct xdp_md *ctx, struct xdp_stage_config *config,
				       __u32 profile)
{
	struct stage_scratch *scratch;
	int verdict;

	if (config && (config->flags & STAGE_FLAGS_SECOND)) {
		scratch = stage_scratch();
		if (scratch) {
			scratch->parsed = 0;
			scratch->profile = profile & (PROFILE_SLOTS - 1);
		}
		verdict = filter_frame(ctx, profile);
		/* Set for packets that passed the checks, not for ones a list lets through whole. */
		if (verdict == XDP_PASS && scratch && scratch->parsed)
			bpf_tail_call(ctx, &xdp_programs, STAGE_SERVICES);
	} else {
		verdict = filter_frame(ctx, profile);
	}
	if (profile)
		target_count(profile & (PROFILE_SLOTS - 1), verdict, (__u64)(ctx->data_end - ctx->data));
	run_capture(ctx, verdict);
	return verdict;
}

SEC("xdp")
int xdp_filter_target(struct xdp_md *ctx)
{
	struct stage_scratch *scratch = stage_scratch();
	__u32 profile = scratch ? scratch->profile : 0;

	return filter_with(ctx, stage_config(), (profile & (PROFILE_SLOTS - 1)) | PROFILE_SET);
}

/*
 * How many packets the first one of a destination stands for, 0 to leave it out. A flood over more
 * addresses than the table holds, as any IPv6 network has, would push every entry out before L7
 * reads it and pay an insert per packet. Past a CPU's share of new entries a second, one packet in
 * DST_SAMPLE is therefore counted for all of them, which keeps the sum of a network right.
 */
static __always_inline __u32 destination_weight(void)
{
	__u32 zero = 0;
	__u64 now = bpf_ktime_get_coarse_ns();
	struct dst_newcomers *new = bpf_map_lookup_elem(&xdp_dst_newcomers, &zero);

	if (!new)
		return 1;
	if (now - new->since_ns >= NSEC_PER_SEC) {
		new->since_ns = now;
		new->count = 0;
	}
	if (new->count < DST_NEW_PER_SEC) {
		new->count++;
		return 1;
	}
	return bpf_get_prandom_u32() % DST_SAMPLE ? 0 : DST_SAMPLE;
}

/*
 * Before the filters, since a flood spread over a network shows in what arrives for each address,
 * whether or not it is dropped here. Global for the reason given at settle_drop.
 */
__noinline int count_destination(struct xdp_md *ctx)
{
	void *data = (void *)(long)ctx->data, *data_end = (void *)(long)ctx->data_end;
	struct ethhdr *eth = data;
	void *l3 = eth + 1;
	struct bucket_key key = {};
	struct dst_traffic *seen;
	__u32 class = DST_CLASS_OTHER, amp_port = 0;
	__u64 length = data_end - data;
	__u8 proto, *l4;
	__u16 type;
	int is_v4, fragment;

	if (l3 > data_end)
		return 0;
	type = eth->h_proto;
#pragma clang loop unroll(full)
	for (int i = 0; i < 2; i++) {
		struct vlan_tag *tag = l3;

		if (type != bpf_htons(ETH_P_8021Q) && type != bpf_htons(ETH_P_8021AD) &&
		    type != bpf_htons(ETH_P_QINQ1))
			break;
		if ((void *)(tag + 1) > data_end)
			return 0;
		type = tag->encapsulated_proto;
		l3 = tag + 1;
	}
	if (type == bpf_htons(ETH_P_IP)) {
		struct iphdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return 0;
		is_v4 = 1;
		proto = ip->protocol;
		fragment = !!(ip->frag_off & bpf_htons(0x3fff));
		l4 = l3 + (((__u32)ip->ihl * 4) & 63);
	} else if (type == bpf_htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip = l3;

		if ((void *)(ip + 1) > data_end)
			return 0;
		is_v4 = 0;
		proto = ip->nexthdr;
		fragment = proto == IPPROTO_FRAGMENT_;
		l4 = (__u8 *)(ip + 1);
	} else {
		return 0;
	}

	if (fragment) {
		class = DST_CLASS_FRAGMENT;
	} else if (proto == IPPROTO_TCP) {
		class = DST_CLASS_TCP;
		if ((void *)(l4 + 14) <= data_end && (l4[13] & 0x17) == 0x02)
			class = DST_CLASS_TCP_SYN;
	} else if (proto == IPPROTO_UDP) {
		class = DST_CLASS_UDP;
		if ((void *)(l4 + 2) <= data_end) {
			__u32 port = ((__u32)l4[0] << 8) | l4[1];
			__u8 *reflector = bpf_map_lookup_elem(&xdp_amp_ports, &port);

			if (reflector && *reflector) {
				class = DST_CLASS_UDP_AMP;
				amp_port = port;
			}
		}
	} else if (proto == (is_v4 ? IPPROTO_ICMP : IPPROTO_ICMPV6_)) {
		class = DST_CLASS_ICMP;
	}

	address_at(key.addr, l3, is_v4, 0, data_end);
	seen = bpf_map_lookup_elem(&xdp_destinations, &key);
	if (!seen) {
		struct dst_traffic first = {};
		__u64 weight = destination_weight();

		if (!weight)
			return 0;
		first.packets = weight;
		first.bytes = length * weight;
		if (class < DST_CLASSES)
			first.class_bytes[class] = length * weight;
		first.amp_port = amp_port;
		/* Where another CPU was first, this writes only the share of this one, still empty. */
		bpf_map_update_elem(&xdp_destinations, &key, &first, BPF_ANY);
		return 1;
	}
	seen->packets++;
	seen->bytes += length;
	if (class < DST_CLASSES)
		seen->class_bytes[class] += length;
	if (amp_port)
		seen->amp_port = amp_port;
	return 1;
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx)
{
	struct xdp_stage_config *config = stage_config();

	if (config && (config->flags & STAGE_FLAG_DESTINATIONS))
		count_destination(ctx);
	if (config && (config->flags & STAGE_FLAG_TARGETS)) {
		__u32 profile = find_target(ctx);
		struct stage_scratch *scratch = stage_scratch();

		if (profile && scratch) {
			scratch->profile = profile;
			bpf_tail_call(ctx, &xdp_programs, STAGE_TARGET);
		}
	}
	return filter_with(ctx, config, 0);
}

/*
 * Records what a forwarded connection's server says, which is proof that the connection exists: a
 * SYN or SYN-ACK, whose address may be forged, until the other side confirms its number, anything
 * later at once, so connections from before the filter started are learned from their next segment
 * out. A reset proves nothing.
 */
static __noinline void tcp_record(struct __sk_buff *skb)
{
	struct xdp_stage_config *config = stage_config();
	struct tcp_flow_key key;
	struct bpf_sock *sk;
	struct tc_tcp t;
	__u64 now, *seen;
	void *data_end;

	if (!config || !(config->flags & STAGE_FLAG_TCP_STATE))
		return;
	/* This host is the end of the connection. The socket of a test run is a closed one. */
	sk = skb->sk;
	if (sk && sk->state != BPF_TCP_CLOSE)
		return;
	if (!tc_parse_tcp(skb, &t) || t.th->rst)
		return;
	data_end = (void *)(long)skb->data_end;
	flow_key(&key, t.l3, t.is_v4, t.th, 0, data_end);
	now = bpf_ktime_get_coarse_ns();
	if (t.th->syn) {
		struct tcp_half half = { .at_ns = now, .expected_ack = bpf_ntohl(t.th->seq) + 1 };

		bpf_map_update_elem(&xdp_tcp_half, &key, &half, BPF_ANY);
		return;
	}
	seen = bpf_map_lookup_elem(&xdp_tcp_flows, &key);
	if (seen && now - *seen < NSEC_PER_SEC)
		return;
	bpf_map_update_elem(&xdp_tcp_flows, &key, &now, BPF_ANY);
}
