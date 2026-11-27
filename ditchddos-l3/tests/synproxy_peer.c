/* Test peer for the SYN proxy in tests/vm-guest.sh: a server that reports what each handshake
 * negotiated, and raw senders for spoofed SYNs and forged ACKs. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/types.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <linux/if_ether.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static void die(const char *what)
{
	perror(what);
	exit(1);
}

static __attribute__((noreturn)) void serve(int port)
{
	struct sockaddr_in6 address = { .sin6_family = AF_INET6, .sin6_port = htons(port) };
	int fd = socket(AF_INET6, SOCK_STREAM, 0), on = 1, off = 0;

	if (fd < 0)
		die("socket");
	setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
	if (bind(fd, (struct sockaddr *)&address, sizeof(address)) || listen(fd, 128))
		die("listen");
	signal(SIGPIPE, SIG_IGN);

	for (;;) {
		struct sockaddr_in6 peer;
		socklen_t length = sizeof(peer);
		struct tcp_info info;
		socklen_t info_length = sizeof(info);
		char text[INET6_ADDRSTRLEN], request[4096];
		static const char reply[] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n"
					    "Connection: close\r\n\r\nok\n";
		int client = accept(fd, (struct sockaddr *)&peer, &length);
		ssize_t got;

		if (client < 0)
			continue;
		memset(&info, 0, sizeof(info));
		getsockopt(client, IPPROTO_TCP, TCP_INFO, &info, &info_length);
		inet_ntop(AF_INET6, &peer.sin6_addr, text, sizeof(text));
		printf("conn %s ts=%d sack=%d wscale=%d snd_wscale=%u rcv_wscale=%u\n", text,
		       !!(info.tcpi_options & TCPI_OPT_TIMESTAMPS), !!(info.tcpi_options & TCPI_OPT_SACK),
		       !!(info.tcpi_options & TCPI_OPT_WSCALE), info.tcpi_snd_wscale,
		       info.tcpi_rcv_wscale);
		fflush(stdout);
		got = read(client, request, sizeof(request));
		if (got > 0 && write(client, reply, sizeof(reply) - 1) < 0)
			perror("write");
		close(client);
	}
}

static __u16 checksum(const __u8 *data, size_t size, __u32 sum)
{
	for (size_t i = 0; i + 1 < size; i += 2) {
		__u16 word;

		memcpy(&word, data + i, 2);
		sum += word;
	}
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (__u16)~sum;
}

/* Sends COUNT segments from SOURCE, or from random addresses in 198.18.0.0/15 when it is "random". */
static int send_raw(const char *kind, const char *source, const char *dest, int port, int count)
{
	struct {
		struct iphdr ip;
		struct tcphdr tcp;
		__u8 options[4];
	} packet;
	struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port) };
	int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW), syn = !strcmp(kind, "syn");
	int random_source = !strcmp(source, "random");
	__u32 saddr = 0;

	if (fd < 0)
		die("raw socket");
	if (inet_pton(AF_INET, dest, &to.sin_addr) != 1 ||
	    (!random_source && inet_pton(AF_INET, source, &saddr) != 1)) {
		fprintf(stderr, "bad address\n");
		return 2;
	}
	srandom((unsigned)time(NULL) ^ (unsigned)getpid());

	for (int i = 0; i < count; i++) {
		__u8 summed[12 + sizeof(packet) - sizeof(struct iphdr)];
		__u16 tcp_length = htons(sizeof(packet) - sizeof(packet.ip));

		memset(&packet, 0, sizeof(packet));
		packet.ip.version = 4;
		packet.ip.ihl = 5;
		packet.ip.ttl = 64;
		packet.ip.protocol = IPPROTO_TCP;
		packet.ip.tot_len = htons(sizeof(packet));
		packet.ip.saddr = random_source ? htonl(0xc6120000u | (random() & 0x1ffff)) : saddr;
		packet.ip.daddr = to.sin_addr.s_addr;
		packet.tcp.source = htons(1024 + random() % 60000);
		packet.tcp.dest = htons(port);
		packet.tcp.seq = (__u32)random();
		packet.tcp.doff = 6;
		packet.tcp.window = htons(64240);
		if (syn) {
			packet.tcp.syn = 1;
		} else {
			packet.tcp.ack = 1;
			packet.tcp.ack_seq = (__u32)random();
		}
		packet.options[0] = 2;
		packet.options[1] = 4;
		packet.options[2] = 1460 >> 8;
		packet.options[3] = 1460 & 0xff;

		memcpy(summed, &packet.ip.saddr, 8);
		summed[8] = 0;
		summed[9] = IPPROTO_TCP;
		memcpy(summed + 10, &tcp_length, 2);
		memcpy(summed + 12, &packet.tcp, sizeof(packet) - sizeof(packet.ip));
		packet.tcp.check = checksum(summed, sizeof(summed), 0);
		if (sendto(fd, &packet, sizeof(packet), 0, (struct sockaddr *)&to, sizeof(to)) < 0 &&
		    errno != ENOBUFS)
			die("sendto");
	}
	return 0;
}

static int sniff(int count)
{
	int fd = socket(AF_PACKET, SOCK_RAW, htons(0x0003));
	unsigned char frame[2048];

	if (fd < 0)
		die("packet socket");
	for (int seen = 0; seen < count;) {
		ssize_t got = recv(fd, frame, sizeof(frame), 0);

		if (got < 34 || frame[12] != 0x08 || frame[13] != 0x00 || frame[23] != IPPROTO_TCP)
			continue;
		printf("frame %zd:", got);
		for (ssize_t i = 0; i < got; i++)
			printf("%s%02x", i % 4 ? "" : " ", frame[i]);
		putchar('\n');
		fflush(stdout);
		seen++;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 3 && !strcmp(argv[1], "sniff"))
		return sniff(atoi(argv[2]));
	if (argc == 3 && !strcmp(argv[1], "serve"))
		serve(atoi(argv[2]));
	if (argc == 6 && (!strcmp(argv[1], "syn") || !strcmp(argv[1], "ack")))
		return send_raw(argv[1], argv[2], argv[3], atoi(argv[4]), atoi(argv[5]));
	fprintf(stderr, "usage: %s serve PORT | syn|ack SOURCE|random DEST PORT COUNT\n", argv[0]);
	return 2;
}
