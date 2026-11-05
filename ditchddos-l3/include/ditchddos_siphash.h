/* SipHash-2-4, shared by the BPF object and the C tests. The QUIC tag must also match
 * ditchddos-l7/src/xdp/quic.rs, which the shared test vector in both test suites pins down. */
#ifndef DITCHDDOS_SIPHASH_H
#define DITCHDDOS_SIPHASH_H

#include <linux/types.h>

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

struct sip_state {
	__u64 v0, v1, v2, v3;
};

#define SIP_ROTL(x, b) (((x) << (b)) | ((x) >> (64 - (b))))

static __always_inline void sip_round(struct sip_state *s)
{
	s->v0 += s->v1;
	s->v1 = SIP_ROTL(s->v1, 13);
	s->v1 ^= s->v0;
	s->v0 = SIP_ROTL(s->v0, 32);
	s->v2 += s->v3;
	s->v3 = SIP_ROTL(s->v3, 16);
	s->v3 ^= s->v2;
	s->v0 += s->v3;
	s->v3 = SIP_ROTL(s->v3, 21);
	s->v3 ^= s->v0;
	s->v2 += s->v1;
	s->v1 = SIP_ROTL(s->v1, 17);
	s->v1 ^= s->v2;
	s->v2 = SIP_ROTL(s->v2, 32);
}

static __always_inline void sip_init(struct sip_state *s, __u64 k0, __u64 k1)
{
	s->v0 = k0 ^ 0x736f6d6570736575ULL;
	s->v1 = k1 ^ 0x646f72616e646f6dULL;
	s->v2 = k0 ^ 0x6c7967656e657261ULL;
	s->v3 = k1 ^ 0x7465646279746573ULL;
}

static __always_inline void sip_compress(struct sip_state *s, __u64 m)
{
	s->v3 ^= m;
	sip_round(s);
	sip_round(s);
	s->v0 ^= m;
}

/* `last` is the final block: the message length in the top byte over the remaining bytes. */
static __always_inline __u64 sip_finish(struct sip_state *s, __u64 last)
{
	sip_compress(s, last);
	s->v2 ^= 0xff;
	sip_round(s);
	sip_round(s);
	sip_round(s);
	sip_round(s);
	return s->v0 ^ s->v1 ^ s->v2 ^ s->v3;
}

/* The low 32 bits of SipHash over the first four bytes of a connection ID, which the CID carries
 * little-endian in its next four bytes. */
static __always_inline __u32 quic_cid_tag(__u64 k0, __u64 k1, const __u8 *cid)
{
	struct sip_state s;
	__u64 last = (4ULL << 56) | (__u64)cid[0] | ((__u64)cid[1] << 8) | ((__u64)cid[2] << 16) |
		     ((__u64)cid[3] << 24);

	sip_init(&s, k0, k1);
	return (__u32)sip_finish(&s, last);
}

#define SYN_COOKIE_WORDS 6

/* Only the program that issues a cookie checks it, so the words are hashed in host order. */
static __always_inline __u64 syn_cookie_hash(__u64 k0, __u64 k1, const __u64 *m)
{
	struct sip_state s;

	sip_init(&s, k0, k1);
	sip_compress(&s, m[0]);
	sip_compress(&s, m[1]);
	sip_compress(&s, m[2]);
	sip_compress(&s, m[3]);
	sip_compress(&s, m[4]);
	sip_compress(&s, m[5]);
	return sip_finish(&s, (__u64)(SYN_COOKIE_WORDS * 8) << 56);
}

#endif
