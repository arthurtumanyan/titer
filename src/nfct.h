/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The netlink messages of handed-over connections (src/handover.c), written and read without a library: connection
 * tracking entries (ctnetlink), the packets of nftables' queue statement and their verdicts (nfnetlink_queue), and the
 * packets themselves. Nothing here does I/O or keeps state. Numbers in the structures are in host order, addresses in
 * network order. Linux only.
 */
#ifndef TITER_NFCT_H
#define TITER_NFCT_H

#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* NLMSG_OK with a signed length: a length NLMSG_NEXT took below zero (NLMSG_ALIGN past the last message) ends the walk
 * instead of reading as a huge unsigned value */
#define NL_OK(h, len) ((len) >= (int)sizeof(struct nlmsghdr) && NLMSG_OK((h), (unsigned)(len)))

/* the attribute of type t among the attributes at p (len bytes), or NULL */
static inline const struct nlattr *nla_find(const void *p, int len, unsigned short t)
{
    const struct nlattr *a = p;
    while (len >= (int)sizeof *a && a->nla_len >= sizeof *a && a->nla_len <= len) {
        if ((a->nla_type & NLA_TYPE_MASK) == t)
            return a;
        int step = NLA_ALIGN(a->nla_len);
        len -= step;
        a = (const struct nlattr *)((const char *)a + step);
    }
    return NULL;
}
#define NLA_DATA(a) ((const void *)((const char *)(a) + NLA_HDRLEN))
#define NLA_LEN(a) ((int)(a)->nla_len - NLA_HDRLEN)

/* The connection tracking labels of table inet titer (ct label; nftables bit numbers). ASKED makes the kernel give the
 * entry room for labels before titer sees it; PLAIN stands for RELEASED on a UDP flow that is not QUIC; ENDED and the one behind it say that the client and the server have closed
 * their side (set by nftables, with a flowtable); the others are titer's answers. */
enum { CTL_PLAIN = 121, CTL_ENDED = 122, CTL_ASKED = 124, CTL_INLINE = 125, CTL_RELEASED = 126, CTL_REFUSED = 127 };
typedef struct { unsigned long w[128 / (8 * sizeof(unsigned long))]; } ct_labels;     /* as the kernel holds them */
static inline bool ct_label_test(const ct_labels *l, unsigned bit)
{
    const unsigned per = 8 * sizeof l->w[0];
    return l->w[bit / per] >> bit % per & 1;
}

/* The original direction of a connection. */
typedef struct {
    uint8_t  family, proto;     /* AF_INET or AF_INET6; IPPROTO_TCP... */
    uint16_t sport, dport;
    uint8_t  src[16], dst[16];  /* AF_INET: the first 4 bytes, the rest 0 */
} ct_tuple;

typedef struct {
    ct_tuple  t;
    uint32_t  id;               /* tells two connections of one tuple apart */
    uint32_t  status;           /* IPS_* bits; 0 when the message has none */
    uint8_t   tcp_state;        /* TCP_CONNTRACK_*; 0 when the message has none */
    bool      counted;          /* bytes holds the counters */
    uint64_t  bytes[2];         /* original, reply direction */
    ct_labels labels;           /* all 0 when the message has none */
} ct_info;

/* The entry in the attributes at p (a ctnetlink message's after its nfgenmsg, or a queued packet's NFQA_CT); false
 * without a tuple of ports and an id. */
bool nfct_read(const void *p, int len, uint8_t family, ct_info *out);

/* The table of the flowtable in the attributes at p (an nftables message's after its nfgenmsg), "?" when it cannot be
 * read; NULL for table inet titer. */
const char *nft_foreign_flowtable(const void *p, int len, uint8_t family);

/* A queued packet (NFQNL_MSG_PACKET). */
typedef struct {
    uint16_t       queue;
    uint32_t       id;          /* names the packet in its verdict */
    uint32_t       in, out;     /* interface indexes; 0: none at that hook */
    const uint8_t *data;        /* the IP packet, cut at the queue's copy range */
    size_t         len;
    size_t         full;        /* its whole length */
    bool           has_ct;
    ct_info        ct;
} nfq_packet;
bool nfq_read(const struct nlmsghdr *h, nfq_packet *out);

/* The TCP segment in an IP packet of which len bytes are at p. */
typedef struct {
    uint32_t       seq, ack;
    uint8_t        flags;       /* FIN 1, SYN 2, RST 4, PSH 8, ACK 16, URG 32 */
    bool           fastopen;    /* a Fast Open option */
    size_t         dlen;        /* bytes of data the packet carries */
    const uint8_t *data;        /* NULL unless all of them are at p */
} tcp_seg;
enum { TH_FIN_ = 1, TH_SYN_ = 2, TH_RST_ = 4, TH_PSH_ = 8, TH_ACK_ = 16, TH_URG_ = 32 };
/* full: the packet's length on the wire side (the IP total length may be smaller, never larger). False: not TCP, a
 * fragment, or malformed. */
bool tcp_read(const uint8_t *p, size_t len, size_t full, tcp_seg *out);

/* The data of the UDP datagram in an IP packet (*dlen bytes); NULL: not UDP, a fragment, malformed, or not all of it is
 * at p. */
const uint8_t *udp_read(const uint8_t *p, size_t len, size_t full, size_t *dlen);

/* Messages, each appended at b + *at (cap bytes in all); false when it does not fit (nothing appended). */
/* binds the queue: whole packets up to range bytes, the connection's entry with each, segments the network card or the
 * kernel joined given joined or not (datagrams cannot be told apart then); at most maxlen packets waiting for their verdict */
bool nfq_put_bind(uint8_t *b, size_t cap, size_t *at, uint16_t queue, uint32_t range, uint32_t maxlen,
                  bool joined);
/* NF_ACCEPT, NF_DROP or NF_REPEAT for one packet; label >= 0: that label is set on its connection too */
bool nfq_put_verdict(uint8_t *b, size_t cap, size_t *at, uint16_t queue, uint32_t id, uint32_t verdict, int label);
/* every entry (NLM_F_DUMP), one entry, one deletion; seq comes back in the answers */
bool nfct_put_dump(uint8_t *b, size_t cap, size_t *at, uint32_t seq);
/* every flowtable of every table (NLM_F_DUMP) */
bool nft_put_flowtables(uint8_t *b, size_t cap, size_t *at, uint32_t seq);
bool nfct_put_get(uint8_t *b, size_t cap, size_t *at, const ct_tuple *t, uint32_t seq);
bool nfct_put_delete(uint8_t *b, size_t cap, size_t *at, const ct_tuple *t, uint32_t id);

#endif
