/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * src/nfct.c: the netlink messages byte by byte against the kernel's structures, packets and messages cut at every length
 * (each in a block of exactly its size, so that a read past it is seen under ASan), and TCP segments of both families
 * against ones built here.
 * proves: F-HANDOVER-FIRSTBYTES
 */
#include <arpa/inet.h>
#include <endian.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_queue.h>

#include "nfct.h"
#include "t.h"

/* a message built with the kernel's own layout, for the readers */
typedef struct { uint8_t b[2048]; size_t n; } bld;

static size_t attr(bld *m, uint16_t type, const void *d, size_t n)
{
    size_t at = m->n;
    struct nlattr a = { .nla_len = (uint16_t)(NLA_HDRLEN + n), .nla_type = type };
    memcpy(m->b + at, &a, sizeof a);
    if (n)
        memcpy(m->b + at + NLA_HDRLEN, d, n);
    m->n = at + NLA_ALIGN(a.nla_len);
    return at;
}

static void close_nest(bld *m, size_t at)
{
    uint16_t l = (uint16_t)(m->n - at);
    memcpy(m->b + at, &l, 2);
}

/* a connection tracking entry's attributes as ctnetlink dumps them */
static void entry(bld *m, bool v6, uint8_t proto, bool all)
{
    static const uint8_t A[16] = { 10, 1, 0, 2, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }, B[16] = { 192, 0, 2, 7, 1 };
    uint16_t sp = htons(40000), dp = htons(443);
    uint32_t id = htonl(0x12345678), st = htonl(IPS_CONFIRMED | IPS_SEEN_REPLY);
    uint64_t up = htobe64(5000000000ull), down = htobe64(7);
    uint8_t tcp = 3;
    size_t o = attr(m, CTA_TUPLE_ORIG | NLA_F_NESTED, "", 0), i = attr(m, CTA_TUPLE_IP | NLA_F_NESTED, "", 0);
    attr(m, v6 ? CTA_IP_V6_SRC : CTA_IP_V4_SRC, A, v6 ? 16 : 4);
    attr(m, v6 ? CTA_IP_V6_DST : CTA_IP_V4_DST, B, v6 ? 16 : 4);
    close_nest(m, i);
    i = attr(m, CTA_TUPLE_PROTO | NLA_F_NESTED, "", 0);
    attr(m, CTA_PROTO_NUM, &proto, 1);
    attr(m, CTA_PROTO_SRC_PORT, &sp, 2);
    attr(m, CTA_PROTO_DST_PORT, &dp, 2);
    close_nest(m, i);
    close_nest(m, o);
    attr(m, CTA_ID, &id, 4);
    if (!all)
        return;
    attr(m, CTA_STATUS, &st, 4);
    o = attr(m, CTA_PROTOINFO | NLA_F_NESTED, "", 0);
    i = attr(m, CTA_PROTOINFO_TCP | NLA_F_NESTED, "", 0);
    attr(m, CTA_PROTOINFO_TCP_STATE, &tcp, 1);
    close_nest(m, i);
    close_nest(m, o);
    o = attr(m, CTA_COUNTERS_ORIG | NLA_F_NESTED, "", 0);
    attr(m, CTA_COUNTERS_BYTES, &up, 8);
    close_nest(m, o);
    o = attr(m, CTA_COUNTERS_REPLY | NLA_F_NESTED, "", 0);
    attr(m, CTA_COUNTERS_BYTES, &down, 8);
    close_nest(m, o);
    ct_labels l = { { 0 } };
    l.w[CTL_INLINE / (8 * sizeof l.w[0])] |= 1ul << CTL_INLINE % (8 * sizeof l.w[0]);
    attr(m, CTA_LABELS, &l, sizeof l);
}

static void entries(void)
{
    for (int v6 = 0; v6 < 2; v6++) {
        bld m = { .n = 0 };
        entry(&m, v6, IPPROTO_TCP, true);
        ct_info c;
        uint8_t fam = v6 ? AF_INET6 : AF_INET;
        CHECK(nfct_read(m.b, (int)m.n, fam, &c));
        CHECK_EQ(c.t.family, fam);
        CHECK_EQ(c.t.proto, IPPROTO_TCP);
        CHECK_EQ(c.t.sport, 40000);
        CHECK_EQ(c.t.dport, 443);
        CHECK(c.t.src[0] == 10 && c.t.src[3] == 2 && c.t.src[4] == (v6 ? 5 : 0) && c.t.src[15] == (v6 ? 16 : 0));
        CHECK(c.t.dst[0] == 192 && c.t.dst[4] == (v6 ? 1 : 0));
        CHECK_EQ(c.id, 0x12345678);
        CHECK_EQ(c.status, IPS_CONFIRMED | IPS_SEEN_REPLY);
        CHECK_EQ(c.tcp_state, 3);
        CHECK(c.counted && c.bytes[0] == 5000000000ull && c.bytes[1] == 7);
        CHECK(ct_label_test(&c.labels, CTL_INLINE) && !ct_label_test(&c.labels, CTL_ASKED) &&
              !ct_label_test(&c.labels, CTL_RELEASED) && !ct_label_test(&c.labels, CTL_REFUSED));
        CHECK(!nfct_read(m.b, (int)m.n, v6 ? AF_INET : AF_INET6, &c));      /* the other family's addresses */
        CHECK(!nfct_read(m.b, (int)m.n, AF_UNSPEC, &c));
        for (size_t n = 0; n < m.n; n++) {
            uint8_t *cut = malloc(n + 1);
            memcpy(cut, m.b, n);
            nfct_read(cut, (int)n, fam, &c);
            free(cut);
        }
        m.n = 0;
        entry(&m, v6, IPPROTO_UDP, false);
        CHECK(nfct_read(m.b, (int)m.n, fam, &c) && c.t.proto == IPPROTO_UDP && !c.counted && !c.status && !c.tcp_state &&
              !ct_label_test(&c.labels, CTL_INLINE));
    }
}

static void packets(void)
{
    bld m = { .n = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct nfgenmsg)) };
    struct nfqnl_msg_packet_hdr ph = { .packet_id = htonl(77), .hw_protocol = htons(0x0800), .hook = 2 };
    uint32_t in = htonl(3), out = htonl(4), cap = htonl(9000);
    attr(&m, NFQA_PACKET_HDR, &ph, sizeof ph);
    attr(&m, NFQA_IFINDEX_INDEV, &in, 4);
    attr(&m, NFQA_IFINDEX_OUTDEV, &out, 4);
    size_t ct = attr(&m, NFQA_CT | NLA_F_NESTED, "", 0);
    entry(&m, false, IPPROTO_TCP, true);
    close_nest(&m, ct);
    size_t before = m.n;
    attr(&m, NFQA_PAYLOAD, "packet", 6);
    size_t uncut = m.n;
    attr(&m, NFQA_CAP_LEN, &cap, 4);
    struct nlmsghdr h = { .nlmsg_len = (uint32_t)m.n, .nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET };
    struct nfgenmsg g = { .nfgen_family = AF_INET, .res_id = htons(29802) };
    memcpy(m.b, &h, sizeof h);
    memcpy(m.b + NLMSG_HDRLEN, &g, sizeof g);
    nfq_packet k;
    CHECK(nfq_read((const struct nlmsghdr *)m.b, &k));
    CHECK_EQ(k.queue, 29802);
    CHECK_EQ(k.id, 77);
    CHECK(k.in == 3 && k.out == 4 && k.len == 6 && k.full == 9000 && !memcmp(k.data, "packet", 6));
    CHECK(k.has_ct && k.ct.id == 0x12345678 && k.ct.t.dport == 443);
    ((struct nlmsghdr *)m.b)->nlmsg_len = (uint32_t)uncut;
    CHECK(nfq_read((const struct nlmsghdr *)m.b, &k) && k.full == 6);
    ((struct nlmsghdr *)m.b)->nlmsg_len = (uint32_t)before;
    CHECK(nfq_read((const struct nlmsghdr *)m.b, &k) && !k.data && !k.len);
    ((struct nlmsghdr *)m.b)->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    CHECK(!nfq_read((const struct nlmsghdr *)m.b, &k));
    for (size_t n = NLMSG_HDRLEN; n <= m.n; n++) {
        uint8_t *cut = aligned_alloc(8, (n + 7) & ~(size_t)7);
        memcpy(cut, m.b, n);
        ((struct nlmsghdr *)cut)->nlmsg_len = (uint32_t)n;
        ((struct nlmsghdr *)cut)->nlmsg_type = h.nlmsg_type;
        nfq_read((const struct nlmsghdr *)cut, &k);
        free(cut);
    }
}

/* a segment of n bytes behind an IPv4 header (v6: IPv6, with ext extension headers) and TCP options opt (on bytes) */
static size_t segment(uint8_t *p, bool v6, int ext, const uint8_t *opt, size_t on, const uint8_t *d, size_t n, uint8_t fl)
{
    static const uint8_t EXT[] = { IPPROTO_HOPOPTS, IPPROTO_DSTOPTS, IPPROTO_ROUTING };
    size_t th = v6 ? 40 : 20;
    memset(p, 0, 200);
    if (v6)
        p[6] = IPPROTO_TCP;
    for (int i = 0; i < ext; i++) {
        size_t len = i % 2 ? 16 : 8;
        p[i ? th - (i % 2 ? 8 : 16) : 6] = EXT[i % 3];
        p[th] = IPPROTO_TCP;
        p[th + 1] = (uint8_t)(len / 8 - 1);
        th += len;
    }
    size_t total = th + 20 + on + n;
    if (v6) {
        p[0] = 0x60;
        p[4] = (uint8_t)((total - 40) >> 8);
        p[5] = (uint8_t)(total - 40);
    } else {
        p[0] = 0x45;
        p[2] = (uint8_t)(total >> 8);
        p[3] = (uint8_t)total;
        p[6] = 0x40;                            /* DF */
        p[9] = IPPROTO_TCP;
    }
    uint32_t seq = htonl(0xfffffff0u), ack = htonl(99);
    memcpy(p + th + 4, &seq, 4);
    memcpy(p + th + 8, &ack, 4);
    p[th + 12] = (uint8_t)((20 + on) / 4 << 4);
    p[th + 13] = fl;
    memcpy(p + th + 20, opt, on);
    memcpy(p + th + 20 + on, d, n);
    return total;
}

static void segments(void)
{
    static const uint8_t TS[] = { 1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2 }, TFO[] = { 34, 2, 1, 1 },
                         TFX[] = { 254, 4, 0xf9, 0x89 }, OTHER[] = { 254, 4, 1, 2 }, BADLEN[] = { 34, 0, 0, 0 };
    static uint8_t p[400];
    tcp_seg s;
    for (int v = 0; v < 6; v++) {               /* IPv4, IPv6 with 0 to 4 extension headers */
        size_t n = segment(p, v > 0, v ? v - 1 : 0, TS, sizeof TS, (const uint8_t *)"hello", 5, TH_ACK_ | TH_PSH_);
        CHECK(tcp_read(p, n, n, &s));
        CHECK(s.seq == 0xfffffff0u && s.ack == 99 && s.flags == (TH_ACK_ | TH_PSH_) && s.dlen == 5 && !s.fastopen);
        CHECK(s.data && !memcmp(s.data, "hello", 5));
        CHECK(tcp_read(p, n + 10, n + 10, &s) && s.dlen == 5);      /* the padding of a short frame */
        CHECK(tcp_read(p, n - 1, n, &s) && s.dlen == 5 && !s.data); /* cut at the queue's copy range */
        CHECK(!tcp_read(p, n - 1, n - 1, &s));                      /* longer than the packet is */
        for (size_t k = 0; k < n; k++) {
            uint8_t *c = malloc(k + 1);
            memcpy(c, p, k);
            tcp_read(c, k, n, &s);
            free(c);
        }
    }
    size_t n = segment(p, true, 9, TS, 0, p, 0, TH_ACK_);
    CHECK(!tcp_read(p, n, n, &s));                                  /* more extension headers than titer walks */
    n = segment(p, false, 0, TFO, 4, p, 0, TH_SYN_);
    CHECK(tcp_read(p, n, n, &s) && s.fastopen && s.dlen == 0);
    n = segment(p, true, 0, TFX, 4, p, 0, TH_SYN_);
    CHECK(tcp_read(p, n, n, &s) && s.fastopen);
    n = segment(p, true, 0, OTHER, 4, p, 0, TH_SYN_);
    CHECK(tcp_read(p, n, n, &s) && !s.fastopen);
    n = segment(p, false, 0, BADLEN, 4, p, 0, TH_SYN_);
    CHECK(tcp_read(p, n, n, &s) && !s.fastopen);
    n = segment(p, false, 0, TS, 0, p, 0, TH_ACK_);
    p[6] = 0x20;                                                    /* more fragments */
    CHECK(!tcp_read(p, n, n, &s));
    p[6] = 0;
    p[7] = 1;                                                       /* a later fragment */
    CHECK(!tcp_read(p, n, n, &s));
    p[7] = 0;
    CHECK(tcp_read(p, n, n, &s));
    p[9] = IPPROTO_UDP;
    CHECK(!tcp_read(p, n, n, &s));
    p[9] = IPPROTO_TCP;
    p[0] = 0x44;                                                    /* a header shorter than IPv4's */
    CHECK(!tcp_read(p, n, n, &s));
    p[0] = 0x45;
    p[20 + 12] = 0x40;                                              /* and than TCP's */
    CHECK(!tcp_read(p, n, n, &s));
    p[20 + 12] = 0xf0;                                              /* and past the end */
    CHECK(!tcp_read(p, n, n, &s));
    p[0] = 0x55;
    CHECK(!tcp_read(p, n, n, &s));
}

/* what the writers make, read back as the kernel would: every attribute in its place, no message past cap */
static void writers(void)
{
    uint8_t b[1024];
    size_t n = 0;
    ct_tuple t = { .family = AF_INET6, .proto = IPPROTO_TCP, .sport = 40000, .dport = 443, .src = { 0xfd, 1 }, .dst = { 0xfd, 2 } };
    CHECK(nfct_put_delete(b, sizeof b, &n, &t, 0xabcdef01));
    const struct nlmsghdr *h = (const struct nlmsghdr *)b;
    CHECK_EQ(h->nlmsg_len, n);
    CHECK_EQ(h->nlmsg_type, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE);
    ct_info c;
    CHECK(nfct_read(b + NLMSG_HDRLEN + 4, (int)n - NLMSG_HDRLEN - 4, AF_INET6, &c));
    CHECK(!memcmp(&c.t, &t, sizeof t) && c.id == 0xabcdef01);
    size_t one = n;
    t.family = AF_INET;
    CHECK(nfct_put_get(b, sizeof b, &n, &t, 5));                    /* appended behind the first */
    h = (const struct nlmsghdr *)(b + one);
    CHECK(h->nlmsg_len == n - one && h->nlmsg_seq == 5 && !(h->nlmsg_flags & NLM_F_DUMP));
    n = 0;
    CHECK(nfct_put_dump(b, sizeof b, &n, 9));
    h = (const struct nlmsghdr *)b;
    CHECK(n == NLMSG_HDRLEN + 4 && h->nlmsg_flags == (NLM_F_REQUEST | NLM_F_DUMP) && h->nlmsg_seq == 9);
    n = 0;
    CHECK(nft_put_flowtables(b, sizeof b, &n, 3));
    CHECK(n == NLMSG_HDRLEN + 4 && h->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETFLOWTABLE) &&
          h->nlmsg_flags == (NLM_F_REQUEST | NLM_F_DUMP) && h->nlmsg_seq == 3);
    n = 0;
    CHECK(nfq_put_verdict(b, sizeof b, &n, 29803, 77, NF_REPEAT, CTL_REFUSED));
    const struct nfgenmsg *g = (const struct nfgenmsg *)(b + NLMSG_HDRLEN);
    CHECK_EQ(ntohs(g->res_id), 29803);
    const void *a = b + NLMSG_HDRLEN + 4;
    int al = (int)n - NLMSG_HDRLEN - 4;
    const struct nlattr *v = nla_find(a, al, NFQA_VERDICT_HDR), *ct = nla_find(a, al, NFQA_CT);
    struct nfqnl_msg_verdict_hdr vh;
    CHECK(v && ct);
    if (!v || !ct)
        return;
    memcpy(&vh, NLA_DATA(v), sizeof vh);
    CHECK(ntohl(vh.verdict) == NF_REPEAT && ntohl(vh.id) == 77);
    const struct nlattr *l = nla_find(NLA_DATA(ct), NLA_LEN(ct), CTA_LABELS), *mask = nla_find(NLA_DATA(ct), NLA_LEN(ct), CTA_LABELS_MASK);
    ct_labels got;
    CHECK(l && mask && NLA_LEN(l) == 16 && NLA_LEN(mask) == 16 && !memcmp(NLA_DATA(l), NLA_DATA(mask), 16));
    if (l) {
        memcpy(&got, NLA_DATA(l), sizeof got);
        for (unsigned i = 0; i < 128; i++)
            CHECK_EQ(ct_label_test(&got, i), i == CTL_REFUSED);
    }
    n = 0;
    CHECK(nfq_put_verdict(b, sizeof b, &n, 29803, 77, NF_ACCEPT, -1));
    CHECK(!nla_find(b + NLMSG_HDRLEN + 4, (int)n - NLMSG_HDRLEN - 4, NFQA_CT));
    n = 0;
    CHECK(nfq_put_bind(b, sizeof b, &n, 29801, 128, 1000, true));
    h = (const struct nlmsghdr *)b;
    CHECK(h->nlmsg_len < n && NLMSG_ALIGN(h->nlmsg_len) + ((const struct nlmsghdr *)(b + NLMSG_ALIGN(h->nlmsg_len)))->nlmsg_len == n);
    for (size_t cap = 0; cap < 200; cap++) {                        /* no room: nothing written past it, nothing appended */
        uint8_t *q = malloc(cap + 1);
        size_t at = cap / 3 & ~(size_t)3, was = at;
        if (!nfct_put_delete(q, cap, &at, &t, 1))
            CHECK_EQ(at, was);
        if (!nfq_put_verdict(q, cap, &at, 1, 1, NF_DROP, 125))
            CHECK(at <= cap);
        at = was;
        if (!nfq_put_bind(q, cap, &at, 1, 1, 1, true))
            CHECK_EQ(at, was);
        free(q);
    }
}

/* UDP: the same IP headers, a UDP header in place of TCP's */
static void datagrams(void)
{
    static uint8_t p[400];
    size_t dl;
    for (int v = 0; v < 6; v++) {
        size_t n = segment(p, v > 0, v ? v - 1 : 0, NULL, 0, (const uint8_t *)"hello", 5, 0), th = n - 25;
        for (size_t i = 0; i < th; i++)         /* the protocol number, wherever the last header names it */
            if (p[i] == IPPROTO_TCP && (v ? i == 6 || i >= 40 : i == 9))
                p[i] = IPPROTO_UDP;
        p[th + 4] = 0;
        p[th + 5] = 8 + 17;                     /* the 12 bytes left of the TCP header and hello */
        const uint8_t *d = udp_read(p, n, n, &dl);
        CHECK(d == p + th + 8 && dl == 17 && !memcmp(d + 12, "hello", 5));
        CHECK(udp_read(p, n + 9, n + 9, &dl) == d && dl == 17);     /* the padding of a short frame */
        CHECK(!udp_read(p, n - 1, n, &dl));                         /* not all of it is here */
        CHECK(!udp_read(p, n - 1, n - 1, &dl));
        p[th + 5] = 10;
        CHECK(udp_read(p, n, n, &dl) == d && dl == 2);              /* shorter than the packet: its own length counts */
        p[th + 5] = 8;
        CHECK(udp_read(p, n, n, &dl) && dl == 0);
        p[th + 5] = 7;
        CHECK(!udp_read(p, n, n, &dl));
        p[th + 5] = 26;
        CHECK(!udp_read(p, n, n, &dl));                             /* longer than the packet */
        p[th + 5] = 25;
        for (size_t k = 0; k < n; k++) {
            uint8_t *c = malloc(k + 1);
            memcpy(c, p, k);
            CHECK(!udp_read(c, k, n, &dl));
            free(c);
        }
        tcp_seg s;
        CHECK(!tcp_read(p, n, n, &s));
        if (!v) {
            p[6] = 0x20;
            CHECK(!udp_read(p, n, n, &dl));                         /* a fragment */
            p[6] = 0;
            p[0] = 0x4f;
            CHECK(!udp_read(p, n, n, &dl));                         /* options past the end */
        }
    }
}

/* whose flowtable: only table inet titer's is titer's own */
static void flowtables(void)
{
    _Alignas(4) uint8_t b[64] = { 0 };
    struct nlattr *a = (struct nlattr *)(void *)b;
    a->nla_type = NFTA_FLOWTABLE_TABLE;
    a->nla_len = NLA_HDRLEN + sizeof "titer";
    memcpy(b + NLA_HDRLEN, "titer", sizeof "titer");
    CHECK(!nft_foreign_flowtable(b, a->nla_len, NFPROTO_INET));
    CHECK_STR(nft_foreign_flowtable(b, a->nla_len, NFPROTO_IPV4), "titer");
    CHECK_STR(nft_foreign_flowtable(b, a->nla_len - 1, NFPROTO_INET), "?");         /* cut */
    a->nla_len--;                                                                   /* no end of the string */
    CHECK_STR(nft_foreign_flowtable(b, a->nla_len, NFPROTO_INET), "?");
    CHECK_STR(nft_foreign_flowtable(b, 0, NFPROTO_INET), "?");
    a->nla_len = NLA_HDRLEN + sizeof "fw4";
    memcpy(b + NLA_HDRLEN, "fw4", sizeof "fw4");
    CHECK_STR(nft_foreign_flowtable(b, a->nla_len, NFPROTO_INET), "fw4");
}

int main(void)
{
    flowtables();
    datagrams();
    entries();
    packets();
    segments();
    writers();
    return T_DONE();
}
