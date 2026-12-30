/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <endian.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_queue.h>

#include "nfct.h"

/* ---- reading -------------------------------------------------------------- */

static bool get16(const void *nest, int len, unsigned short t, uint16_t *v)
{
    const struct nlattr *a = nla_find(nest, len, t);
    if (!a || NLA_LEN(a) < 2)
        return false;
    memcpy(v, NLA_DATA(a), 2);
    *v = ntohs(*v);
    return true;
}

static bool get32(const void *nest, int len, unsigned short t, uint32_t *v)
{
    const struct nlattr *a = nla_find(nest, len, t);
    if (!a || NLA_LEN(a) < 4)
        return false;
    memcpy(v, NLA_DATA(a), 4);
    *v = ntohl(*v);
    return true;
}

static bool get_bytes(const void *p, int len, unsigned short t, uint64_t *v)
{
    const struct nlattr *n = nla_find(p, len, t), *a = n ? nla_find(NLA_DATA(n), NLA_LEN(n), CTA_COUNTERS_BYTES) : NULL;
    if (!a || NLA_LEN(a) < 8)
        return false;
    memcpy(v, NLA_DATA(a), 8);
    *v = be64toh(*v);
    return true;
}

static ct_labels label_only(unsigned bit)
{
    const unsigned per = 8 * sizeof(unsigned long);
    ct_labels l = { { 0 } };
    l.w[bit / per] = 1ul << bit % per;
    return l;
}

bool nfct_read(const void *p, int len, uint8_t family, ct_info *out)
{
    memset(out, 0, sizeof *out);
    const struct nlattr *orig = nla_find(p, len, CTA_TUPLE_ORIG);
    const struct nlattr *ip = orig ? nla_find(NLA_DATA(orig), NLA_LEN(orig), CTA_TUPLE_IP) : NULL;
    const struct nlattr *pr = orig ? nla_find(NLA_DATA(orig), NLA_LEN(orig), CTA_TUPLE_PROTO) : NULL;
    if (!ip || !pr || (family != AF_INET && family != AF_INET6))
        return false;
    bool v6 = family == AF_INET6;
    int alen = v6 ? 16 : 4;
    const struct nlattr *src = nla_find(NLA_DATA(ip), NLA_LEN(ip), v6 ? CTA_IP_V6_SRC : CTA_IP_V4_SRC),
                        *dst = nla_find(NLA_DATA(ip), NLA_LEN(ip), v6 ? CTA_IP_V6_DST : CTA_IP_V4_DST),
                        *num = nla_find(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_NUM);
    if (!src || !dst || !num || NLA_LEN(src) < alen || NLA_LEN(dst) < alen || NLA_LEN(num) < 1 ||
        !get16(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_SRC_PORT, &out->t.sport) ||
        !get16(NLA_DATA(pr), NLA_LEN(pr), CTA_PROTO_DST_PORT, &out->t.dport) || !get32(p, len, CTA_ID, &out->id))
        return false;
    out->t.family = family;
    out->t.proto = *(const uint8_t *)NLA_DATA(num);
    memcpy(out->t.src, NLA_DATA(src), (size_t)alen);
    memcpy(out->t.dst, NLA_DATA(dst), (size_t)alen);
    get32(p, len, CTA_STATUS, &out->status);
    const struct nlattr *info = nla_find(p, len, CTA_PROTOINFO);
    const struct nlattr *tcp = info ? nla_find(NLA_DATA(info), NLA_LEN(info), CTA_PROTOINFO_TCP) : NULL;
    const struct nlattr *st = tcp ? nla_find(NLA_DATA(tcp), NLA_LEN(tcp), CTA_PROTOINFO_TCP_STATE) : NULL;
    if (st && NLA_LEN(st) >= 1)
        out->tcp_state = *(const uint8_t *)NLA_DATA(st);
    out->counted = get_bytes(p, len, CTA_COUNTERS_ORIG, &out->bytes[0]) &&
                   get_bytes(p, len, CTA_COUNTERS_REPLY, &out->bytes[1]);
    const struct nlattr *l = nla_find(p, len, CTA_LABELS);
    if (l && NLA_LEN(l) == (int)sizeof out->labels)
        memcpy(&out->labels, NLA_DATA(l), sizeof out->labels);
    return true;
}

bool nfq_read(const struct nlmsghdr *h, nfq_packet *out)
{
    memset(out, 0, sizeof *out);
    if (h->nlmsg_type != ((NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_PACKET) ||
        h->nlmsg_len < NLMSG_SPACE(sizeof(struct nfgenmsg)))
        return false;
    const struct nfgenmsg *g = (const struct nfgenmsg *)((const char *)h + NLMSG_HDRLEN);
    const void *p = (const char *)g + NLMSG_ALIGN(sizeof *g);
    int len = (int)h->nlmsg_len - NLMSG_SPACE(sizeof *g);
    const struct nlattr *hdr = nla_find(p, len, NFQA_PACKET_HDR), *pay = nla_find(p, len, NFQA_PAYLOAD),
                        *ct = nla_find(p, len, NFQA_CT);
    if (!hdr || NLA_LEN(hdr) < (int)sizeof(struct nfqnl_msg_packet_hdr))
        return false;
    struct nfqnl_msg_packet_hdr ph;
    memcpy(&ph, NLA_DATA(hdr), sizeof ph);
    out->queue = ntohs(g->res_id);
    out->id = ntohl(ph.packet_id);
    get32(p, len, NFQA_IFINDEX_INDEV, &out->in);
    get32(p, len, NFQA_IFINDEX_OUTDEV, &out->out);
    if (pay) {
        out->data = NLA_DATA(pay);
        out->len = (size_t)NLA_LEN(pay);
    }
    uint32_t cap;
    out->full = get32(p, len, NFQA_CAP_LEN, &cap) ? cap : out->len;
    out->has_ct = ct && nfct_read(NLA_DATA(ct), NLA_LEN(ct), g->nfgen_family, &out->ct);
    return true;
}

static uint32_t be32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Where the header of protocol proto starts in the IP packet at p, and where the packet ends. False: another protocol, a
 * fragment, or malformed. */
static bool transport(const uint8_t *p, size_t len, size_t full, uint8_t proto, size_t *at, size_t *end)
{
    size_t th;
    if (len >= 20 && p[0] >> 4 == 4) {
        th = (size_t)(p[0] & 15) * 4;
        *end = (size_t)p[2] << 8 | p[3];
        if (th < 20 || p[9] != proto || (p[6] & 0x3f) || p[7])      /* more fragments, or an offset */
            return false;
    } else if (len >= 40 && p[0] >> 4 == 6) {
        uint8_t next = p[6];
        th = 40;
        *end = 40 + ((size_t)p[4] << 8 | p[5]);
        for (int k = 0; next != proto; k++) {   /* the options a forwarded packet may carry before it */
            if (k == 8 || (next != IPPROTO_HOPOPTS && next != IPPROTO_DSTOPTS && next != IPPROTO_ROUTING) || len < th + 8)
                return false;
            next = p[th];
            th += ((size_t)p[th + 1] + 1) * 8;
        }
    } else {
        return false;
    }
    *at = th;
    return *end <= full && th <= *end;
}

const uint8_t *udp_read(const uint8_t *p, size_t len, size_t full, size_t *dlen)
{
    size_t at, end;
    if (!transport(p, len, full, IPPROTO_UDP, &at, &end) || end - at < 8 || len < end)
        return NULL;
    size_t n = (size_t)p[at + 4] << 8 | p[at + 5];
    if (n < 8 || n > end - at)
        return NULL;
    *dlen = n - 8;
    return p + at + 8;
}

bool tcp_read(const uint8_t *p, size_t len, size_t full, tcp_seg *out)
{
    size_t th, end;                     /* where the TCP header starts and the packet ends */
    memset(out, 0, sizeof *out);
    if (!transport(p, len, full, IPPROTO_TCP, &th, &end) || len < th + 20)
        return false;
    const uint8_t *t = p + th;
    size_t hl = (size_t)(t[12] >> 4) * 4;
    if (hl < 20 || end < th + hl)
        return false;
    out->seq = be32(t + 4);
    out->ack = be32(t + 8);
    out->flags = t[13] & 0x3f;
    out->dlen = end - th - hl;
    if (len >= end)
        out->data = t + hl;
    for (size_t i = 20; i < hl && th + i < len;) {      /* the options: a cookie of TCP Fast Open (RFC 7413) */
        uint8_t k = t[i];
        if (k == 0)
            break;
        if (k == 1) {
            i++;
            continue;
        }
        if (i + 1 >= hl || th + i + 1 >= len || t[i + 1] < 2)
            break;
        if (k == 34 || (k == 254 && t[i + 1] >= 4 && th + i + 3 < len && t[i + 2] == 0xf9 && t[i + 3] == 0x89))
            out->fastopen = true;
        i += t[i + 1];
    }
    return true;
}

/* ---- writing -------------------------------------------------------------- */

/* a message under construction at b + at: msg_begin, then attributes, then msg_end */
typedef struct {
    uint8_t *b;
    size_t   cap, at, start;
    bool     ok;
} msg;

static void *msg_room(msg *m, size_t n)
{
    size_t a = NLMSG_ALIGN(n);
    if (!m->ok || a > m->cap - m->at) {
        m->ok = false;
        return NULL;
    }
    void *p = m->b + m->at;
    memset(p, 0, a);
    m->at += a;
    return p;
}

static msg msg_begin(uint8_t *b, size_t cap, size_t at, uint16_t type, uint16_t flags, uint32_t seq, uint8_t family,
                     uint16_t res)
{
    msg m = { b, cap, at, at, at <= cap };
    struct nlmsghdr *h = msg_room(&m, NLMSG_HDRLEN);
    struct nfgenmsg *g = msg_room(&m, sizeof *g);
    if (h && g) {
        h->nlmsg_type = type;
        h->nlmsg_flags = flags;
        h->nlmsg_seq = seq;
        g->nfgen_family = family;
        g->version = NFNETLINK_V0;
        g->res_id = htons(res);
    }
    return m;
}

static void put(msg *m, uint16_t type, const void *data, size_t n)
{
    struct nlattr *a = msg_room(m, NLA_HDRLEN + n);
    if (a) {
        a->nla_type = type;
        a->nla_len = (uint16_t)(NLA_HDRLEN + n);
        memcpy((char *)a + NLA_HDRLEN, data, n);
    }
}

static void put32(msg *m, uint16_t type, uint32_t v)
{
    v = htonl(v);
    put(m, type, &v, sizeof v);
}

static size_t nest_begin(msg *m, uint16_t type)
{
    size_t at = m->at;
    put(m, type | NLA_F_NESTED, "", 0);
    return at;
}

static void nest_end(msg *m, size_t at)
{
    if (m->ok)
        ((struct nlattr *)(m->b + at))->nla_len = (uint16_t)(m->at - at);
}

static bool msg_end(msg *m, size_t *at)
{
    if (!m->ok)
        return false;
    ((struct nlmsghdr *)(m->b + m->start))->nlmsg_len = (uint32_t)(m->at - m->start);
    *at = m->at;
    return true;
}

bool nfq_put_bind(uint8_t *b, size_t cap, size_t *at, uint16_t queue, uint32_t range, uint32_t maxlen,
                  bool joined)
{
    const uint16_t type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    size_t end = *at;
    msg m = msg_begin(b, cap, end, type, NLM_F_REQUEST | NLM_F_ACK, 0, AF_UNSPEC, queue);
    struct nfqnl_msg_config_cmd cmd = { .command = NFQNL_CFG_CMD_BIND };
    put(&m, NFQA_CFG_CMD, &cmd, sizeof cmd);
    if (!msg_end(&m, &end))
        return false;
    m = msg_begin(b, cap, end, type, NLM_F_REQUEST | NLM_F_ACK, 0, AF_UNSPEC, queue);
    struct nfqnl_msg_config_params par = { .copy_range = htonl(range), .copy_mode = NFQNL_COPY_PACKET };
    put(&m, NFQA_CFG_PARAMS, &par, sizeof par);
    put32(&m, NFQA_CFG_QUEUE_MAXLEN, maxlen);
    put32(&m, NFQA_CFG_MASK, NFQA_CFG_F_CONNTRACK | NFQA_CFG_F_GSO);
    put32(&m, NFQA_CFG_FLAGS, NFQA_CFG_F_CONNTRACK | (joined ? NFQA_CFG_F_GSO : 0));
    return msg_end(&m, &end) && (*at = end, true);
}

bool nfq_put_verdict(uint8_t *b, size_t cap, size_t *at, uint16_t queue, uint32_t id, uint32_t verdict, int label)
{
    msg m = msg_begin(b, cap, *at, (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT, NLM_F_REQUEST, 0, AF_UNSPEC, queue);
    struct nfqnl_msg_verdict_hdr v = { .verdict = htonl(verdict), .id = htonl(id) };
    put(&m, NFQA_VERDICT_HDR, &v, sizeof v);
    if (label >= 0) {
        ct_labels l = label_only((unsigned)label);
        size_t n = nest_begin(&m, NFQA_CT);
        put(&m, CTA_LABELS, &l, sizeof l);
        put(&m, CTA_LABELS_MASK, &l, sizeof l);         /* the other labels stay as they are */
        nest_end(&m, n);
    }
    return msg_end(&m, at);
}

static void put_tuple(msg *m, const ct_tuple *t)
{
    bool v6 = t->family == AF_INET6;
    uint16_t sp = htons(t->sport), dp = htons(t->dport);
    size_t orig = nest_begin(m, CTA_TUPLE_ORIG), n = nest_begin(m, CTA_TUPLE_IP);
    put(m, v6 ? CTA_IP_V6_SRC : CTA_IP_V4_SRC, t->src, v6 ? 16 : 4);
    put(m, v6 ? CTA_IP_V6_DST : CTA_IP_V4_DST, t->dst, v6 ? 16 : 4);
    nest_end(m, n);
    n = nest_begin(m, CTA_TUPLE_PROTO);
    put(m, CTA_PROTO_NUM, &t->proto, 1);
    put(m, CTA_PROTO_SRC_PORT, &sp, 2);
    put(m, CTA_PROTO_DST_PORT, &dp, 2);
    nest_end(m, n);
    nest_end(m, orig);
}

bool nfct_put_dump(uint8_t *b, size_t cap, size_t *at, uint32_t seq)
{
    msg m = msg_begin(b, cap, *at, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET, NLM_F_REQUEST | NLM_F_DUMP, seq,
                      AF_UNSPEC, 0);
    return msg_end(&m, at);
}

bool nft_put_flowtables(uint8_t *b, size_t cap, size_t *at, uint32_t seq)
{
    msg m = msg_begin(b, cap, *at, (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETFLOWTABLE, NLM_F_REQUEST | NLM_F_DUMP, seq,
                      AF_UNSPEC, 0);
    return msg_end(&m, at);
}

const char *nft_foreign_flowtable(const void *p, int len, uint8_t family)
{
    const struct nlattr *a = nla_find(p, len, NFTA_FLOWTABLE_TABLE);
    if (!a || !memchr(NLA_DATA(a), 0, (size_t)NLA_LEN(a)))
        return "?";
    return family == NFPROTO_INET && !strcmp(NLA_DATA(a), "titer") ? NULL : NLA_DATA(a);
}

bool nfct_put_get(uint8_t *b, size_t cap, size_t *at, const ct_tuple *t, uint32_t seq)
{
    msg m = msg_begin(b, cap, *at, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_GET, NLM_F_REQUEST, seq, t->family, 0);
    put_tuple(&m, t);
    return msg_end(&m, at);
}

bool nfct_put_delete(uint8_t *b, size_t cap, size_t *at, const ct_tuple *t, uint32_t id)
{
    msg m = msg_begin(b, cap, *at, (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE, NLM_F_REQUEST, 0, t->family, 0);
    put_tuple(&m, t);
    put32(&m, CTA_ID, id);
    return msg_end(&m, at);
}
