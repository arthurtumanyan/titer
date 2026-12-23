/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "priv.h"
#include "account.h"
#include "clientaddr.h"
#include "dns.h"
#include "inthost.h"
#include "evq.h"
#include "live.h"
#include "log.h"
#include "rules.h"
#include "sysd.h"
#include "upgrade.h"
#include "util.h"

/* ---------------------------------------------------------------------------
 * The message format (RFC 1035 4.1)
 * ------------------------------------------------------------------------- */
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

int dns_parse_query(const uint8_t *m, size_t n, dns_question *q)
{
    memset(q, 0, sizeof *q);
    if (n < 12 || (m[2] & 0x80))                    /* no header, or a response */
        return DQ_DROP;
    q->id = get16(m);
    q->rd = m[2] & 1;
    if ((m[2] >> 3 & 0xf) != 0)
        return DQ_NOTIMP;
    if (get16(m + 4) != 1 || get16(m + 6) || get16(m + 8))   /* no answers, no authority; additional: EDNS */
        return DQ_FORMERR;
    char txt[256];
    size_t p = 12, tl = 0;
    bool plain = true;                              /* no '.' or NUL inside a label */
    for (;;) {
        if (p >= n)
            return DQ_FORMERR;
        uint8_t len = m[p++];
        if (!len)
            break;
        if (len & 0xc0 || p + len > n || tl + len + 2 > 255)   /* no compression in a question; 255 bytes */
            return DQ_FORMERR;
        for (size_t i = 0; i < len; i++) {
            plain &= m[p + i] != '.' && m[p + i] != 0;
            txt[tl++] = (char)m[p + i];
        }
        txt[tl++] = '.';
        p += len;
    }
    if (p + 4 > n)
        return DQ_FORMERR;
    q->qtype = get16(m + p);
    q->qclass = get16(m + p + 2);
    q->qend = p + 4;
    q->name_ok = plain && tl > 1 && hostname_normalize((const uint8_t *)txt, tl - 1, q->name) > 0;
    if (!q->name_ok)
        q->name[0] = '\0';
    return DQ_OK;
}

size_t dns_build(const uint8_t *query, const dns_question *q, int rcode, const dns_addrs *a, uint8_t *out, size_t cap)
{
    size_t ql = q->qend ? q->qend - 12 : 0, p = 12 + ql;
    if (p > cap)
        return 0;
    memset(out, 0, 12);
    put16(out, q->id);
    out[2] = 0x80 | (q->rd ? 1 : 0);                /* a response to a standard query */
    out[3] = 0x80 | (uint8_t)(rcode & 0xf);         /* recursion available */
    put16(out + 4, ql ? 1 : 0);
    memcpy(out + 12, query + 12, ql);
    uint16_t an = 0;
    if (rcode == DNS_NOERROR && ql && a && q->qclass == DNS_IN && (q->qtype == DNS_A || q->qtype == DNS_AAAA)) {
        bool v4 = q->qtype == DNS_A;
        size_t dl = v4 ? 4 : 16;
        for (unsigned i = 0; i < (v4 ? a->n4 : a->n6) && p + 12 + dl <= cap; i++, an++) {
            put16(out + p, 0xc00c);                 /* the name of the question */
            put16(out + p + 2, q->qtype);
            put16(out + p + 4, DNS_IN);
            out[p + 6] = (uint8_t)(a->ttl >> 24);
            out[p + 7] = (uint8_t)(a->ttl >> 16);
            put16(out + p + 8, (uint16_t)a->ttl);
            put16(out + p + 10, (uint16_t)dl);
            memcpy(out + p + 12, v4 ? (const void *)&a->a4[i] : (const void *)&a->a6[i], dl);
            p += 12 + dl;
        }
    }
    put16(out + 6, an);
    return p;
}

bool dns_reply_matches(const uint8_t *query, size_t qend, uint16_t id, const uint8_t *reply, size_t n)
{
    if (n < qend || qend < 16 || !(reply[2] & 0x80) || get16(reply) != id || get16(reply + 4) != 1)
        return false;
    for (size_t i = 12; i < qend - 4; i++) {        /* label lengths are below 'A': lower-casing keeps them */
        uint8_t x = query[i], y = reply[i];
        if (x != y && !(x >= 'A' && x <= 'Z' ? x + 32 == y : y >= 'A' && y <= 'Z' && y + 32 == x))
            return false;
    }
    return !memcmp(query + qend - 4, reply + qend - 4, 4);
}

size_t dns_reply_addrs(const uint8_t *reply, size_t n, size_t qend,
                       void (*cb)(const uint8_t addr[16], uint32_t ttl, void *arg), void *arg)
{
    if (n < 12 || qend < 12 || qend > n)
        return 0;
    unsigned an = get16(reply + 6);
    size_t p = qend, got = 0;
    for (unsigned i = 0; i < an; i++) {
        for (;;) {                                  /* the owner name: labels, ending in a zero byte or a pointer */
            if (p >= n)
                return got;
            uint8_t l = reply[p];
            if ((l & 0xc0) == 0xc0) {
                p += 2;
                break;
            }
            if (l & 0xc0)
                return got;                         /* a label type other than the two of RFC 1035 */
            p += 1 + (size_t)l;
            if (!l)
                break;
        }
        if (p + 10 > n)
            return got;
        uint16_t type = get16(reply + p), cls = get16(reply + p + 2), rdl = get16(reply + p + 8);
        uint32_t ttl = (uint32_t)get16(reply + p + 4) << 16 | get16(reply + p + 6);
        p += 10;
        if (p + rdl > n)
            return got;
        if (cls == DNS_IN && ((type == DNS_A && rdl == 4) || (type == DNS_AAAA && rdl == 16))) {
            uint8_t a[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
            memcpy(rdl == 4 ? a + 12 : a, reply + p, rdl);
            cb(a, ttl, arg);
            got++;
        }
        p += rdl;
    }
    return got;
}

/* ---------------------------------------------------------------------------
 * The server
 * ------------------------------------------------------------------------- */
enum { K_WAKE, K_UDP, K_TCPL, K_CLIENT, K_UP, K_DEAD };

typedef struct {
    int      kind;                      /* K_UDP, K_TCPL */
    int      fd;
    uint32_t li;                        /* index of the listener */
    int      af;                        /* its address family: an IPv4 client is answered by an IPv4 socket */
    bool     any;                       /* bound to the unspecified address (a reply's source is chosen) */
    bool     paused;                    /* K_TCPL out of the epoll set until g_accept_resume */
} lsock;

struct pend;
typedef struct client {                 /* a client's TCP connection: one query at a time */
    int      kind;                      /* K_CLIENT */
    int      fd;
    uint32_t li;
    struct sockaddr_storage peer, local;
    uint8_t  lenb[2];
    uint8_t *q;                         /* the query being read: len bytes, have so far */
    size_t   len, have;
    uint8_t *out;                       /* the answer being written, with its length */
    size_t   olen, opos;
    struct pend *busy;                  /* the query forwarded for it */
    uint64_t idle_at;                   /* closed then: no query since the last answer, or the answer not taken */
    uint64_t first_by;                  /* no byte read yet: a drain waits for its first query until then (0: read) */
    struct client *prev, *next;
} client;

typedef struct pend {                   /* a forwarded query */
    int      kind;                      /* K_UP */
    int      fd;                        /* the socket to the server */
    bool     tcp;                       /* the client came over TCP, and so does this */
    client  *cl;                        /* that client; NULL when it went away (or UDP) */
    uint32_t li;
    struct sockaddr_storage peer;       /* a UDP client */
    uint8_t  ctl[CMSG_SPACE(sizeof(struct in6_pktinfo))];   /* the address it sent to */
    size_t   ctllen;
    uint8_t *msg;                       /* the query, with id in place of the client's cid */
    size_t   len, qend;
    uint16_t cid, id;
    uint32_t tries, srv;
    struct sockaddr_storage to;
    uint64_t deadline, start_ms;        /* start_ms: when the client's query came */
    bool     sent;                      /* tcp: the query is written */
    size_t   wpos;
    uint8_t  rlenb[2];
    uint8_t *r;                         /* tcp: the reply, rneed bytes, rhave so far */
    size_t   rneed, rhave;
    struct pend *prev, *next;
} pend;

static const config *g_c;               /* the configuration started with: the listeners */
static lsock g_ls[4 * CFG_MAX_LISTENERS];   /* UDP and TCP; twice for "*:PORT" on the BSDs */
static size_t g_nls;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;     /* g_ls against dns_fds */
static int g_ep = -1, g_wake = -1, g_wake_r = -1;   /* its evq; its wake-up (written, waited on) */
static pthread_t g_th;
static bool g_running;
static atomic_bool g_stop, g_drain;
static atomic_uint_fast64_t g_deadline;    /* of a drain (monotonic ms, 0: none) */
static bool g_drained;                  /* the thread takes no more queries */
static client *g_clients;
static size_t g_nclients;
static pend *g_pend;
static size_t g_npend;
/* freed after the epoll batch: a later event of the same batch may name them (kind K_DEAD) */
static client *g_dead_clients;
static pend *g_dead_pend;
static uint8_t g_buf[65536];            /* the thread's: one datagram */

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static bool udp_at(int fd, const void *addr)
{
    int t = 0;
    socklen_t tl = sizeof t;
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &tl) == 0 && t == SOCK_DGRAM &&
           getsockname(fd, (struct sockaddr *)&ss, &sl) == 0 && sockaddr_same(&ss, addr);
}

static lsock make_lsock(int kind, int fd, uint32_t li, const listener_cfg *l)
{
    bool any = l->addr.ss_family == AF_INET6
                   ? IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&l->addr)->sin6_addr)
                   : ((const struct sockaddr_in *)&l->addr)->sin_addr.s_addr == htonl(INADDR_ANY);
    return (lsock){ .kind = kind, .fd = fd, .li = li, .af = l->addr.ss_family, .any = any };
}

/* The address an IPv4 query came to, and the reply's source: IP_RECVDSTADDR and IP_SENDSRCADDR (an in_addr)
 * where the system has them, IP_PKTINFO (an in_pktinfo) on Linux. */
#ifdef IP_RECVDSTADDR
#define V4_DST     IP_RECVDSTADDR
#define V4_DST_STR "IP_RECVDSTADDR"
#define V4_DST_LEN sizeof(struct in_addr)
#else
#define V4_DST     IP_PKTINFO
#define V4_DST_STR "IP_PKTINFO"
#define V4_DST_LEN sizeof(struct in_pktinfo)
#endif

static int open_sock(const listener_cfg *l, int type, char *err, size_t errlen)
{
    char a[64];
    sockaddr_format(&l->addr, a, sizeof a);
    const char *what = type == SOCK_DGRAM ? "udp" : "tcp";
    int fd = socket(l->addr.ss_family, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1, zero = 0;
    if (fd < 0) {
        snprintf(err, errlen, "listen %s dns (%s): socket: %s", a, what, strerror(errno));
        return -1;
    }
    if (type == SOCK_STREAM)                        /* on UDP it would let another socket share the port */
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    bool v6 = l->addr.ss_family == AF_INET6;
    if (v6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&l->addr;
        listener_cfg twin;
        bool any = IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr) && l->dual_stack && !listener_v4_split(l, &twin);
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, any ? &zero : &one, sizeof one);
    }
    /* the address each query came to: the answer's address, and the reply's source */
#ifdef IP_RECVDSTADDR
    bool v4opt = !v6;                               /* an IPv6 socket takes no IPv4 there */
#else
    bool v4opt = true;                              /* IPv4 comes to a dual-stack IPv6 socket too */
#endif
    if (type == SOCK_DGRAM && ((v4opt && setsockopt(fd, IPPROTO_IP, V4_DST, &one, sizeof one) != 0) ||
                               (v6 && setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) != 0))) {
        snprintf(err, errlen, "listen %s dns: %s: %s", a, v4opt && !v6 ? V4_DST_STR : v6 && !v4opt
                 ? "IPV6_RECVPKTINFO" : V4_DST_STR "/IPV6_RECVPKTINFO", strerror(errno));
        close(fd);
        return -1;
    }
    if (priv_bind(fd, (const struct sockaddr *)&l->addr, l->addr_len) != 0 ||
        (type == SOCK_STREAM && listen(fd, (int)l->backlog) != 0)) {
        snprintf(err, errlen, "listen %s dns (%s): %s", a, what, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

/* The UDP and TCP sockets of listener i at the address of l (its own, or the IPv4 one of "*:PORT" on the BSDs): the
 * previous titer's in a binary upgrade, else new */
static bool add_socks(const listener_cfg *l, uint32_t i, char *err, size_t errlen)
{
    int u = upgrade_take(udp_at, &l->addr), t = upgrade_take(sysd_listens_at, &l->addr);
    if (u >= 0 || t >= 0) {
        char a[64];
        sockaddr_format(&l->addr, a, sizeof a);
        log_info("listen %s dns: the %s from the previous titer", a,
                 u >= 0 && t >= 0 ? "UDP and TCP sockets" : u >= 0 ? "UDP socket" : "TCP socket");
    }
    if (u < 0)
        u = open_sock(l, SOCK_DGRAM, err, errlen);
    if (u >= 0 && t < 0)
        t = open_sock(l, SOCK_STREAM, err, errlen);
    if (u >= 0)
        g_ls[g_nls++] = make_lsock(K_UDP, u, i, l);
    if (t >= 0)
        g_ls[g_nls++] = make_lsock(K_TCPL, t, i, l);
    return u >= 0 && t >= 0;
}

bool dns_open(const config *c, char *err, size_t errlen)
{
    g_c = c;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        if (l->mode != LM_DNS)
            continue;
        if (!add_socks(l, i, err, errlen))
            return false;
        listener_cfg v4;                            /* "*:PORT" on the BSDs: IPv4 on sockets of its own */
        if (listener_v4_split(l, &v4) && !add_socks(&v4, i, err, errlen))
            return false;
    }
    return true;
}

void dns_lock(bool on)
{
    if (on)
        pthread_mutex_lock(&g_mu);
    else
        pthread_mutex_unlock(&g_mu);
}

size_t dns_fds(int *out, size_t max)
{
    size_t n = 0;
    for (size_t i = 0; i < g_nls && n < max; i++)
        if (g_ls[i].fd >= 0)
            out[n++] = g_ls[i].fd;
    return n;
}

enum { EP_ADD, EP_MOD };

/* false when the socket cannot be watched (out of memory, max_user_watches); logged */
static bool ep_set(int fd, void *obj, uint32_t events, int op)
{
    uint64_t tag = (uint64_t)(uintptr_t)obj;
    if ((op == EP_ADD ? evq_add(g_ep, fd, events, tag) : evq_mod(g_ep, fd, EVQ_UNKNOWN, events, tag)) == 0)
        return true;
    int kind = *(const int *)obj;                   /* the first member of each kind */
    if (kind == K_CLIENT || kind == K_UP)
        log_warn("dns: " EVQ_CALL ": %s: %s", strerror(errno),
                 kind == K_CLIENT ? "the TCP client is closed" : "the query gets SERVFAIL");
    return false;
}

static void close_fd(int fd)
{
    evq_del(g_ep, fd);
    close(fd);
}

static void client_free(client *cl)
{
    if (cl->busy)
        cl->busy->cl = NULL;                        /* its reply goes nowhere */
    close_fd(cl->fd);
    *(cl->prev ? &cl->prev->next : &g_clients) = cl->next;
    if (cl->next)
        cl->next->prev = cl->prev;
    g_nclients--;
    cl->kind = K_DEAD;
    cl->next = g_dead_clients;
    g_dead_clients = cl;
}

static void pend_free(pend *p)
{
    if (p->cl)
        p->cl->busy = NULL;
    if (p->fd >= 0)
        close_fd(p->fd);
    *(p->prev ? &p->prev->next : &g_pend) = p->next;
    if (p->next)
        p->next->prev = p->prev;
    g_npend--;
    p->kind = K_DEAD;
    p->next = g_dead_pend;
    g_dead_pend = p;
}

static void free_dead(void)
{
    for (client *c; (c = g_dead_clients); free(c)) {
        g_dead_clients = c->next;
        free(c->q);
        free(c->out);
    }
    for (pend *p; (p = g_dead_pend); free(p)) {
        g_dead_pend = p->next;
        free(p->msg);
        free(p->r);
    }
}

/* An answer to a TCP client: written now as far as it goes, the rest when it can take it. Returns its bytes on the
 * stream (0: the client was closed). */
static size_t client_send(client *cl, const uint8_t *m, size_t n)
{
    free(cl->out);
    cl->out = malloc(n + 2);
    if (!cl->out) {
        client_free(cl);
        return 0;
    }
    put16(cl->out, (uint16_t)n);
    memcpy(cl->out + 2, m, n);
    cl->olen = n + 2;
    cl->opos = 0;
    ssize_t k = write(cl->fd, cl->out, cl->olen);
    if (k > 0) {
        cl->opos = (size_t)k;
    }
    if (cl->opos == cl->olen) {
        free(cl->out);
        cl->out = NULL;
        cl->idle_at = mono_ms() + DNS_TCP_IDLE_MS;
        if (!ep_set(cl->fd, cl, EVQ_IN, EP_MOD))
            client_free(cl);
    } else if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        client_free(cl);
        return 0;
    } else {
        cl->idle_at = mono_ms() + DNS_TCP_IDLE_MS;  /* the whole answer by then, or closed */
        if (!ep_set(cl->fd, cl, EVQ_OUT, EP_MOD))
            client_free(cl);
    }
    return n + 2;
}

/* An answer to a UDP client, from the address its query went to. Returns the bytes sent. */
static size_t udp_send(uint32_t li, const struct sockaddr_storage *peer, const uint8_t *ctl, size_t ctllen,
                     const uint8_t *m, size_t n)
{
    int fd = -1;
    for (size_t i = 0; i < g_nls; i++)              /* the listener's socket of the client's family, else its one */
        if (g_ls[i].kind == K_UDP && g_ls[i].li == li && g_ls[i].fd >= 0 && (fd < 0 || g_ls[i].af == peer->ss_family))
            fd = g_ls[i].fd;
    if (fd < 0)
        return 0;                                   /* drained meanwhile */
    struct iovec iov = { .iov_base = (void *)(uintptr_t)m, .iov_len = n };
    struct msghdr mh = { .msg_name = (void *)(uintptr_t)peer, .msg_namelen = peer->ss_family == AF_INET ?
                         sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6),
                         .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctllen ? (void *)(uintptr_t)ctl : NULL,
                         .msg_controllen = ctllen };
    ssize_t k = sendmsg(fd, &mh, MSG_DONTWAIT);
    if (k < 0) {
        log_debug("dns: an answer could not be sent: %s", strerror(errno));
        return 0;
    }
    return (size_t)k;
}

typedef struct {                        /* where a query came from, and how to answer it */
    uint32_t li;
    client  *cl;                        /* TCP; else UDP: */
    const struct sockaddr_storage *peer;
    const uint8_t *ctl;
    size_t   ctllen;
    struct sockaddr_storage local;      /* the address it came to (family 0: not known) */
} origin;

/* the bytes of the answer to the client (with the length field over TCP; 0: not sent) */
static size_t answer(const origin *o, const uint8_t *m, size_t n)
{
    if (o->cl)
        return client_send(o->cl, m, n);
    return udp_send(o->li, o->peer, o->ctl, o->ctllen, m, n);
}

static size_t reply_code(const origin *o, const uint8_t *query, const dns_question *q, int rcode)
{
    uint8_t out[512];
    size_t n = dns_build(query, q, rcode, NULL, out, sizeof out);
    return n ? answer(o, out, n) : 0;
}

static void unmap(struct sockaddr_storage *ss);
static const char *qtype_name(uint16_t t, char *buf, size_t n);

/* ---------------------------------------------------------------------------
 * The access log and the counters: one line and one count per query that gets an answer
 * ------------------------------------------------------------------------- */
enum { DA_ANSWERED, DA_BLOCKED, DA_NODATA, DA_FORWARDED, DA_SERVFAIL, DA_REFUSED, DA_INTERNAL, DA_KINDS };
static const char *const DA_NAME[DA_KINDS] = { "answered", "blocked", "nodata", "forwarded", "servfail", "refused",
                                               "internal" };
static atomic_uint_fast64_t g_queries[CFG_MAX_LISTENERS][DA_KINDS];
static atomic_uint_fast64_t g_fwd_failures;     /* tries that got no usable reply */

static void try_failed(pend *p)
{
    p->srv++;
    atomic_fetch_add_explicit(&g_fwd_failures, 1, memory_order_relaxed);
}

static const char *rcode_name(int r, char *buf, size_t n)
{
    static const char *const N[] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };
    if (r >= 0 && r < 6)
        return N[r];
    snprintf(buf, n, "rcode%d", r);
    return buf;
}

/* A query of listener li from peer answered: counted, and logged unless dns_access_log is off
 * (a mapped IPv4 peer as IPv4). q: the question (no name and no type when q->qend is 0 or the
 * name is no host name: '-' in the text line, "" in JSON); rule: its position, 0 for none.
 * qb, ab: the bytes of the query and of its answer as the client sent and got them; tcp: it came over TCP. */
static void query_done(uint32_t li, const struct sockaddr_storage *peer, const dns_question *q, int kind, int rcode,
                       unsigned rule, uint64_t start_ms, uint64_t qb, uint64_t ab, bool tcp)
{
    atomic_fetch_add_explicit(&g_queries[li][kind], 1, memory_order_relaxed);
    (void)qb;
    (void)ab;
    (void)tcp;
    if (!access_log_enabled())
        return;
    const config *lc = live_acquire();
    bool on = lc && lc->dns_access_log, json = lc && lc->access_log_json;
    live_release(lc);
    if (!on)
        return;
    char cl[CLIENTADDR_LEN], when[32], tb[16], rb[16], line[1024];
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    struct sockaddr_storage who = *peer;           /* a pending UDP query keeps the peer as received */
    unmap(&who);
    clientaddr_text(&who, true, cl, sizeof cl);
    const char *lname = g_c->listeners[li].name;
    const char *name = q->qend && q->name_ok ? q->name : "";     /* a host name: nothing to escape */
    const char *qt = q->qend ? qtype_name(q->qtype, tb, sizeof tb) : "";
    unsigned long long ms = mono_ms() - start_ms;
    int n;
    if (json)
        n = snprintf(line, sizeof line,
                     "{\"time\":\"%s\",\"listener\":\"%s\",\"client\":\"%s\",\"name\":\"%s\",\"qtype\":\"%s\","
                     "\"proto\":\"dns\",\"rule\":%u,\"answer\":\"%s\",\"rcode\":\"%s\",\"ms\":%llu}\n",
                     when, lname, cl, name, qt, rule, DA_NAME[kind], rcode_name(rcode, rb, sizeof rb), ms);
    else
        n = snprintf(line, sizeof line, "%s %s %s %s %s dns rule=%u %s rcode=%s ms=%llu\n", when,
                     lname[0] ? lname : "-", cl, name[0] ? name : "-", qt[0] ? qt : "-", rule, DA_NAME[kind],
                     rcode_name(rcode, rb, sizeof rb), ms);
    if (n > 0 && (size_t)n < sizeof line)
        access_log_write(line, (size_t)n);
}

static void origin_peer(const origin *o, struct sockaddr_storage *peer)
{
    *peer = o->cl ? o->cl->peer : *o->peer;
    unmap(peer);
}

static uint32_t tries_for(uint32_t servers)
{
    return servers < 2 ? 2 : servers;               /* one server is asked twice */
}

static void pend_fail(pend *p);

/* The next try of p: to server p->srv of dns_upstream, from a socket of its own. */
static void pend_try(pend *p)
{
    const config *lc = live_acquire();
    uint32_t ns = lc->n_dns_upstream;
    if (ns)
        p->to = lc->dns_upstream[p->srv % ns];
    live_release(lc);
    if (p->fd >= 0) {
        close_fd(p->fd);
        p->fd = -1;
    }
    if (!ns || p->tries >= tries_for(ns)) {
        pend_fail(p);
        return;
    }
    p->tries++;
    p->sent = false;
    p->wpos = p->rhave = p->rneed = 0;
    free(p->r);
    p->r = NULL;
    p->deadline = mono_ms() + DNS_TRY_MS;
    socklen_t tl = p->to.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    p->fd = socket(p->to.ss_family, (p->tcp ? SOCK_STREAM : SOCK_DGRAM) | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (p->fd < 0 || (connect(p->fd, (const struct sockaddr *)&p->to, tl) != 0 && errno != EINPROGRESS)) {
        char a[64];
        sockaddr_format(&p->to, a, sizeof a);
        log_debug("dns: server %s: %s", a, strerror(errno));
        try_failed(p);
        p->deadline = 0;                            /* the next try at once (pend_expire) */
        return;
    }
    if (!p->tcp && send(p->fd, p->msg, p->len, 0) < 0 && errno != EAGAIN) {
        try_failed(p);
        p->deadline = 0;
        return;
    }
    if (!ep_set(p->fd, p, p->tcp ? EVQ_OUT : EVQ_IN, EP_ADD))
        pend_fail(p);                               /* not another try: the next socket would fail too */
}

static void pend_fail(pend *p)
{
    char a[64];
    sockaddr_format(&p->to, a, sizeof a);
    log_debug("dns: no answer from the servers (last %s): SERVFAIL", a);
    uint8_t *m = p->msg;                            /* the client's query */
    size_t len = p->len, qend = p->qend;
    unsigned pos = 0;
    dns_question q = { .id = p->cid, .rd = m[2] & 1, .qend = qend };
    origin o = { .li = p->li, .cl = p->cl, .peer = &p->peer, .ctl = p->ctl, .ctllen = p->ctllen };
    put16(m, p->cid);
    size_t ab = p->cl || !p->tcp ? reply_code(&o, m, &q, DNS_SERVFAIL) : 0;
    dns_parse_query(m, len, &q);                    /* the name and type, for the access log */
    query_done(p->li, &p->peer, &q, DA_SERVFAIL, DNS_SERVFAIL, pos, p->start_ms, len + (p->tcp ? 2 : 0), ab, p->tcp);
    pend_free(p);
}

typedef struct {
    const struct sockaddr_storage *client;
    const char *name;
} name_for;

static void name_seen(const uint8_t addr[16], uint32_t ttl, void *arg)
{
    const name_for *nf = arg;
    account_name_put(nf->client, addr, nf->name, ttl);
}

bool dns_source_proven(const struct sockaddr_storage *peer, bool tcp)
{
    return tcp || account_tcp_proven(peer);         /* a handshake proves the address, now or before */
}

/* The server's reply: to the client, with its ID. */
static void pend_done(pend *p, uint8_t *r, size_t n)
{
    if (!dns_reply_matches(p->msg, p->qend, p->id, r, n))
        return;                                     /* not the reply to this query: wait for it */
    origin o = { .li = p->li, .cl = p->cl, .peer = &p->peer, .ctl = p->ctl, .ctllen = p->ctllen };
    int rcode = r[3] & 0xf;                         /* the server's (an extended RCODE of EDNS left out) */
    put16(r, p->cid);
    size_t ab = p->cl || !p->tcp ? answer(&o, r, n) : 0;
    dns_question q;
    dns_parse_query(p->msg, p->len, &q);
    if (FEAT_account && account_enabled() && rcode == DNS_NOERROR && q.name_ok && (q.qtype == DNS_A || q.qtype == DNS_AAAA) &&
        dns_source_proven(&p->peer, p->tcp)) {
        /* the addresses the client got for the name: its connections to them without a host name count under it */
        name_for nf = { .client = &p->peer, .name = q.name };
        dns_reply_addrs(r, n, p->qend, name_seen, &nf);
    }
    query_done(p->li, &p->peer, &q, DA_FORWARDED, rcode, 0, p->start_ms, p->len + (p->tcp ? 2 : 0), ab, p->tcp);
    pend_free(p);
}

/* A pend for the client's query m (its question q), not sent yet; NULL when there is no room (the client got
 * SERVFAIL). */
static pend *pend_new(const origin *o, const uint8_t *m, size_t n, const dns_question *q,
                      const struct sockaddr_storage *peer, uint64_t start_ms)
{
    pend *p = g_npend < DNS_PENDING ? calloc(1, sizeof *p) : NULL;
    uint8_t *copy = p ? malloc(n) : NULL;
    if (!copy) {
        free(p);
        log_debug("dns: %zu queries under way already: SERVFAIL", g_npend);
        bool tcp = o->cl != NULL;                   /* before the answer: it may free o->cl */
        size_t ab = reply_code(o, m, q, DNS_SERVFAIL);
        query_done(o->li, peer, q, DA_SERVFAIL, DNS_SERVFAIL, 0, start_ms, n + (tcp ? 2 : 0), ab, tcp);
        return NULL;
    }
    memcpy(copy, m, n);
    *p = (pend){ .kind = K_UP, .fd = -1, .tcp = o->cl != NULL, .cl = o->cl, .li = o->li, .msg = copy, .len = n,
                 .qend = q->qend, .cid = q->id, .peer = o->cl ? o->cl->peer : *o->peer, .start_ms = start_ms };
    if (!o->cl) {
        memcpy(p->ctl, o->ctl, o->ctllen);
        p->ctllen = o->ctllen;
    }
    if (!random_bytes(&p->id, sizeof p->id))
        p->id = (uint16_t)(mono_ms() * 2654435761u >> 7);
    put16(p->msg, p->id);
    p->next = g_pend;
    if (g_pend)
        g_pend->prev = p;
    g_pend = p;
    g_npend++;
    if (o->cl)
        o->cl->busy = p;
    return p;
}

static void forward(const origin *o, const uint8_t *m, size_t n, const dns_question *q,
                    const struct sockaddr_storage *peer, uint64_t start_ms)
{
    pend *p = pend_new(o, m, n, q, peer, start_ms);
    if (p)
        pend_try(p);
}

static void unmap(struct sockaddr_storage *ss)
{
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)ss;
    if (ss->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
        struct sockaddr_in a4 = { .sin_family = AF_INET, .sin_port = a6->sin6_port };
        memcpy(&a4.sin_addr, a6->sin6_addr.s6_addr + 12, 4);
        memset(ss, 0, sizeof *ss);
        memcpy(ss, &a4, sizeof a4);
    }
}

static const char *qtype_name(uint16_t t, char *buf, size_t n)
{
    switch (t) {
    case 1: return "A";
    case 28: return "AAAA";
    case 64: return "SVCB";
    case 65: return "HTTPS";
    default: snprintf(buf, n, "type%u", t); return buf;
    }
}

/* A question for an internal host (src/inthost.h), before any rule: A with the IPv4 address the query came to, AAAA
 * with the IPv6 one, or the addresses of answer=; never a loopback or link-local address (an empty answer then: a
 * client would find its own machine there); other types an empty answer, so that no HTTPS record leads elsewhere. */
static void internal_answer(const origin *o, const uint8_t *m, size_t n, const dns_question *q,
                            const struct sockaddr_storage *peer, uint64_t start_ms, const listener_cfg *l)
{
    dns_addrs a = { .ttl = l->ttl };
    if (l->n_answer4 || l->n_answer6) {
        a.n4 = l->n_answer4;
        a.n6 = l->n_answer6;
        memcpy(a.a4, l->answer4, sizeof a.a4);
        memcpy(a.a6, l->answer6, sizeof a.a6);
    } else {
        struct sockaddr_storage at = o->local;
        if (!at.ss_family) {
            at = l->addr;
            unmap(&at);
        }
        if (!inthost_addr_ok(&at)) {
            char tb[16];
            log_debug("dns: %s %s: the query came to a loopback or link-local address and the listener has no "
                      "answer=: an empty answer", q->name, qtype_name(q->qtype, tb, sizeof tb));
        } else if (at.ss_family == AF_INET) {
            a.n4 = 1;
            a.a4[0] = ((const struct sockaddr_in *)&at)->sin_addr;
        } else if (at.ss_family == AF_INET6) {
            a.n6 = 1;
            a.a6[0] = ((const struct sockaddr_in6 *)&at)->sin6_addr;
        }
    }
    uint8_t out[512];
    bool tcp = o->cl != NULL;
    size_t k = dns_build(m, q, DNS_NOERROR, &a, out, sizeof out);
    size_t ab = k ? answer(o, out, k) : 0;              /* may free o->cl: peer is a copy */
    query_done(o->li, peer, q, DA_INTERNAL, DNS_NOERROR, 0, start_ms, n + (tcp ? 2 : 0), ab, tcp);
}

/* One query from a client: answered by titer (a rule of its listener matches the name) or forwarded. */
static void query(const origin *o, const uint8_t *m, size_t n)
{
    uint64_t start_ms = mono_ms();
    dns_question q;
    int r = dns_parse_query(m, n, &q);
    if (r == DQ_DROP)
        return;
    struct sockaddr_storage peer;
    origin_peer(o, &peer);
    if (r != DQ_OK) {
        int rcode = r == DQ_NOTIMP ? DNS_NOTIMP : DNS_FORMERR;
        bool tcp = o->cl != NULL;                   /* before the answer: it may free o->cl */
        size_t ab = reply_code(o, m, &q, rcode);
        query_done(o->li, &peer, &q, DA_REFUSED, rcode, 0, start_ms, n + (tcp ? 2 : 0), ab, tcp);
        return;
    }
    const listener_cfg *l = &g_c->listeners[o->li];
    /* the router's own names of the configuration in use (a reload changes them; g_c is the start's, for the
     * listeners only) */
    bool internal = false, under = false;
    if (q.name_ok && q.qclass == DNS_IN) {
        const config *lc = live_acquire();
        internal = inthost_kind(lc ? lc : g_c, q.name) != 0;
        under = !internal && inthost_under(lc ? lc : g_c, q.name);
        live_release(lc);
    }
    if (internal) {
        internal_answer(o, m, n, &q, &peer, start_ms, l);
        return;
    }
    const rule_t *rule = NULL;
    ruleset *rs = NULL;
    if (l->name[0] && q.name_ok && q.qclass == DNS_IN) {
        conn_facts f = { .host = q.name, .family = peer.ss_family, .listener = l->name,
                         .minute_of_week = minute_of_week_now(), .named_only = true,
                         .dst_state = DST_ABSENT };
        uint8_t a[16];
        sockaddr_to16(&peer, a);
        memcpy(f.client, peer.ss_family == AF_INET ? a + 12 : a, peer.ss_family == AF_INET ? 4 : 16);
        rs = rules_acquire();
        rule = rules_match(rs, &f);
    }
    char who[64], tb[16];
    sockaddr_ip(&peer, who, sizeof who);
    if (!rule && under) {
        /* a name under an internal host that no rule names: the suffix never leaves titer */
        rules_release(rs);
        uint8_t out[512];
        bool tcp = o->cl != NULL;
        dns_addrs a = { .ttl = l->ttl };
        size_t k = dns_build(m, &q, DNS_NXDOMAIN, &a, out, sizeof out);
        size_t ab = k ? answer(o, out, k) : 0;
        query_done(o->li, &peer, &q, DA_INTERNAL, DNS_NXDOMAIN, 0, start_ms, n + (tcp ? 2 : 0), ab, tcp);
        return;
    }
    if (!rule) {
        log_debug("dns: %s %s from %s: forwarded", q.name_ok ? q.name : "(not a host name)",
                  qtype_name(q.qtype, tb, sizeof tb), who);
        rules_release(rs);
        forward(o, m, n, &q, &peer, start_ms);
        return;
    }
    dns_addrs a = { .ttl = l->ttl };
    bool deny = rule->verdict == V_DENY;
    /* deny close: the name does not exist (NXDOMAIN, no records): what a client takes as "no such name", such as
     * Firefox for its DNS-over-HTTPS canary use-application-dns.net */
    bool nx = deny && rule->deny_mode == DENY_CLOSE;
    /* deny_answer=titer: a denied name gets titer's address, as an allowed one does, so that the client's
     * connection comes to titer's other listeners and gets the deny answer (the block page) there */
    bool to_titer = !deny || l->deny_titer;
    if (nx) {
        /* no addresses */
    } else if (!to_titer) {
        a.n4 = a.n6 = 1;                            /* 0.0.0.0 and :: (zeroed) */
    } else if (l->n_answer4 || l->n_answer6) {
        a.n4 = l->n_answer4;
        a.n6 = l->n_answer6;
        memcpy(a.a4, l->answer4, sizeof a.a4);
        memcpy(a.a6, l->answer6, sizeof a.a6);
    } else {
        struct sockaddr_storage at = o->local;
        if (!at.ss_family) {                        /* not known: the listener's own address */
            at = l->addr;
            unmap(&at);
        }
        if (at.ss_family == AF_INET && ((const struct sockaddr_in *)&at)->sin_addr.s_addr) {
            a.n4 = 1;
            a.a4[0] = ((const struct sockaddr_in *)&at)->sin_addr;
        } else if (at.ss_family == AF_INET6 && !IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&at)->sin6_addr)) {
            a.n6 = 1;
            a.a6[0] = ((const struct sockaddr_in6 *)&at)->sin6_addr;
        }
    }
    bool addr = (q.qtype == DNS_A && a.n4) || (q.qtype == DNS_AAAA && a.n6);
    if (rule->log || log_enabled(LOG_DEBUG))
        log_msg(rule->log ? LOG_INFO : LOG_DEBUG, "dns: %s %s from %s: rule %u (%s): %s", q.name,
                qtype_name(q.qtype, tb, sizeof tb), who, rules_position(rs, rule), rules_origin(rs, rule),
                nx ? "NXDOMAIN" : !addr ? "an empty answer" : !to_titer ? "blocked" : deny ? "blocked, titer's address"
                : "titer's address");
    unsigned pos = rules_position(rs, rule);
    rules_release(rs);
    uint8_t out[512];
    bool tcp = o->cl != NULL;
    size_t k = dns_build(m, &q, nx ? DNS_NXDOMAIN : DNS_NOERROR, &a, out, sizeof out);
    size_t ab = k ? answer(o, out, k) : 0;         /* may free o->cl: peer is a copy */
    query_done(o->li, &peer, &q, deny ? DA_BLOCKED : addr ? DA_ANSWERED : DA_NODATA, nx ? DNS_NXDOMAIN : DNS_NOERROR,
               pos, start_ms, n + (tcp ? 2 : 0), ab, tcp);
}

/* Datagrams on a dns listener's UDP socket (at most 64 in a row, so that TCP gets its turn). */
static void udp_read(lsock *s)
{
    for (int i = 0; i < 64; i++) {
        struct sockaddr_storage peer;
        uint8_t cbuf[CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(V4_DST_LEN)];
        struct iovec iov = { .iov_base = g_buf, .iov_len = sizeof g_buf };
        struct msghdr mh = { .msg_name = &peer, .msg_namelen = sizeof peer, .msg_iov = &iov, .msg_iovlen = 1,
                             .msg_control = cbuf, .msg_controllen = sizeof cbuf };
        ssize_t n = recvmsg(s->fd, &mh, MSG_DONTWAIT);
        if (n < 0)
            return;
        origin o = { .li = s->li, .peer = &peer };
        /* the reply goes out from the address the query came to, by the same kind of message */
        uint8_t ctl[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        memset(ctl, 0, sizeof ctl);
        for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
            struct cmsghdr *out = (struct cmsghdr *)ctl;
            if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == V4_DST) {
                struct sockaddr_in *l4 = (struct sockaddr_in *)&o.local;
                memset(&o.local, 0, sizeof o.local);
                l4->sin_family = AF_INET;
#ifdef IP_RECVDSTADDR
                memcpy(&l4->sin_addr, CMSG_DATA(cm), sizeof l4->sin_addr);
                if (s->any) {                       /* (a socket bound to one address answers from it) */
                    out->cmsg_level = IPPROTO_IP;
                    out->cmsg_type = IP_SENDSRCADDR;
                    out->cmsg_len = CMSG_LEN(sizeof l4->sin_addr);
                    memcpy(CMSG_DATA(out), &l4->sin_addr, sizeof l4->sin_addr);
                    o.ctllen = CMSG_SPACE(sizeof l4->sin_addr);
                }
#else
                struct in_pktinfo pi, po = { 0 };
                memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                po.ipi_spec_dst = pi.ipi_spec_dst;
                l4->sin_addr = pi.ipi_spec_dst;
                out->cmsg_level = IPPROTO_IP;
                out->cmsg_type = IP_PKTINFO;
                out->cmsg_len = CMSG_LEN(sizeof po);
                memcpy(CMSG_DATA(out), &po, sizeof po);
                o.ctllen = CMSG_SPACE(sizeof po);
#endif
            } else if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO) {
                struct in6_pktinfo pi;
                memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                struct sockaddr_in6 *l6 = (struct sockaddr_in6 *)&o.local;
                memset(&o.local, 0, sizeof o.local);
                l6->sin6_family = AF_INET6;
                l6->sin6_addr = pi.ipi6_addr;
                unmap(&o.local);
                out->cmsg_level = IPPROTO_IPV6;
                out->cmsg_type = IPV6_PKTINFO;
                out->cmsg_len = CMSG_LEN(sizeof pi);
                memcpy(CMSG_DATA(out), &pi, sizeof pi);
                o.ctllen = CMSG_SPACE(sizeof pi);
            } else {
                continue;
            }
            break;
        }
        o.ctl = ctl;
        query(&o, g_buf, (size_t)n);
    }
}

static uint64_t g_accept_resume, g_accept_warn;   /* paused TCP listeners are watched again then; the last warning */

/* accept ran out of descriptors or memory: the listener leaves the epoll set for ACCEPT_PAUSE_MS (expire puts
 * it back), since a level-triggered listener with a client waiting would wake the thread again at once. */
static void tcp_pause(lsock *s, int err)
{
    uint64_t now = mono_ms();
    evq_del(g_ep, s->fd);
    s->paused = true;
    if (!g_accept_resume)
        g_accept_resume = now + ACCEPT_PAUSE_MS;
    if (!g_accept_warn || now - g_accept_warn >= 1000) {
        g_accept_warn = now;
        log_warn("dns: accept: %s; new TCP clients wait (at most one such line a second)", strerror(err));
    }
}

static void tcp_accept(lsock *s)
{
    for (;;) {
        struct sockaddr_storage peer;
        socklen_t pl = sizeof peer;
        int fd = accept4(s->fd, (struct sockaddr *)&peer, &pl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (accept_exhausted(errno))
                tcp_pause(s, errno);
            return;
        }
        client *cl = g_nclients < DNS_TCP_CLIENTS ? calloc(1, sizeof *cl) : NULL;
        if (!cl) {
            log_debug("dns: %zu TCP clients already: one more is closed", g_nclients);
            close(fd);
            continue;
        }
        if (FEAT_account)
            account_tcp_seen(&peer);                /* the handshake proved the address (dns_source_proven) */
        *cl = (client){ .kind = K_CLIENT, .fd = fd, .li = s->li, .peer = peer,
                        .idle_at = mono_ms() + DNS_TCP_IDLE_MS, .first_by = mono_ms() + DNS_DRAIN_FIRST_MS,
                        .next = g_clients };
        socklen_t ll = sizeof cl->local;
        if (getsockname(fd, (struct sockaddr *)&cl->local, &ll) != 0)
            cl->local.ss_family = 0;
        unmap(&cl->local);
        if (g_clients)
            g_clients->prev = cl;
        g_clients = cl;
        g_nclients++;
        if (!ep_set(fd, cl, EVQ_IN, EP_ADD))
            client_free(cl);
    }
}

static void client_io(client *cl, uint32_t ev)
{
    if (cl->out) {                                  /* an answer to finish */
        ssize_t k = write(cl->fd, cl->out + cl->opos, cl->olen - cl->opos);
        if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            client_free(cl);
            return;
        }
        if (k > 0 && (cl->opos += (size_t)k) == cl->olen) {
            free(cl->out);
            cl->out = NULL;
            cl->idle_at = mono_ms() + DNS_TCP_IDLE_MS;
            if (!ep_set(cl->fd, cl, EVQ_IN, EP_MOD))
                client_free(cl);
        }
        return;
    }
    if (cl->busy) {                                 /* only a hang-up is reported now */
        if (ev & (EVQ_HUP | EVQ_ERR))
            client_free(cl);
        return;
    }
    if (!(ev & (EVQ_IN | EVQ_HUP | EVQ_ERR)))
        return;
    for (;;) {
        uint8_t *dst = cl->q ? cl->q + cl->have : cl->lenb + cl->have;
        size_t want = cl->q ? cl->len - cl->have : 2 - cl->have;
        ssize_t k = read(cl->fd, dst, want);
        if (k == 0) {                               /* closed */
            client_free(cl);
            return;
        }
        if (k < 0) {                                /* an error, or all read for now */
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                client_free(cl);
            return;
        }
        cl->have += (size_t)k;
        cl->first_by = 0;
        if (!cl->q && cl->have == 2) {
            cl->len = get16(cl->lenb);
            cl->have = 0;
            if (!cl->len || !(cl->q = malloc(cl->len))) {
                client_free(cl);
                return;
            }
        } else if (cl->q && cl->have == cl->len) {
            uint8_t *m = cl->q;
            size_t n = cl->len;
            cl->q = NULL;
            cl->have = 0;
            if (!ep_set(cl->fd, cl, 0, EP_MOD)) {   /* nothing more is read until it is answered */
                free(m);
                client_free(cl);
                return;
            }
            origin o = { .li = cl->li, .cl = cl, .local = cl->local };
            query(&o, m, n);                        /* may free cl (an answer it could not send) */
            free(m);
            return;
        }
    }
}

static void up_io(pend *p, uint32_t ev)
{
    if (!p->tcp) {
        ssize_t n = recv(p->fd, g_buf, sizeof g_buf, MSG_DONTWAIT);
        if (n >= 0)
            pend_done(p, g_buf, (size_t)n);
        else if (errno != EAGAIN && errno != EWOULDBLOCK) {   /* ECONNREFUSED: nobody at that port */
            try_failed(p);
            pend_try(p);
        }
        return;
    }
    if (!p->sent) {
        int e = 0;
        socklen_t el = sizeof e;
        if ((ev & (EVQ_ERR | EVQ_HUP)) || getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &e, &el) != 0 || e) {
            try_failed(p);
            pend_try(p);
            return;
        }
        uint8_t lb[2];
        put16(lb, (uint16_t)p->len);
        struct iovec iov[2] = { { lb, 2 }, { p->msg, p->len } };
        size_t skip = p->wpos;
        for (int i = 0; i < 2; i++) {
            size_t s = skip < iov[i].iov_len ? skip : iov[i].iov_len;
            iov[i].iov_base = (uint8_t *)iov[i].iov_base + s;
            iov[i].iov_len -= s;
            skip -= s;
        }
        ssize_t k = writev(p->fd, iov, 2);
        if (k < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            try_failed(p);
            pend_try(p);
            return;
        }
        if (k > 0 && (p->wpos += (size_t)k) == p->len + 2) {
            p->sent = true;
            if (!ep_set(p->fd, p, EVQ_IN, EP_MOD))
                pend_fail(p);
        }
        return;
    }
    for (;;) {
        uint8_t *dst = p->r ? p->r + p->rhave : p->rlenb + p->rhave;
        size_t want = p->r ? p->rneed - p->rhave : 2 - p->rhave;
        ssize_t k = read(p->fd, dst, want);
        if (k == 0) {                               /* closed before the whole reply */
            try_failed(p);
            pend_try(p);
            return;
        }
        if (k < 0) {                                /* an error, or all read for now */
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                try_failed(p);
                pend_try(p);
            }
            return;
        }
        p->rhave += (size_t)k;
        if (!p->r && p->rhave == 2) {
            p->rneed = get16(p->rlenb);
            p->rhave = 0;
            if (!p->rneed || !(p->r = malloc(p->rneed))) {
                try_failed(p);
                pend_try(p);
                return;
            }
        } else if (p->r && p->rhave == p->rneed) {
            if (!dns_reply_matches(p->msg, p->qend, p->id, p->r, p->rneed)) {
                try_failed(p);                      /* over TCP only the reply can come: a bad one */
                pend_try(p);
                return;
            }
            pend_done(p, p->r, p->rneed);
            return;
        }
    }
}

/* Timeouts: the next server for queries without an answer, idle TCP clients closed. Returns the
 * time until the next one, for epoll_wait. */
/* Nothing under way for a drain: no answer to write, no query partly read, and none waiting in the
 * socket (a query the kernel took is not dropped: closing with unread bytes would reset the connection). */
static bool client_idle(client *c)
{
    uint8_t b;
    return !c->out && !c->q && !c->have && recv(c->fd, &b, 1, MSG_PEEK | MSG_DONTWAIT) <= 0;
}

static int expire(void)
{
    uint64_t now = mono_ms(), next = UINT64_MAX;
    if (g_accept_resume && now >= g_accept_resume) {
        g_accept_resume = 0;
        pthread_mutex_lock(&g_mu);                  /* a drain closes listeners under it */
        for (size_t i = 0; i < g_nls; i++)
            if (g_ls[i].paused) {
                g_ls[i].paused = false;
                if (g_ls[i].fd >= 0 && !g_drained)
                    ep_set(g_ls[i].fd, &g_ls[i], EVQ_IN, EP_ADD);
            }
        pthread_mutex_unlock(&g_mu);
    }
    if (g_accept_resume)
        next = g_accept_resume;
    for (pend *p = g_pend, *nx; p; p = nx) {
        nx = p->next;
        if (p->deadline <= now) {
            if (p->deadline)
                try_failed(p);
            pend_try(p);                            /* may free p; nx is still there */
        }
    }
    for (pend *p = g_pend; p; p = p->next)
        if (p->deadline < next)
            next = p->deadline;
    for (client *c = g_clients, *nx; c; c = nx) {
        nx = c->next;
        /* g_drained: a client with nothing under way; one accepted just before, whose query is on its way (it
         * connected, then sends), is waited for a moment: closed before it, the query would meet a reset */
        bool fresh = g_drained && c->first_by > now;
        if (!c->busy && (c->idle_at <= now || (g_drained && !fresh && client_idle(c))))
            client_free(c);
        else if (!c->busy && (fresh ? c->first_by : c->idle_at) < next)
            next = fresh ? c->first_by : c->idle_at;
    }
    if (next == UINT64_MAX)
        return -1;
    return next <= now ? 0 : next - now > 60000 ? 60000 : (int)(next - now);
}

/* The UDP sockets only leave the epoll set: the answers to the queries under way go out of them. */
static void drain_listeners(void)
{
    pthread_mutex_lock(&g_mu);
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].fd >= 0 && g_ls[i].kind == K_UDP) {
            evq_del(g_ep, g_ls[i].fd);
        } else if (g_ls[i].fd >= 0) {
            close_fd(g_ls[i].fd);
            g_ls[i].fd = -1;
        }
    pthread_mutex_unlock(&g_mu);
    g_drained = true;
}

/* epoll_wait's time-out t (-1: none), cut to a drain's deadline dl (0: none; after now): the rest
 * is dropped then */
static int drain_wait(int t, uint64_t dl, uint64_t now)
{
    if (dl && (t < 0 || (uint64_t)t > dl - now))
        t = dl - now > 60000 ? 60000 : (int)(dl - now);
    return t;
}

static void *dns_main(void *arg)
{
    (void)arg;
    thread_signals();
    evq_event ev[64];
    for (;;) {
        if (atomic_load(&g_drain) && !g_drained)       /* also one asked for before the thread ran */
            drain_listeners();
        int t = expire();
        free_dead();
        uint64_t dl = g_drained ? atomic_load(&g_deadline) : 0, now = mono_ms();
        if (atomic_load(&g_stop) || (g_drained && ((!g_pend && !g_clients) || (dl && now >= dl)))) {
            if (!atomic_load(&g_stop) && (g_pend || g_clients)) {      /* closed by dns_stop */
                unsigned np = 0, nc = 0;
                for (pend *p = g_pend; p; p = p->next)
                    np++;
                for (client *c = g_clients; c; c = c->next)
                    nc++;
                log_info("dns: the drain's deadline has passed; %u forwarded quer%s and %u TCP client(s) still open "
                         "closed", np, np == 1 ? "y" : "ies", nc);
            }
            break;
        }
        int n = evq_wait(g_ep, ev, 64, drain_wait(t, dl, now));
        for (int i = 0; i < n; i++) {
            void *obj = (void *)(uintptr_t)EVQ_TAG(ev[i]);
            switch (*(int *)obj) {
            case K_WAKE:
                evq_wake_drain(g_wake_r);
                break;
            case K_UDP:
                if (!g_drained)
                    udp_read(obj);
                break;
            case K_TCPL:
                if (!g_drained)
                    tcp_accept(obj);
                break;
            case K_CLIENT:
                client_io(obj, ev[i].events);
                break;
            case K_UP:
                up_io(obj, ev[i].events);
                break;
            default:                                /* K_DEAD: freed by an earlier event of this batch */
                break;
            }
        }
    }
    return NULL;
}

bool dns_start(char *err, size_t errlen)
{
    if (!g_nls)
        return true;
    int wk[2];
    g_ep = evq_open();
    if (g_ep < 0 || evq_wake_open(wk) != 0) {
        snprintf(err, errlen, "dns: " EVQ_OPEN_CALL ": %s", strerror(errno));
        return false;
    }
    g_wake_r = wk[0];
    g_wake = wk[1];
    static int wake_kind = K_WAKE;
    bool watched = ep_set(g_wake_r, &wake_kind, EVQ_IN, EP_ADD);
    for (size_t i = 0; watched && i < g_nls; i++)
        watched = ep_set(g_ls[i].fd, &g_ls[i], EVQ_IN, EP_ADD);
    if (!watched) {
        snprintf(err, errlen, "dns: " EVQ_CALL ": %s", strerror(errno));
        return false;
    }
    if (pthread_create(&g_th, NULL, dns_main, NULL) != 0) {
        snprintf(err, errlen, "dns: cannot start its thread");
        return false;
    }
    g_running = true;
    return true;
}

void dns_stats_each(dns_stat_fn fn, void *arg)
{
    for (size_t i = 0; i < g_nls; i++) {
        if (g_ls[i].kind != K_UDP)                  /* one entry per listener */
            continue;
        uint32_t li = g_ls[i].li;
        char a[64];
        const char *label = g_c->listeners[li].name;
        if (!label[0]) {                            /* a listener without a name: its address */
            sockaddr_format(&g_c->listeners[li].addr, a, sizeof a);
            label = a;
        }
        for (int k = 0; k < DA_KINDS; k++)
            fn(label, DA_NAME[k], atomic_load_explicit(&g_queries[li][k], memory_order_relaxed), arg);
    }
}

uint64_t dns_forward_failures(void) { return atomic_load_explicit(&g_fwd_failures, memory_order_relaxed); }

bool dns_serving(void) { return g_nls > 0; }

static void wake(void)
{
    if (g_wake >= 0)
        evq_wake(g_wake);
}

void dns_drain(uint64_t deadline_ms)
{
    atomic_store(&g_deadline, deadline_ms);
    atomic_store(&g_drain, true);
    wake();
}

void dns_halt(void)
{
    atomic_store(&g_stop, true);
    wake();
}

void dns_stop(void)
{
    if (!atomic_load(&g_drain))
        atomic_store(&g_stop, true);
    wake();
    if (g_running)
        pthread_join(g_th, NULL);
    g_running = false;
    while (g_pend)
        pend_free(g_pend);
    while (g_clients)
        client_free(g_clients);
    free_dead();
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].fd >= 0)
            close(g_ls[i].fd);
    g_nls = 0;
    if (g_ep >= 0)
        close(g_ep);
    evq_wake_close((int[2]){ g_wake_r, g_wake });
    g_ep = g_wake = g_wake_r = -1;
}
