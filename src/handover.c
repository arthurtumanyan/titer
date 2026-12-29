/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_queue.h>

#include "account.h"
#include "clientaddr.h"
#include "climit.h"
#include "ctlask.h"
#include "events.h"
#include "evq.h"
#include "feature.h"
#include "firstbytes.h"
#include "handover.h"
#include "hello.h"
#include "inthost.h"
#include "live.h"
#include "log.h"
#include "logfmt.h"
#include "nfct.h"
#include "proxy.h"
#include "quic.h"
#include "quicrelay.h"
#include "resolve.h"
#include "rules.h"
#include "upgrade.h"
#include "util.h"

enum { K_WAKE = 1, K_QUEUE, K_EVENTS, K_CTL, K_CHAN };     /* what a descriptor of the thread is */
enum { S_HELLO, S_RESOLVE, S_ANSWER, S_KERNEL, S_DROP };   /* S_DROP: a UDP flow that ended, its datagrams dropped */
#ifndef HANDOVER_BUCKETS
#define HANDOVER_BUCKETS 16384
#endif
enum { TICK_MS = 250,                   /* how often the connections not released yet are looked at */
       SWEEP_MAX_MS = 30000,            /* the longest time between two reads of the kernel's table (byte counts,
                                         * idle_timeout, ends whose event was lost) */
       FT_MS = 10000,                   /* how often to ask for the flowtables of other tables */
       SERVED_MS = 300000,              /* how long a cut flow the server knows has to be quiet with idle_timeout 0 */
       SWEEP_LOST_MS = 60000,
       HELD_BYTES = 64 << 20,           /* first bytes kept, of all connections together */
       STALLS = 1024, STALL_MS = 3600000,   /* clients whose first bytes did not come in one go: how many, how long */
       SEQ_SWEEP = 1, SEQ_GET = 2, SEQ_FT = 3 };    /* the netlink sequence numbers of the thread's questions */

/* A UDP flow until it is released: the hello, and copies of the datagrams that wait in the queue, whose Initials are held
 * against it when it is whole */
typedef struct {
    quic_hello_state hs;
    uint8_t *held[QUIC_HOLD];
    uint32_t ids[QUIC_HOLD];            /* the kernel gives each datagram an entry of its own until one of them is let go */
    size_t   len[QUIC_HOLD], bytes;
    uint8_t  retry[QUIC_CID_MAX], retry_len;    /* the server's Retry: the client starts over under this connection ID */
    bool     answered;                  /* the server has sent a Handshake packet: it has the whole hello */
} dgrams;

/* What a connection needs until it is released */
typedef struct {
    dgrams    *q;                       /* UDP */
    firstbytes fb;
    uint32_t   held_c[HANDOVER_HOLD], held_s[HANDOVER_HOLD];     /* packets in the queues, by side */
    unsigned   n_c, n_s;
    uint32_t   upto;                    /* S_ANSWER: the server's acknowledgement number that releases it */
    uint32_t   odev;                    /* the interface its bytes leave through, 0: not seen yet */
    uint32_t   sdev;                    /* the interface the server's SYN/ACK came in through, 0: none seen */
    uint64_t   ask_ms;                  /* S_HELLO without a byte: when the kernel is asked for its state again */
    uint64_t   open_ms, data_ms;        /* when it was seen established, when its first bytes came; 0: not yet */
    res_job   *res;                     /* S_RESOLVE: the lookup for connect_mismatch, */
    uint64_t   res_ms;                  /* and when it started */
    bool       counted;                 /* in g_waiting, the limit per client of these */
    bool       spoke;                   /* the client has sent data, taken or not */
    bool       served;                  /* S_DROP: allowed before, so that the server knows the flow */
    uint8_t    again;                   /* S_HELLO: segments that brought nothing new */
} pending;

typedef struct hflow {
    struct hflow *hnext;                /* hash chain */
    struct hflow *prev, *next;          /* all connections, or all not released yet */
    ct_tuple t;                         /* the client's addresses and ports, the original destination */
    uint32_t id;                        /* the kernel's id of the entry */
    uint32_t li;                        /* index of the listener */
    uint8_t  state, proto;
    bool     limit_held;                /* counted in max_connections_per_client */
    bool     ech, cmis;
    uint16_t tls;                       /* best version offered, 0: not TLS */
    uint16_t alpn_len, aref;            /* aref: account_key's choice */
    uint32_t sweep;                     /* the last sweep that saw it */
    uint8_t *alpn;                      /* wire form, or NULL */
    char    *host;                      /* or NULL */
    char     ja4[JA4_LEN + 1];
    pending *p;                         /* NULL once released */
    ruleset *rs;
    const rule_t *rule;
    uint64_t conn;                      /* for titerctl, from the connections' counter */
    uint64_t up, down, up_acct, down_acct, start_ms, last_ms;
} hflow;

static const config *g_c;
static int g_li[2][2] = { { -1, -1 }, { -1, -1 } };     /* the handover listener of TCP, UDP; of IPv4, IPv6 */
static int g_q = -1, g_ev = -1, g_ctl = -1, g_ep = -1, g_wake[2] = { -1, -1 };
static int g_chan = -1;                 /* the new process of an upgrade: the pipe from the old one, until it handed over */
static int g_give[2] = { -1, -1 };      /* the old one's pipe: the end the new process gets, and the one it writes to */
static pthread_t g_th;
static bool g_running, g_draining;
static atomic_bool g_stop, g_drain, g_giving;
static atomic_uint_fast64_t g_deadline;
static hflow *g_hash[HANDOVER_BUCKETS];
static hflow *g_kernel, *g_wait;        /* released; not released yet */
static size_t g_nkernel, g_nwait, g_held;       /* g_held: the first bytes kept, in all */
static uint8_t g_seed[16];
static climit *g_waiting;
static climit *g_udp;                   /* max_connections_per_client for UDP flows, as the quic listener counts them */
static uint32_t g_udp_max, g_udp_cap;   /* what it was set to */
static quic_hello_state g_probe;
static uint8_t g_scratch[1 << 16];
static uint8_t g_buf[1 << 17], g_table[1 << 16], g_out[1 << 16];     /* from the queues, from the table, to the queues */
static size_t g_nout;                   /* verdicts not sent yet */
static uint32_t g_sweep;                /* the number of the sweep under way or done last */
static bool g_sweeping, g_swept, g_uncounted;
/* another table has a flowtable (until the kernel has said no), it is in the log, the answer under way named one, there is
 * an answer under way */
static bool g_foreign = true, g_ft_said, g_ft_seen, g_ft_asked;
static uint64_t g_ft_ms;                /* when it was asked for */
static bool g_betrayed;                 /* a table of firewall_flowtable_trust took a connection of titer's */
static uint64_t g_betrayed_live;        /* the configuration it was named in: another one may trust again */
static uint64_t g_sweep_at, g_sweep_ms, g_tick_at, g_full_logged_ms;
static uint64_t g_rules, g_live;        /* the versions the released connections were decided by */
static struct { uint64_t key, until_ms; } g_stalls[STALLS];
static res_done_q g_resq = { .mu = PTHREAD_MUTEX_INITIALIZER, .wake = -1 };
static ctl_asked g_ask = CTL_ASKED_INIT;

const char *const handover_result_name[HR_COUNT] = { "ok", "client-closed", "denied", "bad-hello", "malformed-http",
    "internal-page", "refused", "connect-timeout", "idle-timeout", "hello-stalled", "rules-changed", "killed", "drained", "stopped" };
static atomic_uint_fast64_t g_m_total[HR_COUNT], g_m_relayed, g_m_pending, g_m_active, g_m_up, g_m_down;

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* ---- netlink ---------------------------------------------------------------- */

static void table_read(int fd, bool ev);

static int nl_open(unsigned groups)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_NETFILTER);
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK, .nl_groups = groups };
    if (fd < 0)
        return -1;
    int one = 1, size = 8 << 20;
    /* the kernel drops what does not fit: room for a burst, past net.core.rmem_max where CAP_NET_ADMIN allows it */
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof size) != 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    setsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one, sizeof one);      /* the sweeps find what was lost */
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) != 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static bool nl_send(int fd, const void *b, size_t n)
{
    struct sockaddr_nl to = { .nl_family = AF_NETLINK };
    ssize_t r;
    while ((r = sendto(fd, b, n, 0, (struct sockaddr *)&to, sizeof to)) < 0 && errno == EINTR)
        ;
    return r == (ssize_t)n;
}

/* Binds the queues on fd; 0 or an errno. EBUSY: another process has them. */
static int bind_queues(int fd)
{
    static const struct { uint16_t q; uint32_t range, maxlen; } Q[] = {
        { HQ_SYN, 256, 4096 }, { HQ_CLIENT, 0xffff, HANDOVER_PENDING * 16 }, { HQ_SERVER, 160, HANDOVER_PENDING * 16 },
        { HQ_UDP_CLIENT, 0xffff, HANDOVER_PENDING * 4 }, { HQ_UDP_SERVER, 0xffff, HANDOVER_PENDING * 4 } };
    uint8_t b[512];
    size_t n = 0;
    for (size_t i = 0; i < sizeof Q / sizeof Q[0]; i++)
        nfq_put_bind(b, sizeof b, &n, Q[i].q, Q[i].range, Q[i].maxlen, i < 3);
    if (!nl_send(fd, b, n))
        return errno;
    for (size_t acks = 0; acks < 2 * sizeof Q / sizeof Q[0];) {      /* two messages a queue */
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        uint8_t in[4096];
        if (poll(&pf, 1, 5000) != 1)
            return ETIMEDOUT;
        ssize_t k = recv(fd, in, sizeof in, 0);
        if (k < 0)
            return errno;
        int left = (int)k;
        for (struct nlmsghdr *h = (struct nlmsghdr *)in; NL_OK(h, left); h = NLMSG_NEXT(h, left))
            if (h->nlmsg_type == NLMSG_ERROR && h->nlmsg_len >= NLMSG_LENGTH(sizeof(int))) {
                int e;
                memcpy(&e, NLMSG_DATA(h), sizeof e);
                if (e)
                    return -e;
                acks++;
            }
    }
    return 0;
}

/* Another table's flowtable. Any rule of its table (OpenWrt's flow_offloading: every established connection) can put a
 * connection there as soon as its handshake is over, and its packets then go from card to card past every chain: the hello
 * past titer, or the SYN of the next connection on the same addresses. No rule of titer's own can keep a connection out. So
 * nothing is handed over while there is one, and what was is cut. The kernel tells of a new one, and all are asked for
 * once in FT_MS, since that word may get lost. */
static void ft_ask(void)
{
    uint8_t b[64];
    size_t n = 0;
    g_ft_seen = false;
    g_ft_ms = mono_ms();
    g_ft_asked = nft_put_flowtables(b, sizeof b, &n, SEQ_FT) && nl_send(g_ev, b, n);
}

/* firewall_flowtable_trust: the administrator's word that the table's rules leave titer's connections out */
static bool ft_trusted(const char *table)
{
    const config *lc = live_acquire();
    bool yes = false;
    for (uint32_t i = 0; lc && i < lc->n_fw_trust; i++)
        yes |= !strcmp(lc->fw_trust[i], table);
    live_release(lc);
    return yes && !(g_betrayed && g_betrayed_live == live_version());
}

static void ft_told(const char *table)
{
    if (ft_trusted(table))
        return;
    if (!g_ft_said)
        log_warn("handover: table %s has a flowtable (flow offloading), which can carry a connection past titer: the listener "
                 "takes every connection until it is gone", table);
    g_foreign = g_ft_said = g_ft_seen = true;
}

static void ft_answered(bool whole)
{
    g_ft_asked = false;
    if (!whole || g_ft_seen)
        return;
    if (g_ft_said)
        log_info("handover: no other table has a flowtable any more: connections are handed over again");
    g_foreign = g_ft_said = false;
}

/* What could not be sent (no memory) is kept and sent again: a packet without a verdict stays in its queue for ever. */
static void flush_verdicts(void)
{
    if (g_nout && !nl_send(g_q, g_out, g_nout))
        log_debug("handover: verdicts not sent yet: %s", strerror(errno));
    else
        g_nout = 0;
}

static void verdict(uint16_t queue, uint32_t id, uint32_t v, int label)
{
    if (!nfq_put_verdict(g_out, sizeof g_out, &g_nout, queue, id, v, label)) {
        flush_verdicts();
        if (!nfq_put_verdict(g_out, sizeof g_out, &g_nout, queue, id, v, label))
            log_warn("handover: a packet is left without a verdict: %s", strerror(errno));
    }
}

/* Takes the connection out of connection tracking (and out of the flowtable with it). Its next packet is tracked anew
 * and meets the guard of table inet titer, which answers with a reset. */
static void cut(const ct_tuple *t, uint32_t id)
{
    uint8_t b[256];
    size_t n = 0;
    flush_verdicts();                   /* in order: a verdict that lets a packet go was given before */
    if (!nfct_put_delete(b, sizeof b, &n, t, id) || !nl_send(g_ctl, b, n))
        log_warn("handover: a connection could not be cut: %s", strerror(errno));
}

/* ---- the table ---------------------------------------------------------------- */

static size_t bucket(const ct_tuple *t)
{
    return (size_t)siphash24(g_seed, t, sizeof *t) % HANDOVER_BUCKETS;
}

static hflow *find(const ct_tuple *t)
{
    for (hflow *f = g_hash[bucket(t)]; f; f = f->hnext)
        if (!memcmp(&f->t, t, sizeof *t))
            return f;
    return NULL;
}

static bool is_udp(const hflow *f) { return f->t.proto == IPPROTO_UDP; }

static int listener_of(const ct_tuple *t) { return g_li[t->proto == IPPROTO_UDP][t->family == AF_INET6]; }

static struct sockaddr_storage addr_of(const hflow *f, bool dst)
{
    struct sockaddr_storage ss = { .ss_family = f->t.family };
    const uint8_t *a = dst ? f->t.dst : f->t.src;
    uint16_t port = htons(dst ? f->t.dport : f->t.sport);
    if (f->t.family == AF_INET) {
        struct sockaddr_in *s = (struct sockaddr_in *)&ss;
        s->sin_port = port;
        memcpy(&s->sin_addr, a, 4);
    } else {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)&ss;
        s->sin6_port = port;
        memcpy(&s->sin6_addr, a, 16);
    }
    return ss;
}

static void list_add(hflow *f)
{
    hflow **l = f->p ? &g_wait : &g_kernel;
    f->prev = NULL;
    f->next = *l;
    if (*l)
        (*l)->prev = f;
    *l = f;
    ++*(f->p ? &g_nwait : &g_nkernel);
    atomic_fetch_add_explicit(f->p ? &g_m_pending : &g_m_active, 1, memory_order_relaxed);
}

static void list_del(hflow *f)
{
    *(f->prev ? &f->prev->next : f->p ? &g_wait : &g_kernel) = f->next;
    if (f->next)
        f->next->prev = f->prev;
    --*(f->p ? &g_nwait : &g_nkernel);
    atomic_fetch_sub_explicit(f->p ? &g_m_pending : &g_m_active, 1, memory_order_relaxed);
}

static void client16(const hflow *f, uint8_t a[16])
{
    struct sockaddr_storage peer = addr_of(f, false);
    sockaddr_to16(&peer, a);
}

/* the datagrams that wait forgotten (their packets have a verdict) */
static void dgrams_free(dgrams *q)
{
    for (size_t i = 0; i < QUIC_HOLD; i++) {
        free(q->held[i]);
        q->held[i] = NULL;
    }
    g_held -= q->bytes;
    q->bytes = 0;
}

static void pending_free(hflow *f)
{
    pending *p = f->p;
    if (!p)
        return;
    if (p->res)
        resolve_cancel(p->res);
    if (p->counted) {
        uint8_t a[16];
        client16(f, a);
        climit_release(g_waiting, a);
    }
    g_held -= p->fb.n;
    fb_free(&p->fb);
    if (p->q)
        dgrams_free(p->q);
    free(p->q);
    free(p);
    f->p = NULL;
}

static void limit_release(hflow *f)
{
    uint8_t a[16];
    client16(f, a);
    if (f->limit_held && is_udp(f))
        climit_release(g_udp, a);
    else if (f->limit_held)
        proxy_client_release(a);
    f->limit_held = false;
}

static bool limit_acquire(const ct_tuple *t, const uint8_t a[16], bool *held)
{
    if (t->proto != IPPROTO_UDP)
        return proxy_client_acquire(a, held);
    const config *lc = live_acquire();
    uint32_t max = lc ? lc->max_connections_per_client : 0, cap = lc ? lc->max_connections : 0;
    live_release(lc);
    if ((max != g_udp_max || cap != g_udp_cap) && climit_set(g_udp, max, cap)) {
        g_udp_max = max;
        g_udp_cap = cap;
    }
    return climit_acquire(g_udp, a, held);
}

/* The packets that wait dropped: one without a verdict would take a place in its queue for good. */
static void drop_held(hflow *f)
{
    pending *p = f->p;
    for (unsigned i = 0; p && i < p->n_c; i++)
        verdict(is_udp(f) ? HQ_UDP_CLIENT : HQ_CLIENT, p->held_c[i], NF_DROP, -1);
    for (unsigned i = 0; p && i < p->n_s; i++)
        verdict(HQ_SERVER, p->held_s[i], NF_DROP, -1);
    if (p)
        p->n_c = p->n_s = 0;
}

/* f out of the table and freed, without a record */
static void flow_free(hflow *f)
{
    list_del(f);
    pending_free(f);
    limit_release(f);
    hflow **pp = &g_hash[bucket(&f->t)];
    while (*pp != f)
        pp = &(*pp)->hnext;
    *pp = f->hnext;
    rules_release(f->rs);
    free(f->host);
    free(f->alpn);
    free(f);
}

static hflow *flow_new(const ct_tuple *t, uint32_t id, bool waits)
{
    hflow *f = calloc(1, sizeof *f);
    if (!f || (waits && !(f->p = calloc(1, sizeof *f->p))) ||
        (waits && t->proto == IPPROTO_UDP && !(f->p->q = calloc(1, sizeof *f->p->q)))) {
        if (f)
            free(f->p);
        free(f);
        return NULL;
    }
    f->t = *t;
    f->id = id;
    f->li = (uint32_t)listener_of(t);
    size_t b = bucket(t);
    f->hnext = g_hash[b];
    g_hash[b] = f;
    f->sweep = g_sweep;
    list_add(f);
    return f;
}

/* ---- records -------------------------------------------------------------------- */

static size_t record(const hflow *f, const char *result, const config *lc, const logfmt *fmt, bool json, bool nl,
                     char *line, size_t cap)
{
    char cl[CLIENTADDR_LEN], ip[CLIENTADDR_LEN], ds[64], when[32], tv[8], alpn[40];
    struct sockaddr_storage peer = addr_of(f, false), dst = addr_of(f, true);
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    clientaddr_text(&peer, true, cl, sizeof cl);
    clientaddr_text(&peer, false, ip, sizeof ip);
    sockaddr_format(&dst, ds, sizeof ds);
    hello_alpn_text(f->alpn, f->alpn_len, alpn, sizeof alpn);
    logrec r = {
        .time = when, .listener = g_c->listeners[f->li].name, .client = cl, .client_ip = ip, .dst = ds,
        .host = f->host ? f->host : "", .proto = f->proto == P_TLS ? "tls" : f->proto == P_HTTP ? "http" : f->proto == P_QUIC ? "quic"
                                             : is_udp(f) ? "udp" : "unknown",
        .result = result, .alpn = alpn, .ja4 = f->ja4, .tls = f->tls ? hello_tls_text(f->tls, tv) : NULL,
        .ech = f->tls ? f->ech : -1, .client_port = lc && lc->client_address == CA_FULL ? f->t.sport : 0,
        .rule = f->rule && f->rs ? rules_position(f->rs, f->rule) : 0, .conn = f->conn, .up = f->up, .down = f->down,
        .ms = mono_ms() - f->start_ms,
    };
    return logfmt_render(fmt, &r, json, nl, line, cap);
}

/* the bytes accounting does not hold yet, into the rows of the client and the host; end: the connection counted */
static void account_flow(hflow *f, bool end, bool denied)
{
    if (!FEAT_account || !account_enabled() || (!end && f->up == f->up_acct && f->down == f->down_acct))
        return;
    char cl[CLIENTADDR_LEN] = "", key[ACC_KEY_MAX];
    struct sockaddr_storage peer = addr_of(f, false), dst = addr_of(f, true);
    if (account_clients_enabled())
        clientaddr_text(&peer, false, cl, sizeof cl);
    if (!f->host)
        account_key(&peer, &dst, &f->aref, key, sizeof key);
    (end ? (void)account_add(f->host ? f->host : key, cl, f->up - f->up_acct, f->down - f->down_acct, denied)
         : (void)account_bytes(f->host ? f->host : key, cl, f->up - f->up_acct, f->down - f->down_acct));
    f->up_acct = f->up;
    f->down_acct = f->down;
}

/* The end of f: its record, its bytes counted. A UDP flow that is not over for its client (forget false) stays a while in
 * the state S_DROP: what the client goes on sending must not start a flow of its own, decided without the name. */
static void flow_done(hflow *f, enum handover_result res, bool forget)
{
    const char *result = handover_result_name[res];
    char line[1024];
    size_t n;
    logfmt fa, fe;
    const config *lc = live_acquire();
    if (lc)
        fa = lc->access_fmt, fe = lc->events_fmt;
    else
        logfmt_access_default(&fa), logfmt_all(&fe);
    if (access_log_enabled() && (n = record(f, result, lc, &fa, lc && lc->access_log_json, true, line, sizeof line)))
        access_log_write(line, n);
    atomic_fetch_add_explicit(&g_m_total[res], 1, memory_order_relaxed);
    account_flow(f, true, res == HR_DENIED);
    if (FEAT_events && res == HR_DENIED && events_enabled() &&
        (n = record(f, result, lc, &fe, true, false, line, EVENTS_LINE)))
        events_push(line, n);
    live_release(lc);
    drop_held(f);
    if (forget || !is_udp(f)) {
        flow_free(f);
        return;
    }
    list_del(f);
    /* the server would go on with a connection cut in the middle, without its name: new rules, titerctl kill */
    bool served = (res == HR_RULES_CHANGED || res == HR_KILLED) && (f->state == S_KERNEL || f->state == S_ANSWER);
    bool counted_ = f->p && f->p->counted;      /* a dropped flow keeps its place in the limit per client */
    if (counted_)
        f->p->counted = false;
    pending_free(f);
    f->p = calloc(1, sizeof *f->p);
    if (f->p)
        f->p->counted = counted_, f->p->served = served;
    f->state = S_DROP;
    f->last_ms = mono_ms();
    list_add(f);
    limit_release(f);
    if (!f->p)
        flow_free(f);
}

static void flow_end(hflow *f, enum handover_result res)
{
    flow_done(f, res, true);
}

/* the kernel's byte counts of f */
static void counted(hflow *f, const ct_info *i)
{
    if (!i->counted)
        return;
    if (i->bytes[0] > f->up) {
        atomic_fetch_add_explicit(&g_m_up, i->bytes[0] - f->up, memory_order_relaxed);
        f->up = i->bytes[0];
        f->last_ms = mono_ms();
    }
    if (i->bytes[1] > f->down) {
        atomic_fetch_add_explicit(&g_m_down, i->bytes[1] - f->down, memory_order_relaxed);
        f->down = i->bytes[1];
        f->last_ms = mono_ms();
    }
}

/* ---- deciding ------------------------------------------------------------------- */

static void say(const hflow *f, int level, const char *what)
{
    if (!log_enabled(level))
        return;
    char cl[CLIENTADDR_LEN], ds[64];
    struct sockaddr_storage peer = addr_of(f, false), dst = addr_of(f, true);
    clientaddr_text(&peer, true, cl, sizeof cl);
    sockaddr_format(&dst, ds, sizeof ds);
    log_msg(level, "handover %s -> %s %s: %s", cl, ds, f->host ? f->host : "-", what);
}

/* Refused: one waiting packet comes back to the chain with the label REFUSED, where nftables answers it with a reset
 * (and every later one); the others are dropped. Without a waiting packet the connection is cut. */
static void refuse(hflow *f, enum handover_result res)
{
    pending *p = f->p;
    bool told = false;
    if (is_udp(f)) {                    /* dropped, as the quic listener does: the browser goes to TCP */
        for (unsigned i = 0; i < p->n_c; i++)
            verdict(HQ_UDP_CLIENT, p->held_c[i], NF_DROP, -1);
        p->n_c = 0;
        flow_done(f, res, false);
        return;
    }
    for (unsigned i = 0; i < p->n_c; i++, told = true)
        verdict(HQ_CLIENT, p->held_c[i], i ? NF_DROP : NF_REPEAT, i ? -1 : CTL_REFUSED);
    for (unsigned i = 0; i < p->n_s; i++, told = true)
        verdict(HQ_SERVER, p->held_s[i], told ? NF_DROP : NF_REPEAT, told ? -1 : CTL_REFUSED);
    p->n_c = p->n_s = 0;
    if (!told)
        cut(&f->t, f->id);
    flow_end(f, res);
}

/* A connection of the kernel's, or one no packet waits of, ends by titer's will. */
static void stop_it(hflow *f, enum handover_result res)
{
    cut(&f->t, f->id);
    flow_done(f, res, false);
}

/* From the connections not released yet to those the kernel carries */
static void to_kernel(hflow *f)
{
    if (f->rs && rules_version(f->rs) != g_rules)
        g_rules = 0;                    /* decided by rules that have changed since: again, with all the others */
    struct sockaddr_storage peer = addr_of(f, false);
    if (FEAT_account && !is_udp(f))
        account_tcp_seen(&peer);        /* the server's acknowledgement came through the client's own handshake */
    list_del(f);
    pending_free(f);
    f->state = S_KERNEL;
    f->last_ms = mono_ms();
    list_add(f);
}

/* The kernel carries it from now on: queue and id name the packet whose verdict says so. */
static void released(hflow *f, uint16_t queue, uint32_t id)
{
    verdict(queue, id, NF_ACCEPT, CTL_RELEASED);
    to_kernel(f);
}

/* What the rules decide f by; f keeps the hello's part, so that a new rule set decides it again (decide_again). */
static void facts(const hflow *f, conn_facts *fs)
{
    *fs = (conn_facts){ .listener = g_c->listeners[f->li].name[0] ? g_c->listeners[f->li].name : NULL,
                        .minute_of_week = minute_of_week_now(), .family = f->t.family, .proto = f->proto,
                        .host = f->host, .alpn = f->alpn, .alpn_len = f->alpn_len, .ja4 = f->ja4[0] ? f->ja4 : NULL,
                        .ech = f->ech, .tls_version = f->tls, .connect_mismatch = f->cmis };
    memcpy(fs->client, f->t.src, 16);
    struct sockaddr_storage dst = addr_of(f, true);
    if (is_udp(f))
        fs->udp_port = f->t.dport;
    facts_set_dst(fs, &dst);
}

/* A client's datagram that opens a QUIC connection of its own: an Initial under the keys of its own connection ID, of any
 * length, as the relay reads it (new_connection in src/quicrelay.c). */
static bool opens_quic(const uint8_t *d, size_t n)
{
    tls_hello th;
    quic_hello_init(&g_probe);
    g_probe.any_dcid = true;
    int rc = quic_hello_feed(&g_probe, d, n, g_scratch, &th);
    return rc == QUIC_IGNORED ? g_probe.small : rc != QUIC_NOT_QUIC && rc != QUIC_UNKNOWN_VER;
}

/* Whether a client's datagram may follow the one decided by: it brings the server no other hello. */
static bool may_follow(const hflow *f, const uint8_t *d, size_t n)
{
    if (f->proto != P_QUIC)
        return !opens_quic(d, n);
    return quic_hello_again(&f->p->q->hs, d, n, g_scratch);
}

static bool allowed(const rule_t *r)
{
    const config *lc = live_acquire();
    bool allow = r ? r->verdict == V_ALLOW : lc && lc->default_verdict == V_ALLOW;
    live_release(lc);
    return allow;
}

static void finish(hflow *f, const rule_t *r)
{
    pending *p = f->p;
    int level = r && r->log ? LOG_INFO : LOG_DEBUG;
    f->rule = r;
    if (!allowed(r)) {
        say(f, level, "denied");
        refuse(f, HR_DENIED);
        return;
    }
    if (r && rule_needs_relay(r)) {
        /* the rules changed since its SYN (rules_may_relay): the client's next connection goes to the listener */
        say(f, LOG_INFO, "refused: its rule needs the relay");
        refuse(f, HR_REFUSED);
        return;
    }
    say(f, level, r ? "rule" : "default");
    f->state = S_ANSWER;
    if (is_udp(f)) {
        /* those that wait go on, the entry of the first one is the flow's from then on; another connection's do not */
        bool first = true;
        for (unsigned i = 0; i < p->n_c; i++) {
            bool ok = may_follow(f, p->q->held[i], p->q->len[i]);
            if (ok && first)
                f->id = p->q->ids[i];
            first &= !ok;
            verdict(HQ_UDP_CLIENT, p->held_c[i], ok ? NF_ACCEPT : NF_DROP, ok && f->proto == P_UDP ? CTL_PLAIN : -1);
        }
        p->n_c = 0;
        dgrams_free(p->q);
        if (f->proto == P_UDP)
            to_kernel(f);
        return;
    }
    p->upto = p->fb.base + (uint32_t)p->fb.n + p->fb.fin;
    for (unsigned i = 0; i < p->n_c; i++)
        verdict(HQ_CLIENT, p->held_c[i], NF_ACCEPT, -1);
    for (unsigned i = 0; i < p->n_s; i++)
        verdict(HQ_SERVER, p->held_s[i], NF_ACCEPT, -1);
    p->n_c = p->n_s = 0;
}

/* The lookup for connect_mismatch is back: whether the destination is among the name's addresses. */
static void checked(hflow *f, bool found, const char *failed)
{
    f->p->res = NULL;
    f->cmis = !found;
    if (!found) {
        char ds[64];
        struct sockaddr_storage dst = addr_of(f, true);
        sockaddr_format(&dst, ds, sizeof ds);
        if (failed)
            log_info("connect_mismatch: %s: the name %s could not be looked up (%s): counted as a mismatch", ds, f->host,
                     failed);
        else
            log_info("connect_mismatch: %s is not an address of %s", ds, f->host);
    }
    conn_facts fs;
    facts(f, &fs);
    finish(f, f->rs ? rules_match(f->rs, &fs) : NULL);
}

/* The lookup started; false (logged) when it cannot be. */
static bool look_up(hflow *f)
{
    res_job *j = calloc(1, sizeof *j);
    if (!j)
        return false;
    struct sockaddr_storage dst = addr_of(f, true);
    j->owner = f;
    j->done = &g_resq;
    snprintf(j->host, sizeof j->host, "%s", f->host);
    j->port = f->t.dport;
    j->match = true;
    sockaddr_to16(&dst, j->want);
    if (!resolve_submit(j)) {
        free(j);
        log_info("cannot resolve %s now: the resolver is busy", f->host);
        return false;
    }
    f->p->res = j;
    f->p->res_ms = mono_ms();
    f->state = S_RESOLVE;
    return true;
}

/* What the hello says, kept for the decision and the records: th of TLS or QUIC (or NULL), the host's name (or NULL).
 * False: out of memory. */
static bool learn(hflow *f, const tls_hello *th, const char *host)
{
    if (host && !(f->host = xstrdup(host)))
        return false;
    if (!th)
        return true;
    f->ech = th->has_ech;
    f->tls = th->best_version;
    if (th->has_alpn && th->alpn_len) {
        if (!(f->alpn = malloc(th->alpn_len)))
            return false;
        memcpy(f->alpn, th->alpn, th->alpn_len);
        f->alpn_len = th->alpn_len;
    }
    if (FEAT_ja4)
        ja4_compute(th, f->ja4);
    return true;
}

/* The hello is read: refused by itself (res), else the rules decide. */
static void decide(hflow *f, const tls_hello *th, const char *host, enum handover_result res)
{
    const config *lc = live_acquire();
    bool internal = host && inthost_kind(lc, host);
    live_release(lc);
    bool mem = learn(f, th, host);
    if (res != HR_OK || internal || !mem) {
        /* one of the router's own names at another address: titer's listeners serve them, no server does */
        refuse(f, internal ? HR_INTERNAL_PAGE : !mem ? HR_REFUSED : res);
        return;
    }
    f->rs = rules_acquire();
    conn_facts fs;
    facts(f, &fs);
    fs.cm_unknown = f->host && rules_have_cmismatch(f->rs);
    bool need = false;
    const rule_t *r = f->rs ? rules_match_dst(f->rs, &fs, &need) : NULL;
    if (!need)
        finish(f, r);
    else if (!look_up(f))
        checked(f, false, "resolve-failed");
}

/* Reads the first bytes, and decides when they tell enough. done: hello_timeout has passed. */
static void read_hello(hflow *f, bool done)
{
    static hello_info h;                /* the thread's alone */
    pending *p = f->p;
    if (is_udp(f)) {                    /* a hello never whole */
        if (done) {
            f->proto = P_QUIC;
            decide(f, NULL, NULL, HR_BAD_HELLO);
        }
        return;
    }
    const config *lc = live_acquire();
    size_t max = lc ? lc->hello_max : 0;
    live_release(lc);
    done |= p->fb.fin || p->fb.n >= max;
    enum hello_kind k = hello_read_bytes(p->fb.b, p->fb.n < max ? p->fb.n : max, max, done, p->fb.fin, &h);
    if (k == HELLO_MORE)
        return;
    f->proto = h.proto;
    decide(f, k == HELLO_TLS ? &h.th : NULL,
           k == HELLO_TLS && h.th.sni_valid ? h.th.sni : k == HELLO_HTTP && h.hr.host_valid ? h.hr.host : NULL,
           k != HELLO_REFUSED ? HR_OK : !strcmp(h.result, "malformed-http") ? HR_MALFORMED_HTTP : HR_BAD_HELLO);
}

/* After a reload: every connection decided before by the new rules, at this time. One they deny, or whose rule now needs the
 * relay, is cut. */
static void decide_again(void)
{
    uint64_t rv = rules_current_version(), lv = live_version();
    if (rv == g_rules && lv == g_live)
        return;
    g_rules = rv;
    g_live = lv;
    ruleset *rs = rules_acquire();
    unsigned n = 0;
    for (hflow *f = g_kernel ? g_kernel : g_wait, *nx; rs && f; f = nx) {
        nx = f->next ? f->next : f->p ? NULL : g_wait;
        if (f->p && f->state != S_ANSWER)
            continue;                   /* not decided yet */
        conn_facts fs;
        facts(f, &fs);
        rules_release(f->rs);
        f->rs = rules_retain(rs);
        f->rule = rules_match(rs, &fs);
        if (allowed(f->rule) && !(f->rule && rule_needs_relay(f->rule)))
            continue;
        stop_it(f, HR_RULES_CHANGED);
        n++;
    }
    rules_release(rs);
    if (n)
        log_info("handover: %u connection(s) cut: the new rules do not hand them over (access log result rules-changed)", n);
}

/* A client sends a hello longer than its first flight, or one it writes in small pieces, only as the server acknowledges
 * it, and the server sees nothing of it before titer has it whole. Such a connection is refused, and the client's next
 * ones to the same place go to the listener, which acknowledges what it reads. */
static uint64_t stall_key(const ct_tuple *t)
{
    ct_tuple k = *t;
    k.sport = 0;
    return siphash24(g_seed, &k, sizeof k) | 1;
}

static void to_listener(hflow *f, enum handover_result res, const char *what)
{
    uint64_t k = stall_key(&f->t);
    g_stalls[k / 2 % STALLS].key = k;
    g_stalls[k / 2 % STALLS].until_ms = mono_ms() + STALL_MS;
    say(f, LOG_INFO, what);
    refuse(f, res);
}

static void stalled(hflow *f)
{
    to_listener(f, HR_HELLO_STALLED, "refused: its first bytes come only as they are acknowledged; the next connection goes "
                                     "to the listener");
}

static bool stalled_before(const ct_tuple *t)
{
    uint64_t k = stall_key(t);
    return g_stalls[k / 2 % STALLS].key == k && mono_ms() < g_stalls[k / 2 % STALLS].until_ms;
}

/* ---- packets ---------------------------------------------------------------------- */

/* A new connection, of the protocols protos as its hello may say: titer reads it, or NULL: the listener takes it, for a rule
 * may need the relay, or there is no room. */
static hflow *take(const ct_info *ct, uint8_t protos)
{
    hflow probe = { .t = ct->t, .li = (uint32_t)listener_of(&ct->t) };
    if (g_draining || g_foreign || listener_of(&ct->t) < 0)
        return NULL;
    conn_facts fs;
    bool need_dst, need_hello, udp = is_udp(&probe);
    facts(&probe, &fs);
    fs.early = true;
    ruleset *rs = rules_acquire();
    const rule_t *r = rs ? rules_match_early(rs, &fs, &need_dst, &need_hello) : NULL;
    /* TCP denied whatever it says: the listener answers it with titer's page or alert */
    bool relay = !rs || (!udp && !need_hello && !allowed(r)) || rules_may_relay(rs, &fs, protos);
    rules_release(rs);
    if (relay)
        return NULL;
    const config *lc = live_acquire();
    bool room = g_nwait < HANDOVER_PENDING && (!lc || !lc->max_connections || g_nwait + g_nkernel < lc->max_connections);
    live_release(lc);
    uint8_t a[16];
    hflow *f = NULL;
    bool held = false, waits = false;
    client16(&probe, a);
    room = room && climit_acquire(g_waiting, a, &waits) && limit_acquire(&ct->t, a, &held);
    if (room && (f = flow_new(&ct->t, ct->id, true))) {
        f->limit_held = held;
        f->p->counted = waits;
        f->start_ms = f->last_ms = mono_ms();
        f->p->ask_ms = f->start_ms + 1000;
        f->conn = proxy_next_id();
        if (udp)
            quic_hello_init(&f->p->q->hs);
        return f;
    }
    if (held)
        (udp ? climit_release(g_udp, a) : proxy_client_release(a));
    if (waits)
        climit_release(g_waiting, a);
    if (!room && mono_ms() - g_full_logged_ms >= 10000) {
        g_full_logged_ms = mono_ms();
        log_warn("handover: no room for another connection (%zu not decided yet, %zu in the kernel; limits: %d, %d per "
                 "client, max_connections, max_connections_per_client): the listener takes it", g_nwait, g_nkernel,
                 HANDOVER_PENDING, HANDOVER_PENDING_CLIENT);
    }
    return NULL;
}

/* The client's SYN. The answer without a label leaves the connection to the listener. */
static void on_syn(const nfq_packet *k)
{
    tcp_seg s;
    if (!k->has_ct || k->ct.t.proto != IPPROTO_TCP) {
        verdict(HQ_SYN, k->id, NF_ACCEPT, -1);
        return;
    }
    hflow *f = find(&k->ct.t);
    bool confirmed = k->ct.status & IPS_CONFIRMED, read = tcp_read(k->data, k->len, k->full, &s);
    if (read && f && f->p && f->state != S_ANSWER && s.seq + 1 == f->p->fb.base && !s.dlen &&
        (!confirmed || f->id == k->ct.id)) {
        verdict(HQ_SYN, k->id, NF_ACCEPT, CTL_INLINE);  /* sent again */
        return;
    }
    if (f) {                            /* a new connection of the same addresses and ports */
        flow_end(f, f->p ? HR_CLIENT_CLOSED : HR_OK);
        f = NULL;
    }
    if (ct_label_test(&k->ct.labels, CTL_INLINE)) {
        /* on an entry titer has decided already, or on one it does not know, or a SYN whose header it cannot read (behind
         * IPv6 options longer than the queue copies): dropped with the entry, and the next SYN starts over */
        verdict(HQ_SYN, k->id, NF_DROP, -1);
        cut(&k->ct.t, k->ct.id);
        return;
    }
    if (k->ct.status & IPS_CONFIRMED) { /* the listener has it since its first SYN */
        verdict(HQ_SYN, k->id, NF_ACCEPT, -1);
        return;
    }
    f = !read || s.dlen || s.fastopen || stalled_before(&k->ct.t) ? NULL : take(&k->ct, P_TLS | P_HTTP);
    if (f)
        f->p->fb.base = s.seq + 1;
    else
        atomic_fetch_add_explicit(&g_m_relayed, 1, memory_order_relaxed);
    verdict(HQ_SYN, k->id, NF_ACCEPT, f ? CTL_INLINE : -1);
}

/* A UDP flow's first datagram, and those that follow until one of them is let go */
static void on_first(const nfq_packet *k)
{
    hflow *f = find(&k->ct.t);
    if (f && f->state == S_DROP) {
        f->last_ms = mono_ms();
        verdict(HQ_SYN, k->id, NF_DROP, -1);
        return;
    }
    /* one of a flow the kernel carries (its entry's end would have been read before this): taken apart from its flow, since
     * it came before the entry was there; it joins it */
    if (!f && !(f = take(&k->ct, P_QUIC | P_UDP)))
        atomic_fetch_add_explicit(&g_m_relayed, 1, memory_order_relaxed);
    verdict(HQ_SYN, k->id, NF_ACCEPT, f ? CTL_INLINE : -1);
}

/* The connection of a packet from the forward chain. One titer does not know (another titer's before it) is refused. */
static hflow *known(const nfq_packet *k)
{
    hflow *f = k->has_ct ? find(&k->ct.t) : NULL;
    if (f && f->id == k->ct.id)
        return f;
    bool again = k->has_ct && !ct_label_test(&k->ct.labels, CTL_REFUSED);
    verdict(k->queue, k->id, again ? NF_REPEAT : NF_DROP, again ? CTL_REFUSED : -1);
    return NULL;
}

static void on_client(const nfq_packet *k)
{
    hflow *f = known(k);
    if (!f)
        return;
    pending *p = f->p;
    tcp_seg s;
    if (!p) {                           /* on its way here when the connection was released */
        verdict(HQ_CLIENT, k->id, NF_ACCEPT, -1);
        return;
    }
    if (!tcp_read(k->data, k->len, k->full, &s) || (s.flags & (TH_SYN_ | TH_RST_)) || !(s.flags & TH_ACK_) ||
        (s.dlen && !s.data)) {
        verdict(HQ_CLIENT, k->id, NF_DROP, -1);
        return;
    }
    if (!p->odev)
        p->odev = k->out;
    bool fin = s.flags & TH_FIN_;
    if (!s.dlen && !fin) {              /* an acknowledgement alone */
        verdict(HQ_CLIENT, k->id, NF_ACCEPT, -1);
        return;
    }
    if (p->sdev != p->odev) {
        /* no SYN/ACK came from where the server is: the client may have made one, and the server have another connection
         * of these addresses, whose first bytes these are not. The listener has no such doubt */
        p->held_c[p->n_c++] = k->id;
        to_listener(f, HR_REFUSED, "refused: the server's answer to its SYN came another way than its packets take; the next "
                                   "connection goes to the listener");
        return;
    }
    p->spoke = true;
    enum fb_answer a;
    if (s.flags & TH_URG_) {            /* urgent data is read out of line or not at all: two readings */
        a = FB_DIFFERS;
    } else if (f->state == S_ANSWER) {
        /* decided: the bytes it was decided by stay the same until the server has them, what follows goes on */
        uint32_t off = s.seq - p->fb.base;
        size_t n = off < p->fb.n ? (p->fb.n - off < s.dlen ? p->fb.n - off : s.dlen) : 0;
        a = (int32_t)off < 0 ? FB_AHEAD : p->fb.fin && s.dlen > n ? FB_DIFFERS     /* data after the end */
            : n ? fb_add(&p->fb, s.seq, s.data, n, false, p->fb.n) : FB_OLD;
        if (a == FB_OLD) {
            verdict(HQ_CLIENT, k->id, NF_ACCEPT, -1);
            return;
        }
    } else {
        const config *lc = live_acquire();
        size_t had = p->fb.n;
        /* a segment may hold more than the hello: what goes on with it is read in one piece */
        a = g_held + s.dlen > HELD_BYTES ? FB_AHEAD
            : fb_add(&p->fb, s.seq, s.data, s.dlen, fin, (lc ? lc->hello_max : 0) + sizeof g_buf);
        g_held += p->fb.n - had;
        live_release(lc);
    }
    if (a == FB_OLD || a == FB_AHEAD) { /* the first copy waits already; or bytes are missing (or there is no room now),
                                         * and the client sends all of it again */
        verdict(HQ_CLIENT, k->id, NF_DROP, -1);
        if (a == FB_OLD && f->state == S_HELLO && ++p->again >= 2)
            stalled(f);                 /* the client waits for an acknowledgement of what titer has */
        return;
    }
    if (a != FB_NEW || p->n_c == HANDOVER_HOLD) {
        say(f, LOG_INFO, a == FB_DIFFERS ? "refused: bytes sent again differ, or urgent data" : "refused: too many segments before the decision");
        if (p->n_c == HANDOVER_HOLD)
            verdict(HQ_CLIENT, k->id, NF_DROP, -1);
        else
            p->held_c[p->n_c++] = k->id;
        refuse(f, HR_BAD_HELLO);
        return;
    }
    p->held_c[p->n_c++] = k->id;
    if (!p->data_ms)
        p->data_ms = mono_ms();
    if (f->state == S_HELLO)
        read_hello(f, false);
}

static void on_server(const nfq_packet *k)
{
    hflow *f = known(k);
    if (!f)
        return;
    pending *p = f->p;
    tcp_seg s;
    if (!p) {
        verdict(HQ_SERVER, k->id, NF_ACCEPT, -1);
    } else if (!tcp_read(k->data, k->len, k->full, &s)) {
        verdict(HQ_SERVER, k->id, NF_DROP, -1);
    } else if ((s.flags & (TH_SYN_ | TH_ACK_)) == (TH_SYN_ | TH_ACK_)) {
        if (s.ack == p->fb.base)
            p->sdev = k->in;
        verdict(HQ_SERVER, k->id, NF_ACCEPT, -1);
    } else if (f->state == S_ANSWER) {
        /* an acknowledgement proves what the server has only where the connection's bytes went: a client could send one
         * in the server's name from its own side */
        if ((s.flags & TH_ACK_) && (int32_t)(s.ack - p->upto) >= 0 && p->sdev == k->in)
            released(f, HQ_SERVER, k->id);
        else
            verdict(HQ_SERVER, k->id, NF_ACCEPT, -1);
    } else if (!s.dlen && !(s.flags & TH_FIN_)) {
        verdict(HQ_SERVER, k->id, NF_ACCEPT, -1);
    } else if (p->n_s < HANDOVER_HOLD) {        /* a server that speaks first: nothing of it before the decision */
        p->held_s[p->n_s++] = k->id;
    } else {
        verdict(HQ_SERVER, k->id, NF_DROP, -1);
    }
}

/* A UDP flow's packet from the forward chain: its flow and the datagram. NULL: dropped here. */
static hflow *known_udp(const nfq_packet *k, const uint8_t **d, size_t *n)
{
    hflow *f = k->has_ct ? find(&k->ct.t) : NULL;
    *d = udp_read(k->data, k->len, k->full, n);
    bool confirmed = k->ct.status & IPS_CONFIRMED;
    if (f && f->state == S_DROP) {
        f->last_ms = mono_ms();
    } else if (f && !f->p && confirmed && f->id != k->ct.id) {  /* another entry, and the end of the flow's was not told */
        flow_end(f, HR_OK);
        f = NULL;
    } else if (f && *d) {
        if (confirmed)
            f->id = k->ct.id;
        return f;
    }
    verdict(k->queue, k->id, NF_DROP, -1);
    if (!f && k->has_ct && confirmed)
        cut(&k->ct.t, k->ct.id);        /* another titer's before this one */
    return NULL;
}

/* A client's datagram: before the decision all of them, then those until the server has the whole hello and the client its
 * answer; of a flow the kernel carries, those that may open another connection (long headers). */
static void on_udp_client(const nfq_packet *k)
{
    const uint8_t *d;
    size_t n;
    hflow *f = known_udp(k, &d, &n);
    if (!f)
        return;
    pending *p = f->p;
    unsigned types = quic_packets(d, n);
    if (!p) {
        bool other = opens_quic(d, n);
        /* a client that has answered the handshake sends no Initial any more (RFC 9001 section 4.9.1) */
        bool ok = !other && (f->proto != P_QUIC || !(types & (QUIC_P_INITIAL | QUIC_P_OTHER)));
        verdict(HQ_UDP_CLIENT, k->id, ok ? NF_ACCEPT : NF_DROP, -1);
        if (other) {                    /* the client sends it again, as a flow of its own */
            cut(&f->t, f->id);
            flow_end(f, HR_OK);
        }
        return;
    }
    dgrams *q = p->q;
    if (!p->odev)
        p->odev = k->out;
    f->last_ms = mono_ms();
    if (f->state == S_ANSWER) {
        if (!may_follow(f, d, n))
            verdict(HQ_UDP_CLIENT, k->id, NF_DROP, -1);
        else if (q->answered && (types & QUIC_P_HANDSHAKE || (n && !(d[0] & 0x80))))
            released(f, HQ_UDP_CLIENT, k->id);
        else
            verdict(HQ_UDP_CLIENT, k->id, NF_ACCEPT, -1);
        return;
    }
    /* after a Retry the Initials under the connection ID before are of no use to the server, and not of the hello to read */
    bool stale = q->retry_len && !(n >= 6u + q->retry_len && d[5] == q->retry_len && !memcmp(d + 6, q->retry, q->retry_len));
    bool full = p->n_c == QUIC_HOLD || q->bytes + n > QUIC_HOLD_BYTES;
    uint8_t *copy = stale || full || g_held + n > HELD_BYTES ? NULL : malloc(n ? n : 1);
    if (!copy) {
        verdict(HQ_UDP_CLIENT, k->id, NF_DROP, -1);
        if (full && !stale && f->state == S_HELLO)
            read_hello(f, true);
        return;
    }
    memcpy(copy, d, n);
    q->held[p->n_c] = copy;
    q->len[p->n_c] = n;
    q->ids[p->n_c] = k->ct.id;
    p->held_c[p->n_c++] = k->id;
    q->bytes += n;
    g_held += n;
    if (!p->data_ms)
        p->data_ms = mono_ms();
    if (f->state != S_HELLO)
        return;
    tls_hello th;
    int rc = quic_hello_feed(&q->hs, d, n, g_scratch, &th);
    if (rc == QUIC_MORE || rc == QUIC_IGNORED)
        return;
    f->proto = rc == QUIC_OK || q->hs.version || q->retry_len ? P_QUIC : P_UDP;
    decide(f, rc == QUIC_OK ? &th : NULL, rc == QUIC_OK && th.sni_valid ? th.sni : NULL,
           rc != QUIC_OK && f->proto == P_QUIC ? HR_BAD_HELLO : HR_OK);
}

/* The server's datagrams until the flow is released. */
static void on_udp_server(const nfq_packet *k)
{
    const uint8_t *d;
    size_t n;
    hflow *f = known_udp(k, &d, &n);
    if (!f)
        return;
    pending *p = f->p;
    /* nothing answers what was not let go, and one that comes from the client's side is not the server's */
    bool ok = !p || (f->state == S_ANSWER && (!p->odev || p->odev == k->in));
    verdict(HQ_UDP_SERVER, k->id, ok ? NF_ACCEPT : NF_DROP, -1);
    if (!p || !ok)
        return;
    f->last_ms = mono_ms();
    dgrams *q = p->q;
    uint8_t scid[QUIC_CID_MAX];
    size_t sl = q->answered || q->retry_len ? 0 : quic_retry_scid(d, n, scid);
    if (sl) {
        /* the server has kept nothing and the client sends its hello again under this connection ID (RFC 9000 section
         * 17.2.5): read and decided anew */
        q->retry_len = (uint8_t)sl;
        memcpy(q->retry, scid, sl);
        quic_hello_init(&q->hs);
        q->hs.any_dcid = true;
        rules_release(f->rs);
        f->rs = NULL;
        f->rule = NULL;
        free(f->host);
        free(f->alpn);
        f->host = NULL;
        f->alpn = NULL;
        f->alpn_len = 0;
        f->state = S_HELLO;
        p->data_ms = mono_ms();
    } else if (quic_packets(d, n) & QUIC_P_HANDSHAKE) {
        q->answered = true;
    }
}

static void queue_read(void)
{
    for (int i = 0; i < 256; i++) {
        ssize_t n = recv(g_q, g_buf, sizeof g_buf, 0);
        if (n < 0)
            break;
        int left = (int)n;
        bool ends = false;
        for (struct nlmsghdr *h = (struct nlmsghdr *)g_buf; NL_OK(h, left); h = NLMSG_NEXT(h, left)) {
            nfq_packet k;
            if (!nfq_read(h, &k))
                continue;
            if (k.queue == HQ_SYN && !ends) {
                /* the kernel tells an entry's end before it takes a new one of the same addresses, often with the same
                 * id: read now, the end is the old one's */
                table_read(g_ev, true);
                ends = true;
            }
            if (k.queue == HQ_SYN)
                (k.has_ct && k.ct.t.proto == IPPROTO_UDP ? on_first : on_syn)(&k);
            else if (k.queue == HQ_UDP_CLIENT)
                on_udp_client(&k);
            else if (k.queue == HQ_UDP_SERVER)
                on_udp_server(&k);
            else if (k.queue == HQ_CLIENT)
                on_client(&k);
            else
                on_server(&k);
        }
    }
    flush_verdicts();
}

/* ---- the kernel's table -------------------------------------------------------------- */

/* The state of a connection that has sent nothing (asked by tick): established, its hello_timeout runs. */
static void on_state(const ct_info *i)
{
    hflow *f = find(&i->t);
    if (f && f->id == i->id && f->p && !f->p->open_ms && i->tcp_state >= TCP_CONNTRACK_ESTABLISHED)
        f->p->open_ms = mono_ms();
}

/* One entry of a sweep */
static void on_entry(const ct_info *i)
{
    if (!ct_label_test(&i->labels, CTL_INLINE))
        return;
    hflow *f = find(&i->t);
    if (f && is_udp(f) && f->p && f->state != S_DROP)
        f->id = i->id;                  /* the entry of the datagram that was let go first */
    if (!f || f->id != i->id) {
        /* handed over by a titer that is gone; one titer has refused answers by its label until it ends */
        if (!ct_label_test(&i->labels, CTL_REFUSED))
            cut(&i->t, i->id);
        return;
    }
    f->sweep = g_sweep;
    if (i->status & IPS_OFFLOAD && (f->p || is_udp(f) || !g_c->n_fw_flow)) {    /* not by titer's own flowtable */
        log_warn("handover: the flowtable of another table has taken a connection of titer's: the tables of "
                 "firewall_flowtable_trust are not trusted until the next reload (their rules need ct label %d accept ahead "
                 "of flow add)", CTL_INLINE);
        g_betrayed = true;
        g_betrayed_live = live_version();
        cut(&i->t, i->id);
        flow_end(f, HR_REFUSED);
        ft_ask();
        return;
    }
    g_uncounted |= !i->counted;
    if (i->counted && i->bytes[0] == f->up && i->bytes[1] == f->down && ct_label_test(&i->labels, CTL_ENDED) &&
        ct_label_test(&i->labels, CTL_ENDED + 1)) {     /* both sides closed, and quiet since the last sweep */
        cut(&i->t, i->id);
        flow_end(f, HR_OK);
        return;
    }
    counted(f, i);
    account_flow(f, false, false);
}

static void sweep_start(void)
{
    uint8_t b[64];
    size_t n = 0;
    g_sweeping = nfct_put_dump(b, sizeof b, &n, SEQ_SWEEP) && nl_send(g_ctl, b, n);
    g_sweep_ms = mono_ms();
    if (g_sweeping)
        g_sweep++;
}

static void sweep_end(bool whole)
{
    static bool said;
    const config *lc = live_acquire();
    uint64_t idle = lc ? lc->idle_timeout_ms : 0, now = mono_ms();
    live_release(lc);
    g_sweeping = false;
    unsigned lost = 0;
    if (g_uncounted && !said) {
        said = true;
        log_warn("handover: the kernel does not count the bytes of connections (net.netfilter.nf_conntrack_acct is 0, "
                 "titer system apply sets it): idle_timeout and the byte counts do not cover them");
    }
    for (hflow *f = g_kernel, *nx; f; f = nx) {
        nx = f->next;
        if (whole && g_sweep - f->sweep >= 2) {     /* gone in two sweeps: its end was not told */
            flow_end(f, HR_OK);
            lost++;
        } else if (idle && !g_uncounted && now - f->last_ms >= idle) {
            cut(&f->t, f->id);
            flow_end(f, HR_IDLE_TIMEOUT);
        }
    }
    if (lost)
        log_debug("handover: %u end(s) found by a sweep", lost);
    g_uncounted = false;
    g_swept = true;
    /* often while the table is small (the kernel gives up entries whose time is over when they are read, which is how an
     * end is told soon), at most a fiftieth of the time when it is large */
    uint64_t every = 50 * (now - g_sweep_ms), most = idle && idle / 4 < SWEEP_MAX_MS ? idle / 4 : SWEEP_MAX_MS;
    every = every > most ? most : every;
    g_sweep_at = now + (every < 1000 ? 1000 : every);
}

/* Entries, states and ends, from the socket of the questions (ev false) or the one of the events */
static void table_read(int fd, bool ev)
{
    for (int i = 0; i < 256; i++) {
        ssize_t n = recv(fd, g_table, sizeof g_table, 0);
        if (n < 0)
            return;
        int left = (int)n;
        for (struct nlmsghdr *h = (struct nlmsghdr *)g_table; NL_OK(h, left); h = NLMSG_NEXT(h, left)) {
            if (h->nlmsg_type == NLMSG_DONE || h->nlmsg_type == NLMSG_ERROR) {
                /* interrupted by a change of the table's size: entries may be missing, none counts as gone */
                bool whole = h->nlmsg_type == NLMSG_DONE && !(h->nlmsg_flags & NLM_F_DUMP_INTR);
                if (!ev && h->nlmsg_seq == SEQ_SWEEP && g_sweeping)
                    sweep_end(whole);
                else if (ev && h->nlmsg_seq == SEQ_FT && g_ft_asked)
                    ft_answered(whole);
                continue;
            }
            if (h->nlmsg_len < NLMSG_SPACE(sizeof(struct nfgenmsg)))
                continue;
            const struct nfgenmsg *g = NLMSG_DATA(h);
            const void *attrs = (const char *)g + NLMSG_ALIGN(sizeof *g);
            int len = (int)h->nlmsg_len - NLMSG_SPACE(sizeof *g);
            if (h->nlmsg_type == ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWFLOWTABLE)) {
                const char *table = nft_foreign_flowtable(attrs, len, g->nfgen_family);
                if (table)
                    ft_told(table);
                continue;
            }
            ct_info c;
            if (h->nlmsg_type >> 8 != NFNL_SUBSYS_CTNETLINK || !nfct_read(attrs, len, g->nfgen_family, &c))
                continue;
            if (!ev) {
                (h->nlmsg_seq == SEQ_SWEEP ? on_entry : on_state)(&c);
                continue;
            }
            hflow *f = (h->nlmsg_type & 0xff) == IPCTNL_MSG_CT_DELETE ? find(&c.t) : NULL;
            if (f && f->id == c.id && f->state != S_DROP) {
                counted(f, &c);
                flow_end(f, f->p ? HR_CLIENT_CLOSED : HR_OK);
            }
        }
    }
}

/* ---- a binary upgrade ------------------------------------------------------------------ */

/* One connection from the old process to the new one: this block, then host, alpn, the first bytes and the numbers of the
 * packets that wait in the queues, which go with their socket: nothing is dropped. After the last connection a block
 * without a state (GIVE_END). Both processes run on one machine; the version tells a layout of another build apart. */
enum { GIVE_VERSION = 1, GIVE_END = 255 };
typedef struct {
    uint32_t version, size;
    ct_tuple t;
    uint32_t id, base, upto, odev, sdev;
    uint8_t  state, proto;
    bool     ech, cmis, fin, spoke;
    uint16_t tls, host_len, alpn_len;
    uint32_t fb_len, n_c, n_s;
    char     ja4[JA4_LEN + 1];
    uint64_t conn, up, down, up_acct, down_acct, start_ms, last_ms, open_ms, data_ms;
} given;

static bool give_bytes(const void *d, size_t n)
{
    for (size_t at = 0; at < n;) {
        ssize_t k = write(g_give[1], (const char *)d + at, n - at);
        if (k < 0 && errno != EINTR)
            return false;               /* the new process closed it, or is gone */
        at += k > 0 ? (size_t)k : 0;
    }
    return true;
}

static bool give_one(const hflow *f)
{
    given g;
    memset(&g, 0, sizeof g);
    g.version = GIVE_VERSION;
    g.size = sizeof g;
    g.t = f->t;
    g.id = f->id;
    g.state = f->state;
    g.proto = f->proto;
    g.ech = f->ech;
    g.cmis = f->cmis;
    g.tls = f->tls;
    memcpy(g.ja4, f->ja4, sizeof g.ja4);
    g.conn = f->conn;
    g.up = f->up;
    g.down = f->down;
    g.up_acct = f->up_acct;
    g.down_acct = f->down_acct;
    g.start_ms = f->start_ms;
    g.last_ms = f->last_ms;
    const pending *p = f->p;
    if (p) {
        g.base = p->fb.base;
        g.fin = p->fb.fin;
        g.fb_len = (uint32_t)p->fb.n;
        g.upto = p->upto;
        g.odev = p->odev;
        g.sdev = p->sdev;
        g.open_ms = p->open_ms;
        g.data_ms = p->data_ms;
        g.spoke = p->spoke;
        g.n_c = p->n_c;
        g.n_s = p->n_s;
    }
    if (p && f->state != S_ANSWER && f->state != S_DROP) {      /* not decided: the new process reads the bytes again */
        g.state = S_HELLO;
    } else {
        g.host_len = f->host ? (uint16_t)strlen(f->host) : 0;
        g.alpn_len = f->alpn_len;
    }
    return give_bytes(&g, sizeof g) && give_bytes(f->host, g.host_len) && give_bytes(f->alpn, g.alpn_len) &&
           (!p || (give_bytes(p->fb.b, g.fb_len) && give_bytes(p->held_c, g.n_c * sizeof p->held_c[0]) &&
                   give_bytes(p->held_s, g.n_s * sizeof p->held_s[0])));
}

/* A UDP flow not released yet, at an upgrade: its client sends its hello again after a moment, to the new process. */
static void start_over(hflow *f)
{
    for (unsigned i = 0; i < f->p->n_c; i++)
        verdict(HQ_UDP_CLIENT, f->p->held_c[i], NF_DROP, -1);
    cut(&f->t, f->id);
}

/* The old process: every connection to the new one, which reads the queues from then on. False: the new one takes
 * nothing (it has no handover listener): the connections drain here. */
static bool give_all(void)
{
    size_t n = 0;
    bool ok = true;
    hflow *const lists[] = { g_kernel, g_wait };
    given end = { .version = GIVE_VERSION, .size = sizeof end, .state = GIVE_END };
    flush_verdicts();
    for (int l = 0; l < 2; l++)
        for (const hflow *f = lists[l]; f && ok; f = f->next)
            if (!f->p || !is_udp(f) || f->p->served) {
                ok = give_one(f);
                n++;
            }
    if (!ok || !give_bytes(&end, sizeof end)) {
        log_info("handover: the new titer takes no connections over: %zu drain here", g_nkernel + g_nwait);
        return false;
    }
    while (g_kernel)
        flow_free(g_kernel);
    while (g_wait) {
        if (is_udp(g_wait))
            start_over(g_wait);
        flow_free(g_wait);
    }
    flush_verdicts();
    log_info("handover: %zu connection(s) handed to the new titer", n);
    return true;
}

static bool take_bytes(void *d, size_t n)
{
    for (size_t at = 0; at < n;) {
        ssize_t k = read(g_chan, (char *)d + at, n - at);
        if (k == 0 || (k < 0 && errno != EINTR))
            return false;
        at += k > 0 ? (size_t)k : 0;
    }
    return true;
}

/* The new process: one connection from the old one. False when it was the last, or the old one is gone, or its build is
 * another one (the first sweep cuts what this one does not know). */
static bool take_one(size_t *n)
{
    given g;
    if (!take_bytes(&g, sizeof g) || g.version != GIVE_VERSION || g.size != sizeof g ||
        (g.t.proto == IPPROTO_UDP ? g.state != S_KERNEL && g.state != S_DROP : g.state > S_KERNEL || g.state == S_RESOLVE) ||
        g.host_len > TITER_HOST_MAX || g.fb_len > 2 * sizeof g_buf || g.n_c > HANDOVER_HOLD || g.n_s > HANDOVER_HOLD)
        return false;
    char *host = g.host_len ? calloc(1, g.host_len + 1u) : NULL;
    uint8_t *alpn = g.alpn_len ? malloc(g.alpn_len) : NULL, *fb = g.fb_len ? malloc(g.fb_len) : NULL;
    pending w = { .n_c = g.n_c, .n_s = g.n_s };
    if ((g.host_len && !host) || (g.alpn_len && !alpn) || (g.fb_len && !fb) || !take_bytes(host, g.host_len) ||
        !take_bytes(alpn, g.alpn_len) || !take_bytes(fb, g.fb_len) ||
        !take_bytes(w.held_c, g.n_c * sizeof w.held_c[0]) || !take_bytes(w.held_s, g.n_s * sizeof w.held_s[0])) {
        free(host);
        free(alpn);
        free(fb);
        return false;
    }
    hflow *f = listener_of(&g.t) >= 0 && !find(&g.t) ? flow_new(&g.t, g.id, g.state != S_KERNEL) : NULL;
    if (!f || (fb && !f->p)) {          /* a family without a handover listener now: cut by the first sweep */
        for (unsigned i = 0; i < w.n_c; i++)
            verdict(HQ_CLIENT, w.held_c[i], NF_DROP, -1);
        for (unsigned i = 0; i < w.n_s; i++)
            verdict(HQ_SERVER, w.held_s[i], NF_DROP, -1);
        free(host);
        free(alpn);
        free(fb);
        if (f)
            flow_free(f);
        return true;
    }
    f->host = host;
    f->alpn = alpn;
    f->alpn_len = g.alpn_len;
    f->state = g.state;
    f->proto = g.proto;
    f->ech = g.ech;
    f->cmis = g.cmis;
    f->tls = g.tls;
    memcpy(f->ja4, g.ja4, JA4_LEN);
    f->conn = g.conn;
    f->up = g.up;
    f->down = g.down;
    f->up_acct = g.up_acct;
    f->down_acct = g.down_acct;
    f->start_ms = g.start_ms;
    f->last_ms = g.last_ms;
    uint8_t a[16];
    client16(f, a);
    if (f->state != S_DROP)
        limit_acquire(&g.t, a, &f->limit_held);     /* above a lower limit it stays, uncounted */
    if (f->state == S_DROP) {
        f->p->served = true;
    } else if (f->p) {
        w.fb = (firstbytes){ .base = g.base, .b = fb, .n = g.fb_len, .fin = g.fin };
        g_held += g.fb_len;
        w.upto = g.upto;
        w.odev = g.odev;
        w.sdev = g.sdev;
        w.open_ms = g.open_ms;
        w.data_ms = g.data_ms;
        w.spoke = g.spoke;
        w.ask_ms = mono_ms() + 1000;
        climit_acquire(g_waiting, a, &w.counted);
        *f->p = w;
        if (f->state == S_HELLO && w.fb.n)
            read_hello(f, false);
    }
    ++*n;
    return true;
}

/* ---- the thread --------------------------------------------------------------------------- */

static bool watch(int fd, uint64_t kind)
{
    return evq_add(g_ep, fd, EVQ_IN, kind) == 0;
}

/* The connections not released yet whose time is over, and the kernel asked about those that have sent nothing. */
static void tick(void)
{
    uint64_t now = mono_ms();
    const config *lc = live_acquire();
    uint64_t hello = lc ? lc->hello_timeout_ms : 10000, conn = lc ? lc->connect_timeout_ms : 10000,
             idle = lc ? lc->idle_timeout_ms : 0;
    live_release(lc);
    for (hflow *f = g_wait, *nx; f; f = nx) {
        nx = f->next;
        pending *p = f->p;
        if (f->state == S_RESOLVE && now - p->res_ms >= conn) {
            log_info("cannot resolve %s within connect_timeout", f->host);
            resolve_cancel(p->res);
            checked(f, false, "resolve-timeout");
        } else if (f->state == S_ANSWER && idle && now - f->last_ms >= idle) {
            stop_it(f, HR_IDLE_TIMEOUT);        /* allowed, and the server never took the bytes */
        } else if (f->state == S_DROP && now - f->last_ms >= (!p->served || (idle && idle < hello) ? hello :
                                                              idle ? idle : SERVED_MS)) {
            flow_free(f);
        } else if (f->state != S_HELLO) {
            continue;
        } else if (p->data_ms ? now - p->data_ms >= hello : p->open_ms && now - p->open_ms >= hello) {
            if (p->spoke && !p->fb.n)
                stalled(f);             /* data came, and never the first of it: no decision without a name */
            else
                read_hello(f, true);    /* unfinished: refused; nothing sent: decided without a name */
        } else if (!p->data_ms && !p->open_ms && now - f->start_ms >= conn) {
            cut(&f->t, f->id);          /* the server has not answered its SYN */
            flow_end(f, HR_CONNECT_TIMEOUT);
        } else if (!p->data_ms && !p->open_ms && now >= p->ask_ms) {
            uint8_t b[256];
            size_t n = 0;
            p->ask_ms = now + 1000;
            if (nfct_put_get(b, sizeof b, &n, &f->t, SEQ_GET))
                nl_send(g_ctl, b, n);
        }
    }
}

static void end_all(enum handover_result res)
{
    unsigned n = 0;
    while (g_wait) {
        if (g_wait->state == S_DROP) {
            flow_free(g_wait);
            continue;
        }
        refuse(g_wait, res);
        n++;
    }
    while (g_kernel) {
        cut(&g_kernel->t, g_kernel->id);
        flow_end(g_kernel, res);
        n++;
    }
    flush_verdicts();
    if (n)
        log_info("handover: %u connection(s) cut (access log result %s)", n, handover_result_name[res]);
}

static void serve_ask(void);

/* The new process, when the old one hands over (or is gone): its connections, then the queues are this one's. */
static void take_all(void)
{
    size_t n = 0;
    while (take_one(&n))
        ;
    flush_verdicts();
    evq_del(g_ep, g_chan);
    close(g_chan);
    g_chan = -1;
    log_info("handover: %zu connection(s) taken over from the previous titer", n);
    watch(g_q, K_QUEUE);
    g_rules = 0;                        /* those taken over are decided by this process's rules */
    g_sweep_at = 0;
}

static void *handover_main(void *arg)
{
    (void)arg;
    thread_signals();
    evq_event ev[16];
    bool given_away = false;
    for (;;) {
        if (atomic_load(&g_giving) && g_give[1] >= 0) {
            given_away = give_all();
            close(g_give[1]);
            g_give[1] = -1;
        }
        g_draining = atomic_load(&g_drain);
        uint64_t now = mono_ms(), dl = atomic_load(&g_deadline);
        if (g_draining && dl && now >= dl)
            end_all(HR_DRAINED);
        serve_ask();
        if (given_away || atomic_load(&g_stop) || (g_draining && !g_kernel && !g_wait))
            break;
        if (g_chan < 0) {
            decide_again();
            if (g_sweeping && now - g_sweep_ms > SWEEP_LOST_MS)
                g_sweeping = false;     /* its last message was lost */
            if (now >= g_sweep_at && !g_sweeping && (g_kernel || g_wait || !g_swept))
                sweep_start();
        }
        if (g_foreign && g_chan < 0 && (g_wait || g_kernel))
            end_all(HR_REFUSED);
        if (now - g_ft_ms >= FT_MS)
            ft_ask();
        if (now >= g_tick_at) {
            tick();
            g_tick_at = now + TICK_MS;
        }
        flush_verdicts();
        int n = evq_wait(g_ep, ev, 16, g_wait || g_sweeping || g_chan >= 0 ? TICK_MS : 1000);
        for (int i = 0; i < n; i++)
            switch (EVQ_TAG(ev[i])) {
            case K_WAKE:
                evq_wake_drain(g_wake[0]);
                for (res_job *j = resolve_take(&g_resq), *nx; j; j = nx) {
                    nx = j->next;
                    hflow *f = j->owner;
                    bool err = j->err;
                    if (f && err)
                        log_info("cannot resolve %s: %s", j->host, gai_strerror(j->err));
                    if (f)
                        checked(f, !err && j->found, err ? "resolve-failed" : NULL);
                    free(j);
                }
                break;
            case K_QUEUE:
                queue_read();
                break;
            case K_EVENTS:
                table_read(g_ev, true);
                break;
            case K_CTL:
                table_read(g_ctl, false);
                break;
            default:                    /* K_CHAN */
                if (g_chan >= 0)
                    take_all();
                break;
            }
    }
    atomic_store(&g_ask.exited, true);
    return NULL;
}

/* For upgrade_take: the socket of the queues (the other netfilter netlink socket titer hands over, src/fwlog.c, has no
 * NETLINK_NO_ENOBUFS), and the pipe the titer before writes its connections to (an access log that is a FIFO is open
 * for writing) */
static bool is_queue(int fd, const void *arg)
{
    (void)arg;
    int dom = 0, pr = -1, no = 0;
    socklen_t l1 = sizeof dom, l2 = sizeof pr, l3 = sizeof no;
    return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &l1) == 0 && dom == AF_NETLINK &&
           getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &pr, &l2) == 0 && pr == NETLINK_NETFILTER &&
           getsockopt(fd, SOL_NETLINK, NETLINK_NO_ENOBUFS, &no, &l3) == 0 && no;
}

static bool is_chan(int fd, const void *arg)
{
    (void)arg;
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISFIFO(st.st_mode) && (fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDONLY;
}

bool handover_open(const config *c, char *err, size_t errlen)
{
    g_c = c;
    bool any = false;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        if (!l->handover)
            continue;
        any = true;
        int *li = g_li[l->mode == LM_QUIC];
        if (l->addr.ss_family == AF_INET || l->dual_stack)
            li[0] = (int)i;
        if (l->addr.ss_family == AF_INET6)
            li[1] = (int)i;
    }
    g_q = upgrade_take(is_queue, NULL);
    g_chan = upgrade_take(is_chan, NULL);
    if (any && g_q >= 0 && g_chan >= 0)
        return true;
    if (g_q >= 0)                       /* not wanted any more: the titer before sees that nobody reads its pipe */
        close(g_q);
    if (g_chan >= 0)
        close(g_chan);
    g_q = g_chan = -1;
    if (!any)
        return true;
    int e;
    if ((g_q = nl_open(0)) < 0 || (e = bind_queues(g_q)) != 0) {
        e = g_q < 0 ? errno : e;
        snprintf(err, errlen, "handover: the queues %d to %d of nftables cannot be bound: %s%s", HQ_SYN, HQ_UDP_SERVER,
                 strerror(e), e == EPERM ? " (CAP_NET_ADMIN is needed)" : e == EBUSY ? " (another process has them)"
                 : e == EINVAL || e == EPROTONOSUPPORT ? " (the kernel module nfnetlink_queue is not loaded; titer system "
                                                         "apply loads it)" : "");
        return false;
    }
    return true;
}

bool handover_start(char *err, size_t errlen)
{
    if (g_q < 0)
        return true;
    if (!random_bytes(g_seed, sizeof g_seed) || !(g_waiting = climit_new(HANDOVER_PENDING_CLIENT, HANDOVER_PENDING)) ||
        !(g_udp = climit_new(g_c->max_connections_per_client, g_c->max_connections))) {
        snprintf(err, errlen, "handover: out of memory or random bytes");
        return false;
    }
    /* the ends of connections (the kernel sends no other event for that group), and changes of the nftables ruleset */
    if ((g_ev = nl_open(1u << (NFNLGRP_CONNTRACK_DESTROY - 1) | 1u << (NFNLGRP_NFTABLES - 1))) < 0 || (g_ctl = nl_open(0)) < 0) {
        snprintf(err, errlen, "handover: connection tracking (ctnetlink): %s", strerror(errno));
        return false;
    }
    ft_ask();
    for (struct pollfd pf = { .fd = g_ev, .events = POLLIN }; g_ft_asked && poll(&pf, 1, 2000) == 1;)
        table_read(g_ev, true);
    if (g_foreign && !g_ft_said)
        log_warn("handover: the kernel does not say whether another table has a flowtable: the listener takes every connection "
                 "until it does");
    g_udp_max = g_c->max_connections_per_client;
    g_udp_cap = g_c->max_connections;
    g_ep = evq_open();
    if (g_ep < 0 || evq_wake_open(g_wake) != 0 || !watch(g_wake[0], K_WAKE) || !watch(g_ev, K_EVENTS) ||
        !watch(g_ctl, K_CTL) || !watch(g_chan >= 0 ? g_chan : g_q, g_chan >= 0 ? K_CHAN : K_QUEUE)) {
        snprintf(err, errlen, "handover: %s: %s", EVQ_OPEN_CALL, strerror(errno));
        return false;
    }
    g_resq.wake = g_wake[1];
    ruleset *rs = rules_acquire();
    for (size_t i = 0, n = 0; rs && i < rules_count(rs) && !n; i++)
        if (rule_needs_relay(rules_get(rs, i))) {
            n++;
            log_info("handover: %s: only the listener can follow this rule: every connection it may match goes there "
                     "(more such rules are not named)", rules_origin(rs, rules_get(rs, i)));
        }
    rules_release(rs);
    g_rules = rules_current_version();
    g_live = live_version();
    atomic_store(&g_ask.alive, true);
    if (pthread_create(&g_th, NULL, handover_main, NULL) != 0) {
        atomic_store(&g_ask.alive, false);
        snprintf(err, errlen, "handover: cannot start its thread");
        return false;
    }
    g_running = true;
    return true;
}

static void wake(void)
{
    if (g_wake[1] >= 0)
        evq_wake(g_wake[1]);
}

void handover_drain(uint64_t deadline_ms)
{
    atomic_store(&g_deadline, deadline_ms);
    atomic_store(&g_drain, true);
    wake();
}

void handover_halt(void)
{
    atomic_store(&g_stop, true);
    wake();
}

void handover_stop(void)
{
    if (!atomic_load(&g_drain))
        atomic_store(&g_stop, true);
    wake();
    if (g_running) {
        pthread_join(g_th, NULL);
        end_all(HR_STOPPED);
    }
    g_running = false;
    for (res_job *j = resolve_take(&g_resq), *nx; j; j = nx) {   /* delivered after the thread ended */
        nx = j->next;
        free(j);
    }
    g_resq.wake = -1;
    climit_free(g_waiting);
    climit_free(g_udp);
    g_waiting = g_udp = NULL;
    int *const fds[] = { &g_q, &g_ev, &g_ctl, &g_ep, &g_chan, &g_give[0], &g_give[1] };
    for (size_t i = 0; i < sizeof fds / sizeof fds[0]; i++) {
        if (*fds[i] >= 0)
            close(*fds[i]);
        *fds[i] = -1;
    }
    evq_wake_close(g_wake);
    g_wake[0] = g_wake[1] = -1;
    memset(g_li, 0xff, sizeof g_li);
}

size_t handover_upgrade_fds(int out[2])
{
    if (!g_running || (g_give[1] < 0 && pipe2(g_give, O_CLOEXEC) != 0))
        return 0;                       /* its connections drain in this titer */
    out[0] = g_q;
    out[1] = g_give[0];                 /* of an upgrade that failed: nothing was written to it */
    return 2;
}

void handover_give(void)
{
    if (g_give[0] < 0)
        return;
    close(g_give[0]);                   /* the new process has its copy: one that ends is seen */
    g_give[0] = -1;
    atomic_store(&g_giving, true);
    wake();
}

/* ---- titerctl and the metrics --------------------------------------------------------------- */

static void flow_line(const hflow *f, sbuf *b)
{
    static const char *const st[] = { "hello", "resolve", "answer", "kernel", "dropped" };
    char cl[CLIENTADDR_LEN], ds[64];
    struct sockaddr_storage peer = addr_of(f, false), dst = addr_of(f, true);
    clientaddr_text(&peer, true, cl, sizeof cl);
    sockaddr_format(&dst, ds, sizeof ds);
    const char *lname = g_c->listeners[f->li].name;
    sbuf_printf(b, "%llu %s %s %s %s %s up=%llu down=%llu age=%llus\n", (unsigned long long)f->conn,
                lname[0] ? lname : "-", cl, ds, f->host ? f->host : "-", st[f->state], (unsigned long long)f->up,
                (unsigned long long)f->down, (unsigned long long)((mono_ms() - f->start_ms) / 1000));
}

/* On the thread: the question waiting, if any */
static void serve_ask(void)
{
    ctl_ask *r = ctl_ask_take(&g_ask);
    if (!r)
        return;
    bool found = false;
    hflow *const lists[] = { g_kernel, g_wait };
    for (int l = 0; l < 2 && !found; l++)
        for (hflow *f = lists[l]; f; f = f->next) {
            if (!r->id) {
                flow_line(f, r->out);
            } else if (f->conn == r->id && f->state != S_DROP) {
                found = true;
                if (f->p) {
                    refuse(f, HR_KILLED);
                } else {
                    stop_it(f, HR_KILLED);
                }
                break;
            }
        }
    ctl_ask_answer(&g_ask, r, found);
}

bool handover_conns(sbuf *out)
{
    ctl_ask r = { .out = out };
    ctl_ask_send(&g_ask, &r, wake);
    return !out->failed;
}

bool handover_kill(uint64_t id)
{
    ctl_ask r = { .id = id };
    return ctl_ask_send(&g_ask, &r, wake) && r.found;
}

void handover_get_stats(handover_stats *s)
{
    *s = (handover_stats){ .on = atomic_load(&g_ask.alive) };
    s->pending = atomic_load_explicit(&g_m_pending, memory_order_relaxed);
    s->active = atomic_load_explicit(&g_m_active, memory_order_relaxed);
    s->relayed = atomic_load_explicit(&g_m_relayed, memory_order_relaxed);
    for (int r = 0; r < HR_COUNT; r++)
        s->total[r] = atomic_load_explicit(&g_m_total[r], memory_order_relaxed);
    s->up = atomic_load_explicit(&g_m_up, memory_order_relaxed);
    s->down = atomic_load_explicit(&g_m_down, memory_order_relaxed);
}
