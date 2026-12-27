/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#ifdef __linux__
#include <netinet/udp.h>
#endif
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __FreeBSD__
#include <sys/sysctl.h>
#endif
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "priv.h"
#include "account.h"
#include "clientaddr.h"
#include "climit.h"
#include "egress.h"
#include "events.h"
#include "evq.h"
#include "feature.h"
#include "lb.h"
#include "live.h"
#ifdef __FreeBSD__
#include "pfnat.h"
#endif
#ifdef __OpenBSD__
#include "opener.h"
#endif
#include "log.h"
#include "logfmt.h"
#include "proxy.h"
#include "quic.h"
#include "quicrelay.h"
#include "inthost.h"
#include "resolve.h"
#include "rules.h"
#include "upgrade.h"
#include "util.h"

enum { K_WAKE = 1, K_LISTEN, K_CLIENT, K_SERVER, K_DEAD };
enum { F_HELLO, F_RELAY, F_DROP, F_RESOLVE };    /* F_RESOLVE: decided, waiting for a name's lookup */
#ifndef QUIC_BUCKETS
#define QUIC_BUCKETS 4096               /* test_quicrelay builds this file with 1: one chain for all flows */
#endif
#ifdef __linux__
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103                 /* Linux 4.18 */
#endif
#ifndef UDP_GRO
#define UDP_GRO 104                     /* Linux 5.0 */
#endif
#define JOINED 64                       /* datagrams in one send: the least UDP_MAX_SEGMENTS of any kernel */
#endif

typedef struct {
    int      kind;                      /* K_LISTEN */
    int      fd;
    uint32_t li;                        /* index of the listener */
} lsock;

typedef struct dgram {
    struct dgram *next;
    size_t   len;
    uint8_t  d[];
} dgram;

struct flow;
typedef struct {
    int          kind;                  /* K_CLIENT, K_SERVER or K_DEAD */
    struct flow *f;
} tag;

typedef struct flow {
    tag      tc, ts;                    /* epoll tags of cfd and sfd */
    int      cfd;                       /* bound to orig, connected to peer; -1: replies via the listener */
    int      sfd;                       /* connected to dst */
    uint32_t li;
    struct sockaddr_storage peer, orig, dst;   /* unmapped */
    struct sockaddr_storage key;        /* the flow's address on this host: orig (TPROXY), or where pf's rdr-to sent
                                         * it (FreeBSD: pf rewrites the destination, orig comes from pf's state) */
    uint8_t  state, proto;
    uint8_t  lk;                        /* the kind it is counted under in g_m_kact: 0 quic, 1 udp */
    quic_hello_state *qs;               /* F_HELLO */
    uint8_t  dcid_len;                  /* the DCID of the client Initial decided on (0: none) */
    uint8_t  dcid[QUIC_CID_MAX];
    uint32_t version;                   /* and its QUIC version */
    uint8_t *hello;                     /* and its ClientHello, for the Initials that follow under them */
    uint32_t hello_len;
    bool     retried;                   /* the server sent a Retry (only the first one counts) */
    uint8_t  rdcid_len;                 /* its connection ID: the client's next DCID, until its hello is read */
    uint8_t  rdcid[QUIC_CID_MAX];
    quic_hello_state *rqs;              /* that hello (with rdcid_len) */
    dgram   *held, **held_tail;
    size_t   n_held, held_bytes;
    char     host[TITER_HOST_MAX + 1];
    uint16_t aref;                      /* account_key's reference: the row of a flow without a host name */
    ruleset *rs;
    const rule_t *rule;
    res_job *res;                       /* F_RESOLVE: the lookup */
    struct qheld *hf;                   /* a decision waiting for the name's address ('dst' rules) */
    struct sockaddr_storage ddst;       /* the address that decision was made with (none: no lookup for it) */
    bool     hello_ok;                  /* the hello was read (QUIC_OK): for a decision made after a lookup */
    bool     h3;                        /* the hello offered h3: HTTP confirmed (a link in the panel) */
    bool     relayed;                   /* sent on to the server (code UDP_TUNNEL rather than NONE) */
    bool     cmis;                      /* connect_mismatch as the decision found it (the hello after a Retry) */
    uint64_t res_ms;                    /* when it was started */
    backend *be;                        /* the upstream chosen (leastconn counts it) */
    uint64_t up, down, start_ms, last_ms;
    uint64_t up_acct, down_acct;        /* of up and down, what accounting holds already */
#ifdef __linux__
    bool     apart[2];                  /* the kernel does not take joined datagrams on the way down [0], up [1] */
#endif
    struct flow *anext, *aprev;         /* in the list of flows with bytes accounting does not hold yet (g_acc) */
    bool     adirty;                    /* in that list */
    uint64_t id;                        /* for titerctl, from the connections' counter */
    uint8_t  addr[16];                  /* the client's, as the per-client limits count it */
    bool     limit_held, hello_held;    /* counted in g_climit, in g_hellos */
    struct flow *hnext;                 /* hash chain */
    struct flow *prev, *next;           /* all flows */
} flow;

static const config *g_c;               /* the configuration started with: the listeners */
static lsock g_ls[CFG_MAX_LISTENERS];
static size_t g_nls;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;     /* g_ls against quic_fds */
static int g_ep = -1, g_wake[2] = { -1, -1 };     /* the wake-up: [0] waited on, [1] written (evq.h) */
static pthread_t g_th;
static bool g_running;
static atomic_bool g_stop, g_drain;
static atomic_uint_fast64_t g_deadline;
static bool g_drained;
static flow *g_flows, *g_dead;
/* the flows whose bytes accounting does not hold yet: all moved into the rows at g_acc_at, ACCOUNT_FLUSH_MS after the
 * first of them joined (acct_pass) */
static flow *g_acc;
static uint64_t g_acc_at;
static flow *g_hash[QUIC_BUCKETS];
static size_t g_nflows, g_npending;
static uint64_t g_seed;
static uint64_t g_dropped, g_drop_logged_ms;    /* new flows refused by the limits, and when last logged */
/* flows per client address (max_connections_per_client, counted apart from TCP connections), and
 * flows waiting for a hello per client address (QUIC_PENDING_CLIENT); NULL: not started (tests) */
static climit *g_climit, *g_hellos;
static uint32_t g_climit_max, g_climit_cap;     /* what g_climit was set to */
static uint8_t g_buf[65536], g_scratch[65536];
static res_done_q g_resq = { .mu = PTHREAD_MUTEX_INITIALIZER, .wake = -1 };    /* names resolved for flows */
static quic_hello_state g_probe;          /* new_connection(): a reader for one datagram */

/* The counters for the metrics: written by the quic thread, read by the admin thread. */
const char *const quic_result_name[QR_COUNT] = { "closed", "denied", "refused", "loop", "no-destination", "bad-hello",
                                                 "hello-timeout", "resolve-failed", "resolve-timeout", "drained", "stopped", "killed" };
static atomic_uint_fast64_t g_m_total[CFG_MAX_LISTENERS][QR_COUNT], g_m_active[CFG_MAX_LISTENERS];
static atomic_uint_fast64_t g_m_kind[2];        /* flows ended: [0] quic, [1] udp (quic_kinds) */
static atomic_uint_fast64_t g_m_kact[2];        /* flows open by kind, as far as known: [0] quic, [1] udp */
static atomic_uint_fast64_t g_m_up[2], g_m_down[2];     /* [0] quic flows, [1] udp */

/* A titerctl request (quic_conns, quic_kill), served by the quic thread in its loop. */
typedef struct {
    uint64_t id;                        /* the flow to end; 0: list every flow into out */
    sbuf    *out;
    bool     found, done;               /* under g_req_lock */
    bool     web;                       /* web target metadata for the JSON API */
} qctl_req;
static qctl_req *_Atomic g_req;
static pthread_mutex_t g_req_one = PTHREAD_MUTEX_INITIALIZER;    /* one request at a time */
static pthread_mutex_t g_req_lock = PTHREAD_MUTEX_INITIALIZER;   /* the answer to it */
static pthread_cond_t g_req_cond = PTHREAD_COND_INITIALIZER;
static atomic_bool g_alive, g_exited;    /* the thread was started; its loop has ended */
static void serve_req(void);

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static socklen_t sa_len(const struct sockaddr_storage *ss)
{
    return ss->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}

static uint16_t port_of(const struct sockaddr_storage *ss)
{
    return ntohs(ss->ss_family == AF_INET ? ((const struct sockaddr_in *)ss)->sin_port
                                          : ((const struct sockaddr_in6 *)ss)->sin6_port);
}

/* The host row of a flow: its host name (the QUIC hello's), else the name its client looked up for its original
 * destination or that address (account_key; the choice kept in f->aref) */
static const char *flow_acct_host(flow *f, char key[ACC_KEY_MAX])
{
    if (f->host[0])
        return f->host;
    account_key(&f->peer, &f->orig, &f->aref, key, ACC_KEY_MAX);
    return key;
}

/* IPv4-mapped IPv6 as plain IPv4 (a dual-stack listener's IPv4 clients) */
static void unmap(struct sockaddr_storage *ss)
{
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)ss;
    if (ss->ss_family != AF_INET6 || !IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr))
        return;
    struct sockaddr_in a4 = { .sin_family = AF_INET, .sin_port = a6->sin6_port };
#ifdef __FreeBSD__
    a4.sin_len = sizeof a4;
#endif
    memcpy(&a4.sin_addr, a6->sin6_addr.s6_addr + 12, 4);
    memset(ss, 0, sizeof *ss);
    memcpy(ss, &a4, sizeof a4);
}

/* ---- sockets ------------------------------------------------------------ */

static bool udp_at(int fd, const void *addr)
{
    int t = 0;
    socklen_t tl = sizeof t;
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &tl) == 0 && t == SOCK_DGRAM &&
           getsockname(fd, (struct sockaddr *)&ss, &sl) == 0 && sockaddr_same(&ss, addr);
}

/* a socket that may use an address not of this host: IP_TRANSPARENT (CAP_NET_ADMIN), IP_BINDANY of FreeBSD and
 * SO_BINDANY of OpenBSD (root) */
static bool set_transparent(int fd, int fam)
{
    int one = 1;
#ifdef __linux__
    return setsockopt(fd, fam == AF_INET ? SOL_IP : SOL_IPV6, fam == AF_INET ? IP_TRANSPARENT : IPV6_TRANSPARENT,
                      &one, sizeof one) == 0;
#elif defined(__OpenBSD__)
    (void)fam;
    return setsockopt(fd, SOL_SOCKET, SO_BINDANY, &one, sizeof one) == 0;
#else
    return setsockopt(fd, fam == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, fam == AF_INET ? IP_BINDANY : IPV6_BINDANY,
                      &one, sizeof one) == 0;
#endif
}
#ifdef __linux__
#define TRANSPARENT_NEEDS "needs CAP_NET_ADMIN"
#elif defined(__OpenBSD__)
#define TRANSPARENT_NEEDS "SO_BINDANY needs root"
#else
#define TRANSPARENT_NEEDS "IP_BINDANY needs root"
#endif

static int open_sock(const listener_cfg *l, char *err, size_t errlen)
{
    char a[64];
    sockaddr_format(&l->addr, a, sizeof a);
    int fam = l->addr.ss_family, one = 1, zero = 0;
    int fd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(err, errlen, "listen %s quic: socket: %s", a, strerror(errno));
        return -1;
    }
    if (fam == AF_INET6) {
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&l->addr;
        bool any = IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr) && l->dual_stack;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, any ? &zero : &one, sizeof one);
    }
#ifdef __linux__
    /* TPROXY delivers only to a transparent socket; the original destination of each datagram
     * comes with it, and the replies of flows sent to titer's own address leave from there */
    if (!set_transparent(fd, fam)) {
        snprintf(err, errlen, "listen %s quic: needs CAP_NET_ADMIN or CAP_NET_RAW (IP_TRANSPARENT): %s", a, strerror(errno));
        close(fd);
        return -1;
    }
    bool v6 = fam == AF_INET6;
    if (setsockopt(fd, SOL_IP, IP_RECVORIGDSTADDR, &one, sizeof one) != 0 ||
        (v6 && setsockopt(fd, SOL_IPV6, IPV6_RECVORIGDSTADDR, &one, sizeof one) != 0)) {
        snprintf(err, errlen, "listen %s quic: IP_RECVORIGDSTADDR: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
#else
    /* pf's rdr-to delivers with the destination rewritten to this listener: the address each datagram came to
     * (IP_RECVDSTADDR, IPV6_PKTINFO) and the client's name a flow in pf's state, which holds the original destination
     * (DIOCNATLOOK); each flow then has a socket of its own bound to the same address and port, connected to the
     * client (SO_REUSEPORT: an exact match wins over the listener), which its replies leave from */
    bool v6 = fam == AF_INET6;
#ifdef __OpenBSD__
    /* OpenBSD: pf's divert-to delivers each datagram unchanged to this socket; its original destination, address
     * and port, comes with it (IP_RECVDSTADDR and IP_RECVDSTPORT, IPV6_PKTINFO and IPV6_RECVDSTPORT), and each flow's
     * replies leave from a socket bound to that destination (SO_BINDANY: titer as root, else titer-opener) */
    if ((!v6 && (setsockopt(fd, IPPROTO_IP, IP_RECVDSTADDR, &one, sizeof one) != 0 ||
                 setsockopt(fd, IPPROTO_IP, IP_RECVDSTPORT, &one, sizeof one) != 0)) ||
        (v6 && (setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) != 0 ||
                setsockopt(fd, IPPROTO_IPV6, IPV6_RECVDSTPORT, &one, sizeof one) != 0))) {
#else
    /* SO_REUSEPORT only once bound (below): a port another socket holds, a running titer's listener included, is
     * refused at the bind as on Linux (EADDRINUSE); FreeBSD looks at the bound socket's option when a flow's socket
     * binds the same address and port later */
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
        (!v6 && setsockopt(fd, IPPROTO_IP, IP_RECVDSTADDR, &one, sizeof one) != 0) ||
        (v6 && setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one) != 0)) {
#endif
        snprintf(err, errlen, "listen %s quic: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
#endif
    if (priv_bind(fd, (const struct sockaddr *)&l->addr, l->addr_len) != 0) {
        snprintf(err, errlen, "listen %s quic: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
#if !defined(__linux__) && !defined(__OpenBSD__)
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0) {
        snprintf(err, errlen, "listen %s quic: SO_REUSEPORT: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
#endif
    return fd;
}

#ifdef __FreeBSD__
/* FreeBSD shares a port only between sockets of one user (SO_REUSEPORT): a flow's socket bound to the listener's
 * address and port, made after the user switch, needs a listener of the same user. A listener on a port that needs
 * no root (above net.inet.ip.portrange.reservedhigh; the anchor sends 443 there) is therefore opened by quic_start,
 * after the user switch (its bind through the sandbox helper in capability mode); one below keeps root's socket,
 * and its flows reply through it (reply_via_listener, IP_SENDSRCADDR). The port group is no wider than titer's
 * uid: the kernel refuses a bind of another unprivileged uid to the port (any address, with SO_REUSEPORT or
 * without) with EADDRINUSE, and a port taken before the start fails titer's own bind. */
static bool defer_open(const listener_cfg *l)
{
    int high = 1023;
    size_t len = sizeof high;
    sysctlbyname("net.inet.ip.portrange.reservedhigh", &high, &len, NULL, 0);
    return getuid() == 0 && port_of(&l->addr) > high;
}

static bool open_deferred(char *err, size_t errlen)
{
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].fd < 0 && (g_ls[i].fd = open_sock(&g_c->listeners[g_ls[i].li], err, errlen)) < 0)
            return false;
    return true;
}
#endif

bool quic_open(const config *c, char *err, size_t errlen)
{
    g_c = c;
    for (uint32_t i = 0; i < c->n_listeners; i++) {
        const listener_cfg *l = &c->listeners[i];
        if (l->mode != LM_QUIC)
            continue;
        int u = upgrade_take(udp_at, &l->addr);
        if (u >= 0) {
            char a[64];
            sockaddr_format(&l->addr, a, sizeof a);
            log_info("listen %s quic: the UDP socket from the previous titer", a);
#ifdef __FreeBSD__
        } else if (defer_open(l)) {
            u = -1;                             /* opened by quic_start, as titer's user (open_deferred) */
#endif
        } else if ((u = open_sock(l, err, errlen)) < 0) {
            return false;
        }
        g_ls[g_nls++] = (lsock){ .kind = K_LISTEN, .fd = u, .li = i };
    }
    return true;
}

void quic_lock(bool on)
{
    if (on)
        pthread_mutex_lock(&g_mu);
    else
        pthread_mutex_unlock(&g_mu);
}

size_t quic_fds(int *out, size_t max)
{
    size_t n = 0;
    for (size_t i = 0; i < g_nls && n < max; i++)
        if (g_ls[i].fd >= 0)
            out[n++] = g_ls[i].fd;
    return n;
}

/* false when the socket cannot be watched (epoll_ctl: out of memory, max_user_watches), with the
 * reason in g_ep_why */
static char g_ep_why[96];

static bool ep_add(int fd, void *obj)
{
    if (evq_add(g_ep, fd, EVQ_IN, (uint64_t)(uintptr_t)obj) == 0)
        return true;
    snprintf(g_ep_why, sizeof g_ep_why, "cannot watch the flow's sockets: %s", strerror(errno));
    return false;
}

/* out of epoll first: during a binary upgrade the new process holds copies for a moment */
static void close_fd(int *fd)
{
    if (*fd < 0)
        return;
    evq_del(g_ep, *fd);
    close(*fd);
    *fd = -1;
}

/* ---- the flow table ------------------------------------------------------- */

static size_t bucket(uint32_t li, const struct sockaddr_storage *peer, const struct sockaddr_storage *orig)
{
    uint8_t a[16], b[16];
    sockaddr_to16(peer, a);
    sockaddr_to16(orig, b);
    uint64_t h = 0xcbf29ce484222325u ^ g_seed;    /* FNV-1a, seeded per process */
    uint16_t pp = port_of(peer), po = port_of(orig);
    const uint8_t *parts[] = { a, b, (const uint8_t *)&pp, (const uint8_t *)&po, (const uint8_t *)&li };
    const size_t lens[] = { 16, 16, 2, 2, 4 };
    for (size_t p = 0; p < 5; p++)
        for (size_t i = 0; i < lens[p]; i++)
            h = (h ^ parts[p][i]) * 0x100000001b3u;
    return (size_t)(h ^ h >> 32) % QUIC_BUCKETS;
}

static flow *find(uint32_t li, const struct sockaddr_storage *peer, const struct sockaddr_storage *key)
{
    for (flow *f = g_hash[bucket(li, peer, key)]; f; f = f->hnext)
        if (f->li == li && sockaddr_same(&f->peer, peer) && sockaddr_same(&f->key, key))
            return f;
    return NULL;
}

static void held_free(flow *f)
{
    for (dgram *d; (d = f->held); free(d))
        f->held = d->next;
    f->held_tail = &f->held;
    f->n_held = f->held_bytes = 0;
}

static void hello_end(flow *f)
{
    if (f->qs) {
        free(f->qs);
        f->qs = NULL;
        g_npending--;
    }
    if (f->hello_held) {
        climit_release(g_hellos, f->addr);
        f->hello_held = false;
    }
    held_free(f);
}

/* The access-log line and, for a denied flow, the event, in the fields of fmt (proxy.c's record). */
static size_t record(const flow *f, const char *result, const config *lc, const logfmt *fmt, bool json, bool nl,
                     char *line, size_t cap)
{
    char cl[CLIENTADDR_LEN], ip[CLIENTADDR_LEN], ds[64], when[32];
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    clientaddr_text(&f->peer, true, cl, sizeof cl);
    clientaddr_text(&f->peer, false, ip, sizeof ip);
    sockaddr_format(f->dst.ss_family ? &f->dst : &f->orig, ds, sizeof ds);
    unsigned port = f->peer.ss_family == AF_INET ? ntohs(((const struct sockaddr_in *)&f->peer)->sin_port)
                  : f->peer.ss_family == AF_INET6 ? ntohs(((const struct sockaddr_in6 *)&f->peer)->sin6_port) : 0;
    logrec r = {
        .time = when, .listener = g_c->listeners[f->li].name, .client = cl, .client_ip = ip, .dst = ds,
        .host = f->host, .proto = f->proto == P_QUIC ? "quic" : "udp", .result = result, .ech = -1,
        .client_port = lc && lc->client_address == CA_FULL ? port : 0,
        .rule = f->rule && f->rs ? rules_position(f->rs, f->rule) : 0, .conn = f->id, .up = f->up, .down = f->down,
        .ms = mono_ms() - f->start_ms,
    };
    return logfmt_render(fmt, &r, json, nl, line, cap);
}

/* a flow's kind once its protocol is known (the quic thread alone writes the counters) */
static void kind_move(flow *f)
{
    uint8_t k = f->proto != P_QUIC;
    if (k != f->lk) {
        atomic_fetch_sub_explicit(&g_m_kact[f->lk], 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&g_m_kact[k], 1, memory_order_relaxed);
        f->lk = k;
    }
}

/* f out of the list of flows with bytes not accounted (its end accounts them) */
static void acct_unlink(flow *f)
{
    if (!f->adirty)
        return;
    *(f->aprev ? &f->aprev->anext : &g_acc) = f->anext;
    if (f->anext)
        f->anext->aprev = f->aprev;
    f->anext = f->aprev = NULL;
    f->adirty = false;
}

static void flow_end(flow *f, const char *result)
{
    acct_unlink(f);
    char line[1024];
    size_t n = 0;
    const config *lc = live_acquire();
    logfmt fa, fe;
    if (lc)
        fa = lc->access_fmt, fe = lc->events_fmt;
    else
        logfmt_access_default(&fa), logfmt_all(&fe);
    if (access_log_enabled() && (n = record(f, result, lc, &fa, lc && lc->access_log_json, true, line, sizeof line)))
        access_log_write(line, n);
    bool denied = !strcmp(result, "denied");
    for (int r = 0; r < QR_COUNT; r++)
        if (!strcmp(result, quic_result_name[r]))
            atomic_fetch_add_explicit(&g_m_total[f->li][r], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_m_kind[f->proto != P_QUIC], 1, memory_order_relaxed);
    if (FEAT_account && account_enabled()) {
        char cl[CLIENTADDR_LEN] = "";
        if (account_clients_enabled())
            clientaddr_text(&f->peer, false, cl, sizeof cl);
        char key[ACC_KEY_MAX];
        account_add(flow_acct_host(f, key), cl, f->up - f->up_acct, f->down - f->down_acct, denied);
    }
    if (FEAT_events && denied && events_enabled() && (n = record(f, result, lc, &fe, true, false, line, EVENTS_LINE)))
        events_push(line, n);
    live_release(lc);
}

/* result NULL: already logged (a denied flow) */
static void flow_free(flow *f, const char *result)
{
    if (result)
        flow_end(f, result);
    acct_unlink(f);
    hello_end(f);
    free(f->rqs);
    free(f->hello);
    free(f->hf);
    if (f->res)
        resolve_cancel(f->res);
    close_fd(&f->cfd);
    close_fd(&f->sfd);
    if (f->be)
        atomic_fetch_sub(&f->be->active, 1);
    if (f->limit_held)
        climit_release(g_climit, f->addr);
    rules_release(f->rs);
    flow **pp = &g_hash[bucket(f->li, &f->peer, &f->key)];
    while (*pp != f)
        pp = &(*pp)->hnext;
    *pp = f->hnext;
    *(f->prev ? &f->prev->next : &g_flows) = f->next;
    if (f->next)
        f->next->prev = f->prev;
    g_nflows--;
    atomic_fetch_sub_explicit(&g_m_active[f->li], 1, memory_order_relaxed);
    atomic_fetch_sub_explicit(&g_m_kact[f->lk], 1, memory_order_relaxed);
    f->tc.kind = f->ts.kind = K_DEAD;   /* a later event of this epoll batch may still name it */
    f->next = g_dead;
    g_dead = f;
}

static void free_dead(void)
{
    for (flow *f; (f = g_dead); free(f))
        g_dead = f->next;
}

/* ---- deciding ------------------------------------------------------------- */

/* titer's own quic listener at a: a datagram sent there would come back */
static bool loops_back(const struct sockaddr_storage *a)
{
    for (size_t i = 0; i < g_nls; i++) {
        const listener_cfg *l = &g_c->listeners[g_ls[i].li];
        if (port_of(&l->addr) == port_of(a) && addr_is_local(a))
            return true;
    }
    return false;
}

/* Sent to the listener's own address (not by TPROXY): only the rule's upstream says where to. */
static bool to_titer(const flow *f)
{
    return loops_back(&f->orig);
}

/* The name's lookup is started; the flow waits for it (resolved() goes on). */
static const char *resolve_start(flow *f, const char *host, uint16_t port, const struct sockaddr_storage *want)
{
    res_job *j = calloc(1, sizeof *j);
    if (!j)
        return "out of memory";
    j->owner = f;
    j->done = &g_resq;
    snprintf(j->host, sizeof j->host, "%s", host);
    j->port = port;
    if (want) {                         /* whether want is among the name's addresses (connect_mismatch) */
        j->match = true;
        sockaddr_to16(want, j->want);
    }
    if (!resolve_submit(j)) {
        free(j);
        log_info("cannot resolve %s now: the resolver is busy", host);
        return "resolve-failed";
    }
    f->res = j;
    f->res_ms = mono_ms();
    f->state = F_RESOLVE;
    return NULL;
}

/* Sent to titer's own address without an upstream: the name in the hello says where to, on the
 * listener's port (as on an sni listener). Not from a public address of titer's unless asked
 * for: anyone could send any name. */
static const char *sni_resolve(flow *f)
{
    if (!f->host[0])
        return "no-destination";
    const config *lc = live_acquire();
    bool open = lc && lc->open_proxy;
    live_release(lc);
    if (!open && !addr_is_private(&f->orig))
        return "no upstream, and the name of a flow sent to a public address of titer's is resolved only with "
               "'open_proxy yes'";
    return resolve_start(f, f->host, port_of(&g_c->listeners[f->li].addr), NULL);
}

static const char *choose_dst(flow *f, const rule_t *r, const uint8_t client[16])
{
    if (!r || !r->n_upstreams) {
        if (to_titer(f))
            return sni_resolve(f);
        /* sent by TPROXY to an address of titer's own machine: titer's datagrams to it would pass
         * the same firewall rule on the loopback interface and come back as a new flow */
        if (addr_is_local(&f->orig))
            return "loop";
        f->dst = f->orig;
        return NULL;
    }
    backend *be[RULE_MAX_LIST] = { 0 };
    for (uint8_t i = 0; FEAT_balance && i < r->n_upstreams; i++)
        if (r->upstreams[i].is_ip)
            be[i] = lb_backend(&r->upstreams[i].addr);
    uint64_t seq = r->rt ? atomic_fetch_add(&r->rt->lb_seq, 1) : 0;
    int i = FEAT_balance ? lb_choose(r, be, 0, client, seq, mono_ms()) : 0;
    if (i < 0)
        return "no-destination";
    if (!r->upstreams[i].is_ip)
        return resolve_start(f, r->upstreams[i].host, r->upstreams[i].port, NULL);
    f->dst = r->upstreams[i].addr;
    unmap(&f->dst);
    if ((f->be = be[i]))
        atomic_fetch_add(&f->be->active, 1);
    return NULL;
}

/* keep_client_ip: the socket to the server bound to the client's address (the kernel picks the
 * port). The server's replies to it pass the firewall's 'socket transparent' rule, as a TPROXY
 * flow's do, and are delivered to this socket. */
static const char *keep_client(flow *f, int fam)
{
    struct sockaddr_storage src = f->peer;
    if (src.ss_family == AF_INET)
        ((struct sockaddr_in *)&src)->sin_port = 0;
    else
        ((struct sockaddr_in6 *)&src)->sin6_port = 0;
    if (!set_transparent(f->sfd, fam))
        return "cannot use the client's address (" TRANSPARENT_NEEDS ")";
#ifdef __FreeBSD__
    uint32_t cookie = EGRESS_KEEP_COOKIE;       /* the state of titer's ipfw rules (sockarg) */
    if (setsockopt(f->sfd, SOL_SOCKET, SO_USER_COOKIE, &cookie, sizeof cookie) != 0)
        return "cannot mark the socket for ipfw (SO_USER_COOKIE)";
#endif
    return egress_bind(f->sfd, &src, fam);
}

#ifdef __OpenBSD__
/* The socket a diverted flow's replies leave from: bound to the original destination (SO_BINDANY, which needs root)
 * and connected to the client. titer-opener makes it and hands it over, whether titer runs as root or as its user
 * (the owner's decision of 21 December 2026: SO_BINDANY only in that one program). */
static const char *reply_socket(flow *f)
{
    return opener_udp_reply(&f->orig, &f->peer, &f->cfd);
}
#endif

#ifdef __linux__
/* Datagrams the kernel joined on their way in are read from fd in one call (read_joined). A kernel without UDP_GRO
 * (before 5.0) hands over one at a time, and none are joined on their way out then: the error needs no answer. */
static void take_joined(int fd)
{
    int one = 1;
    setsockopt(fd, IPPROTO_UDP, UDP_GRO, &one, sizeof one);
}
#endif

static const char *open_sockets(flow *f, const rule_t *r)
{
    int fam = f->dst.ss_family;
    f->sfd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (f->sfd < 0)
        return "socket";
    const char *why = egress_apply(f->sfd, r, fam, &f->dst);
    if (!why && g_c->listeners[f->li].keep_client_ip && !(r && r->has_bind))  /* the rule's bind wins */
        why = keep_client(f, fam);
    if (why)
        return why;
    if (connect(f->sfd, (const struct sockaddr *)&f->dst, sa_len(&f->dst)) != 0)
        return strerror(errno);
#if defined(__OpenBSD__)
    if (!to_titer(f)) {             /* replies from the original destination, as the client expects */
        const char *why2 = reply_socket(f);
        if (why2)
            return why2;
        if (!ep_add(f->cfd, &f->tc))
            return g_ep_why;
    }
#elif !defined(__linux__)
    /* FreeBSD: the replies leave from where pf's rdr-to delivered the flow (key), on a socket of the flow's own
     * connected to the client; pf's state gives them the original destination as their source */
    {
        int one = 1, cf = f->key.ss_family;
        f->cfd = socket(cf, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (f->cfd < 0)
            return "socket";
        if (setsockopt(f->cfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
            setsockopt(f->cfd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) != 0)
            return strerror(errno);
        if (bind(f->cfd, (const struct sockaddr *)&f->key, sa_len(&f->key)) != 0) {
            if (errno != EADDRINUSE && errno != EACCES)
                return strerror(errno);
            close(f->cfd);                      /* a reserved port, its listener root's: replies through that */
            f->cfd = -1;
        } else if (connect(f->cfd, (const struct sockaddr *)&f->peer, sa_len(&f->peer)) != 0) {
            return strerror(errno);
        } else if (!ep_add(f->cfd, &f->tc)) {
            return g_ep_why;
        }
    }
#else
    take_joined(f->sfd);
    if (!to_titer(f)) {             /* replies from the original destination, as the client expects */
        int one = 1, cf = f->orig.ss_family;
        f->cfd = socket(cf, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (f->cfd < 0)
            return "socket";
        if (!set_transparent(f->cfd, cf) || setsockopt(f->cfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) != 0 ||
            bind(f->cfd, (const struct sockaddr *)&f->orig, sa_len(&f->orig)) != 0 ||
            connect(f->cfd, (const struct sockaddr *)&f->peer, sa_len(&f->peer)) != 0)
            return strerror(errno);
        take_joined(f->cfd);
        if (!ep_add(f->cfd, &f->tc))
            return g_ep_why;
    }
#endif
    return ep_add(f->sfd, &f->ts) ? NULL : g_ep_why;
}

/* bytes a flow moved: its own count, and the totals of the metrics at once (not when the flow ends: a flow
 * of hours would show no throughput until its end); the totals are the sums of the flows' records, those
 * written and those to come. One quic thread writes them. */
static void flow_moved(flow *f, bool up, uint64_t n)
{
    if (up)
        f->up += n;
    else
        f->down += n;
    atomic_fetch_add_explicit(up ? &g_m_up[f->proto != P_QUIC] : &g_m_down[f->proto != P_QUIC], n, memory_order_relaxed);
    /* a flow that lasts adds its bytes to accounting at the next pass (acct_pass), the rest when it ends */
    if (FEAT_account && n && !f->adirty && account_enabled()) {
        if (!g_acc)
            g_acc_at = mono_ms() + ACCOUNT_FLUSH_MS;
        f->adirty = true;
        f->aprev = NULL;
        f->anext = g_acc;
        if (g_acc)
            g_acc->aprev = f;
        g_acc = f;
    }
}

/* Every ACCOUNT_FLUSH_MS while flows have bytes accounting does not hold: those bytes into the rows of their client and
 * host. t: the loop's poll timeout (ms, -1 none); returns it, shortened to the next pass. */
static int acct_pass(int t)
{
    if (!FEAT_account || !g_acc)
        return t;
    uint64_t now = mono_ms();
    if (now >= g_acc_at) {
        bool on = account_enabled(), cls = on && account_clients_enabled();
        for (flow *f = g_acc, *nx; f; f = nx) {
            nx = f->anext;
            f->anext = f->aprev = NULL;
            f->adirty = false;
            if (!on)
                continue;
            char cl[CLIENTADDR_LEN] = "";
            if (cls)
                clientaddr_text(&f->peer, false, cl, sizeof cl);
            char key[ACC_KEY_MAX];
            account_bytes(flow_acct_host(f, key), cl, f->up - f->up_acct, f->down - f->down_acct);
            f->up_acct = f->up;
            f->down_acct = f->down;
        }
        g_acc = NULL;
        return t;
    }
    int left = (int)(g_acc_at - now);
    return t < 0 || left < t ? left : t;
}

static void to_server(flow *f, const uint8_t *d, size_t n)
{
    if (send(f->sfd, d, n, 0) >= 0)
        flow_moved(f, true, (uint64_t)n);
}

static void decided(flow *f, const char *why);
static bool new_connection(const flow *f, const uint8_t *d, size_t n);

/* The facts the rules decide f by, from its hello th (NULL: none was read): the name into host
 * ("" without one), the fingerprint into ja4. */
static void hello_facts(const flow *f, const tls_hello *th, conn_facts *fs, char *host, char *ja4)
{
    *fs = (conn_facts){ .listener = g_c->listeners[f->li].name[0] ? g_c->listeners[f->li].name : NULL,
                        .minute_of_week = minute_of_week_now(), .family = f->peer.ss_family, .proto = f->proto };
    uint8_t a[16];
    sockaddr_to16(&f->peer, a);
    memcpy(fs->client, fs->family == AF_INET ? a + 12 : a, fs->family == AF_INET ? 4 : 16);
    /* 'dst': where the flow was sent; sent to titer itself, the address of its name (looked up when a
     * 'dst' rule is reached; with the address of the decision made after that lookup, if any) */
    if (!to_titer(f)) {
        fs->udp_port = port_of(&f->orig);
        facts_set_dst(fs, &f->orig);
    }
    else if (f->ddst.ss_family)
        facts_set_dst(fs, &f->ddst);
    else
        fs->dst_state = DST_ABSENT;             /* unknown once a name is read, below */
    host[0] = '\0';
    if (!th)
        return;
    if (th->sni_valid) {
        memcpy(host, th->sni, strlen(th->sni) + 1);
        fs->host = host;
        if (to_titer(f) && !f->ddst.ss_family)
            fs->dst_state = DST_UNKNOWN;
    }
    if (th->has_alpn) {
        fs->alpn = th->alpn;
        fs->alpn_len = th->alpn_len;
    }
    if (FEAT_ja4) {
        ja4_compute(th, ja4);
        fs->ja4 = ja4;
    }
    fs->ech = th->has_ech;
    fs->tls_version = th->best_version;
}

/* The facts of a decision waiting for the address of the flow's name ('dst' rules), with copies
 * of what pointed into the hello and the configuration. */
typedef struct qheld {
    conn_facts f;
    bool       check;                   /* the lookup is for connect_mismatch (f.cm_unknown), not for 'dst' */
    uint8_t    alpn[TLS_HELLO_ALPN_RAW];
    char       ja4[JA4_LEN + 1];
    char       listener[RULE_NAME_MAX];
} qheld;

/* The rest of a decision with rule r. lookup: 1 f->dst is the name's address the rules decided with,
 * -1 that lookup failed, 0 there was none. A flow to the name itself goes only to an address the
 * rules decided with: after a failed lookup it is refused, never looked up again unchecked. */
static void finish(flow *f, const rule_t *r, int lookup)
{
    uint8_t a[16];
    sockaddr_to16(&f->peer, a);
    f->rule = r;
    const config *lc = live_acquire();
    bool allow = r ? r->verdict == V_ALLOW : lc && lc->default_verdict == V_ALLOW;
    live_release(lc);
    const char *why = allow ? NULL : "denied";
    if (f->proto == P_QUIC && !f->hello_ok)
        why = "bad-hello";               /* the server may read the hello titer could not: no name-blind pass */
    if (allow && r && (r->via_kind || r->proxy_protocol || r->ratelimit || r->bind_classifier))
        why = "the rule's actions do not apply to UDP (via, proxy_protocol, ratelimit, bind classifier)";
    if (!why && g_c->listeners[f->li].keep_client_ip && to_titer(f))
        why = "keep_client_ip does not apply to a flow sent to titer's own address";
    if (!why) {
        if (lookup && !(r && r->n_upstreams))
            why = lookup > 0 ? NULL : "resolve-failed";
        else
            why = choose_dst(f, r, a);
    }
    if (!why && f->state == F_RESOLVE)
        return;                         /* decided when the name is resolved: resolved() */
    decided(f, why);
}

/* Decide f by its hello (th, or NULL: none was read), then send on what was held. */
static void decide(flow *f, int status, const tls_hello *th)
{
    conn_facts fs;
    char ja4[JA4_LEN + 1];
    uint8_t a[16];
    sockaddr_to16(&f->peer, a);
    /* authenticated QUIC is quic, also without a usable hello; anything else is plain udp */
    f->proto = status == QUIC_OK || (f->qs && f->qs->version) ? P_QUIC : P_UDP;
    kind_move(f);
    hello_facts(f, th, &fs, f->host, ja4);
    f->hello_ok = status == QUIC_OK;
    for (size_t i = 0; fs.alpn && i < fs.alpn_len;) {      /* length-prefixed protocol names */
        size_t l = fs.alpn[i++];
        if (l == 2 && i + 2 <= fs.alpn_len && fs.alpn[i] == 'h' && fs.alpn[i + 1] == '3')
            f->h3 = true;
        i += l;
    }
    if (fs.host) {                      /* an internal host (src/inthost.h): never relayed; the browser falls back to TCP */
        const config *lc = live_acquire();
        unsigned ik = inthost_kind(lc, fs.host);
        live_release(lc);
        if (ik) {
            f->rule = NULL;
            decided(f, "internal-page");
            return;
        }
    }
    f->rs = rules_acquire();
    /* sent to an address the client chose with a name in the hello: whether that address is one of the name's
     * is known after a lookup, made when a rule asks for connect_mismatch */
    if (fs.host && !to_titer(f) && fs.dst_state == DST_KNOWN && rules_have_cmismatch(f->rs))
        fs.cm_unknown = true;
    bool need_dst = false;
    const rule_t *r = f->rs ? rules_match_dst(f->rs, &fs, &need_dst) : NULL;
    (void)a;
    if (need_dst) {                     /* the name's address first: resolved() decides */
        qheld *h = malloc(sizeof *h);
        const char *why = !h ? "out of memory"
                        : fs.cm_unknown ? resolve_start(f, f->host, port_of(&f->orig), &f->orig) : sni_resolve(f);
        if (why) {
            free(h);
            f->rule = NULL;
            decided(f, why);
            return;
        }
        h->f = fs;
        h->check = fs.cm_unknown;
        h->f.host = f->host;
        if (fs.alpn) {
            memcpy(h->alpn, fs.alpn, fs.alpn_len);
            h->f.alpn = h->alpn;
        }
        if (fs.ja4) {
            snprintf(h->ja4, sizeof h->ja4, "%s", fs.ja4);
            h->f.ja4 = h->ja4;
        }
        if (fs.listener) {
            snprintf(h->listener, sizeof h->listener, "%s", fs.listener);
            h->f.listener = h->listener;
        }
        f->hf = h;
        return;
    }
    finish(f, r, 0);
}

/* The connection read by s becomes the one decided on. False: out of memory. */
static bool decide_on(flow *f, const quic_hello_state *s)
{
    uint8_t *hello = malloc(s->need);
    if (!hello)
        return false;
    memcpy(hello, s->buf, s->need);
    free(f->hello);
    f->hello = hello;
    f->hello_len = s->need;
    f->dcid_len = s->dcid_len;
    memcpy(f->dcid, s->dcid, f->dcid_len);
    f->version = s->version;
    return true;
}

/* The destination is known (or why not): sockets, then what was held goes out. */
static void decided(flow *f, const char *why)
{
    const rule_t *r = f->rule;
    if (!why && config_own_socket(g_c, &f->dst, true))      /* a quic or dns listener of titer's */
        why = "loop";
    if (!why)
        why = open_sockets(f, r);
    if (!why && f->qs->dcid_len && !decide_on(f, f->qs))    /* 0: a flow decided as plain UDP */
        why = "out of memory";
    char cl[CLIENTADDR_LEN], ds[64];
    if (why || (r && r->log) || log_enabled(LOG_DEBUG)) {
        clientaddr_text(&f->peer, true, cl, sizeof cl);
        sockaddr_format(f->dst.ss_family ? &f->dst : &f->orig, ds, sizeof ds);
    }
    if (!why) {
        if ((r && r->log) || log_enabled(LOG_DEBUG))
            log_msg(r && r->log ? LOG_INFO : LOG_DEBUG, "quic %s -> %s %s: %s", cl, ds, f->host[0] ? f->host : "-",
                    r ? "rule" : "default");
        /* what was held (read with the hello, or unread during a lookup) goes on as a datagram
         * after the decision would: an Initial of another connection is dropped */
        for (dgram *d = f->held; d; d = d->next)
            if (new_connection(f, d->d, d->len))
                flow_moved(f, true, (uint64_t)d->len);
            else
                to_server(f, d->d, d->len);
        hello_end(f);
        f->state = F_RELAY;
        f->relayed = true;
        return;
    }
    if (!strcmp(why, "internal-page"))
        log_debug("quic %s -> %s %s: an internal host: dropped (TCP serves it)", cl, ds, f->host);
    else if (strcmp(why, "denied"))
        log_info("quic %s -> %s %s: refused: %s", cl, ds, f->host[0] ? f->host : "-", why);
    else if ((r && r->log) || log_enabled(LOG_DEBUG))
        log_msg(r && r->log ? LOG_INFO : LOG_DEBUG, "quic %s -> %s %s: denied", cl, ds, f->host[0] ? f->host : "-");
    close_fd(&f->cfd);
    close_fd(&f->sfd);
    if (f->be) {
        atomic_fetch_sub(&f->be->active, 1);
        f->be = NULL;
    }
    flow_end(f, strcmp(why, "denied") ? (strcmp(why, "loop") && strcmp(why, "no-destination") &&
                                         strcmp(why, "bad-hello") && strcmp(why, "resolve-failed") &&
                                         strcmp(why, "internal-page") ? "refused" : why)
                                      : "denied");
    hello_end(f);
    f->state = F_DROP;               /* the rest is dropped undecided, until hello_timeout passes without a datagram */
}

/* The address of a lookup to use: the first of the client's family when the name has one
 * (keep_client_ip binds the client's address to the socket), else the first. */
static int pick_addr(const res_job *j, int family)
{
    for (int k = 0; k < j->n; k++)
        if (j->addr[k].ss_family == family)
            return k;
    return 0;
}

/* The lookup for connect_mismatch of a held decision is back: found (the flow's destination is among the
 * name's addresses), else not, or the lookup failed (failed: why). Both count as a mismatch; the rules decide
 * again with the fact known, and the flow goes to the address it was sent to. */
static void checked(flow *f, bool found, const char *failed)
{
    qheld *h = f->hf;
    f->hf = NULL;
    h->f.cm_unknown = false;
    h->f.connect_mismatch = f->cmis = !found;
    if (!found) {
        char a[64];
        sockaddr_format(&f->orig, a, sizeof a);
        if (failed)
            log_info("connect_mismatch: %s: the name %s could not be looked up (%s): counted as a mismatch", a,
                     f->host, failed);
        else
            log_info("connect_mismatch: %s is not an address of %s", a, f->host);
    }
    const rule_t *r = f->rs ? rules_match(f->rs, &h->f) : NULL;
    free(h);
    f->state = F_HELLO;                 /* deciding again */
    finish(f, r, 0);
}

/* The lookup of a flow in F_RESOLVE came back. */
static void resolved(flow *f, res_job *j)
{
    f->res = NULL;
    if (f->hf && f->hf->check) {
        bool found = !j->err && j->found;
        if (j->err)
            log_info("cannot resolve %s: %s", j->host, gai_strerror(j->err));
        free(j);
        checked(f, found, found ? NULL : "resolve-failed");
        return;
    }
    if (f->hf) {                        /* for the 'dst' rules: decide now, with the address */
        qheld *h = f->hf;
        f->hf = NULL;
        bool ok = !j->err && j->n > 0;
        if (ok) {
            f->dst = j->addr[pick_addr(j, f->peer.ss_family)];
            unmap(&f->dst);
            f->ddst = f->dst;
            facts_set_dst(&h->f, &f->dst);
        } else {
            log_info("cannot resolve %s: %s", j->host, j->err ? gai_strerror(j->err) : "no address");
            memset(&f->dst, 0, sizeof f->dst);
            h->f.dst_state = DST_ABSENT;
        }
        free(j);
        const rule_t *r = f->rs ? rules_match(f->rs, &h->f) : NULL;
        free(h);
        f->state = F_HELLO;             /* deciding again */
        finish(f, r, ok ? 1 : -1);
        return;
    }
    if (j->err) {
        log_info("cannot resolve %s: %s", j->host, gai_strerror(j->err));
        free(j);
        decided(f, "resolve-failed");
        return;
    }
    f->dst = j->addr[pick_addr(j, f->peer.ss_family)];
    unmap(&f->dst);
    free(j);
    decided(f, NULL);
}

/* ---- datagrams -------------------------------------------------------------- */

static void hold(flow *f, const uint8_t *d, size_t n)
{
    dgram *g = malloc(sizeof *g + n);
    if (!g)
        return;
    g->next = NULL;
    g->len = n;
    memcpy(g->d, d, n);
    *f->held_tail = g;
    f->held_tail = &g->next;
    f->n_held++;
    f->held_bytes += n;
}

static flow *flow_new(uint32_t li, const struct sockaddr_storage *peer, const struct sockaddr_storage *orig,
                      const struct sockaddr_storage *key)
{
    const config *lc = live_acquire();
    uint32_t max = lc ? lc->max_connections : 0, per = lc ? lc->max_connections_per_client : 0;
    live_release(lc);
    if (g_climit && (per != g_climit_max || max != g_climit_cap) && climit_set(g_climit, per, max)) {
        g_climit_max = per;             /* a reload: from now on */
        g_climit_cap = max;
    }
    if (g_npending >= QUIC_PENDING || (max && g_nflows >= max))
        return NULL;
    uint8_t a[16];
    sockaddr_to16(peer, a);
    bool held = false, hheld = false;
    if (g_climit && (!climit_acquire(g_climit, a, &held) || !climit_acquire(g_hellos, a, &hheld))) {
        if (held)
            climit_release(g_climit, a);
        return NULL;
    }
    flow *f = calloc(1, sizeof *f);
    quic_hello_state *qs = malloc(sizeof *qs);
    if (!f || !qs) {
        free(f);
        free(qs);
        if (held)
            climit_release(g_climit, a);
        if (hheld)
            climit_release(g_hellos, a);
        return NULL;
    }
    memcpy(f->addr, a, 16);
    f->limit_held = held;
    f->hello_held = hheld;
    quic_hello_init(qs);
    f->qs = qs;
    f->tc = (tag){ K_CLIENT, f };
    f->ts = (tag){ K_SERVER, f };
    f->cfd = f->sfd = -1;
    f->li = li;
    f->peer = *peer;
    f->orig = *orig;
    f->key = *key;
    f->held_tail = &f->held;
    f->start_ms = f->last_ms = mono_ms();
    f->id = proxy_next_id();
    atomic_fetch_add_explicit(&g_m_active[li], 1, memory_order_relaxed);
    f->lk = f->proto != P_QUIC;
    atomic_fetch_add_explicit(&g_m_kact[f->lk], 1, memory_order_relaxed);
    size_t b = bucket(li, peer, key);
    f->hnext = g_hash[b];
    g_hash[b] = f;
    f->next = g_flows;
    if (g_flows)
        g_flows->prev = f;
    g_flows = f;
    g_nflows++;
    g_npending++;
    return f;
}

/* A QUIC variable-length integer at d[*p] within n bytes; false when it does not fit. */
static bool varint_at(const uint8_t *d, size_t n, size_t *p, uint64_t *v)
{
    if (*p >= n)
        return false;
    size_t len = (size_t)1 << (d[*p] >> 6);
    if (len > n - *p)
        return false;
    *v = d[*p] & 0x3f;
    for (size_t i = 1; i < len; i++)
        *v = *v << 8 | d[*p + i];
    *p += len;
    return true;
}

/* The long-header packets coalesced in a client datagram: false when one after the first has
 * another version or DCID than the first, or one has a version not read here. A sender never
 * coalesces packets with different connection IDs (RFC 9000 section 12.2), but a receiver need
 * not ignore them, and a server that speaks several versions may take each packet by its own
 * version field: such a packet is another connection the rules never saw. Only headers are read,
 * nothing is decrypted; the walk ends at a short header, a Retry (no Length field) or a header
 * that does not fit, where a server's parse ends too. */
static bool coalesced_alike(const uint8_t *d, size_t n)
{
    size_t pos = 0;
    uint32_t v0 = 0;
    while (n - pos >= 6 && (d[pos] & 0x80)) {
        uint32_t v = (uint32_t)d[pos + 1] << 24 | (uint32_t)d[pos + 2] << 16 | (uint32_t)d[pos + 3] << 8 | d[pos + 4];
        uint8_t dl = d[pos + 5];
        if (dl > n - pos - 6)
            break;
        if (!pos)
            v0 = v;
        else if (v != v0 || dl != d[5] || memcmp(d + pos + 6, d + 6, dl) != 0)
            return false;
        if (v != QUIC_V1 && v != QUIC_V2)
            return false;
        size_t p = pos + 6 + dl;
        uint64_t tl, len;
        if (p >= n || (size_t)d[p] >= n - p)
            break;
        p += 1u + d[p];                                    /* SCID */
        unsigned type = d[pos] >> 4 & 3;
        if (type == (v == QUIC_V2 ? 0u : 3u))              /* Retry */
            break;
        if (type == (v == QUIC_V2 ? 1u : 0u)) {            /* an Initial's token */
            if (!varint_at(d, n, &p, &tl) || tl > n - p)
                break;
            p += (size_t)tl;
        }
        if (!varint_at(d, n, &p, &len) || len > n - p)
            break;
        pos = p + (size_t)len;
    }
    return true;
}

static bool same_dcid(const uint8_t *d, size_t n, const uint8_t *cid, uint8_t len)
{
    return n >= 6u + len && quic_peek_version(d, n) && d[5] == len && memcmp(d + 6, cid, len) == 0;
}

/* A client Initial of another QUIC connection on a relayed flow's addresses: its DCID or its
 * version differs from the one decided on (any DCID, on a flow decided as plain UDP) and it is
 * protected with the keys of its own DCID and version. A server answers an Initial of a version it
 * does not speak with a Version Negotiation and keeps nothing, so the client's next Initial under
 * the same DCID in another version starts another connection. The client's later Initials of the
 * same connection carry the server's connection ID but keep the keys of the first DCID (RFC 9001
 * section 5.2), so they do not authenticate here. Such a datagram is dropped: it would open a
 * connection to any name the rules never saw (a datagram of junk first would otherwise let any
 * QUIC hello through a 'proto udp' rule). On a flow decided as QUIC, a long header of a version
 * not read here (draft-29, gQUIC, any other) under any DCID is dropped too: its hello cannot be
 * read, and a server that still speaks that version would open a connection to an unseen name.
 * Compatible version negotiation (RFC 9368) moves a connection only between versions read here
 * (v1 and v2); the client's later packets in the negotiated version carry the server's
 * connection ID and do not authenticate as an Initial of their own, so they go on. An Initial
 * that authenticates under its own DCID in a datagram below 1200 bytes is another connection as
 * well: a conforming server discards it (RFC 9000 section 14.1), one that does not would read a
 * hello titer skipped. A datagram that coalesces a packet of another version or DCID behind its
 * first one is another connection too (coalesced_alike). An Initial under the DCID and version
 * decided on is read as well: those two alone do not make it one of that connection. The client
 * uses that DCID until the server's first packet reaches it, and has only the hello decided on to
 * send under it, in the same bytes. An Initial with other bytes, or one that the connection's keys
 * do not open, is another connection (quic_hello_again). A DCID of any length is read: the one a
 * server chose for its Retry may be shorter than 8 bytes. */
static bool new_connection(const flow *f, const uint8_t *d, size_t n)
{
    if (n < 6 || !quic_peek_version(d, n))
        return false;
    if (f->dcid_len && !coalesced_alike(d, n))
        return true;
    if (f->dcid_len && same_dcid(d, n, f->dcid, f->dcid_len) && quic_peek_version(d, n) == f->version) {
        quic_hello_whole(&g_probe, f->version, f->dcid, f->dcid_len, f->hello, f->hello_len);
        return !quic_hello_again(&g_probe, d, n, g_scratch);
    }
    quic_hello_init(&g_probe);
    g_probe.any_dcid = true;
    tls_hello th;
    int rc = quic_hello_feed(&g_probe, d, n, g_scratch, &th);
    if (rc == QUIC_UNKNOWN_VER)         /* a version not read here (draft-29, gQUIC, any other): */
        return f->dcid_len != 0;        /* on a flow decided as QUIC, another connection, unread */
    if (rc == QUIC_IGNORED)             /* authenticated in a datagram below 1200 bytes: skipped by */
        return g_probe.small;           /* the reader as by a conforming server, still another one */
    return rc != QUIC_NOT_QUIC;
}

/* A server's Retry on a relayed QUIC flow: the client's next Initials come under the Retry's
 * connection ID, protected with the keys of that one, and carry the hello again (RFC 9000 section
 * 17.2.5.2). They are read before they go on (retry_hello). Only the first Retry counts, as for
 * the client. */
static void retry_seen(flow *f, const uint8_t *d, size_t n)
{
    uint8_t scid[QUIC_CID_MAX];
    size_t sl;
    if (f->retried || f->proto != P_QUIC || !f->dcid_len || !(sl = quic_retry_scid(d, n, scid)))
        return;
    f->retried = true;
    if (!(f->rqs = malloc(sizeof *f->rqs)))
        return;                         /* its Initials are then dropped as another connection */
    quic_hello_init(f->rqs);
    f->rqs->any_dcid = true;
    f->rdcid_len = (uint8_t)sl;
    memcpy(f->rdcid, scid, sl);
}

/* The hello after a Retry decided as the flow was: the same name and the same rule. */
static bool same_decision(const flow *f, const tls_hello *th)
{
    conn_facts fs;
    char host[TITER_HOST_MAX + 1], ja4[JA4_LEN + 1];
    hello_facts(f, th, &fs, host, ja4);
    if (strcmp(host, f->host))
        return false;
    fs.connect_mismatch = f->cmis;      /* the same name to the same address: as checked for the decision */
    const rule_t *r = f->rs ? rules_match(f->rs, &fs) : NULL;
    return r == f->rule;
}

/* A datagram under the connection ID of the server's Retry: held until the hello in it is read,
 * then sent on when it is decided as the flow was; else dropped with what was held, and later
 * Initials under that ID are another connection (new_connection). */
static void retry_hello(flow *f, const uint8_t *d, size_t n)
{
    tls_hello th;
    int rc = quic_hello_feed(f->rqs, d, n, g_scratch, &th);
    if (f->n_held < QUIC_HOLD && f->held_bytes < QUIC_HOLD_BYTES)
        hold(f, d, n);
    else
        rc = QUIC_TOO_BIG;
    if (rc == QUIC_MORE || rc == QUIC_IGNORED)
        return;
    const char *why = rc != QUIC_OK ? quic_strerror(rc) : !same_decision(f, &th) ? "another name or rule" : NULL;
    if (!why && !decide_on(f, f->rqs))
        why = "out of memory";
    if (!why) {
        /* what was held goes on as a datagram after the decision would: one the reader skipped
         * (another version under that ID, with a hello of its own) is another connection */
        for (dgram *g = f->held; g; g = g->next)
            if (new_connection(f, g->d, g->len))
                flow_moved(f, true, (uint64_t)g->len);
            else
                to_server(f, g->d, g->len);
    } else {
        char cl[CLIENTADDR_LEN];
        clientaddr_text(&f->peer, true, cl, sizeof cl);
        log_info("quic %s %s: the hello after the server's Retry is dropped: %s", cl, f->host[0] ? f->host : "-", why);
        flow_moved(f, true, f->held_bytes);
    }
    held_free(f);
    free(f->rqs);
    f->rqs = NULL;
    f->rdcid_len = 0;
}

/* A datagram of the client's (from the listener, or on the flow's own socket). */
static void from_client(flow *f, const uint8_t *d, size_t n)
{
    f->last_ms = mono_ms();
    if (f->state == F_RELAY) {
        if (f->rdcid_len && same_dcid(d, n, f->rdcid, f->rdcid_len)) {
            retry_hello(f, d, n);
            return;
        }
        if (new_connection(f, d, n)) {
            flow_moved(f, true, (uint64_t)n);
            return;
        }
        to_server(f, d, n);
        return;
    }
    if (f->state == F_DROP) {           /* logged when it was decided: what comes after is in no record */
        f->up += n;
        return;
    }
    if (f->state == F_RESOLVE) {        /* held for the server, within the hold limits */
        if (f->n_held < QUIC_HOLD && f->held_bytes < QUIC_HOLD_BYTES)
            hold(f, d, n);
        else
            flow_moved(f, true, (uint64_t)n);
        return;
    }
    tls_hello th;
    int rc = quic_hello_feed(f->qs, d, n, g_scratch, &th);
    hold(f, d, n);
    if (rc == QUIC_OK)
        decide(f, rc, &th);
    else if (rc < 0)
        decide(f, rc, NULL);
    else if (f->n_held >= QUIC_HOLD || f->held_bytes >= QUIC_HOLD_BYTES)
        decide(f, QUIC_TOO_BIG, NULL);      /* the hello may never come: decided without it */
}

static void listen_read(lsock *s)
{
    for (int k = 0; k < 64; k++) {
        struct sockaddr_storage peer, orig = { 0 };
        uint8_t ctl[256];
        struct iovec iov = { g_buf, sizeof g_buf };
        struct msghdr m = { .msg_name = &peer, .msg_namelen = sizeof peer, .msg_iov = &iov, .msg_iovlen = 1,
                            .msg_control = ctl, .msg_controllen = sizeof ctl };
        ssize_t n = recvmsg(s->fd, &m, 0);
        if (n < 0)
            return;
#ifdef __linux__
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if ((c->cmsg_level == SOL_IP && c->cmsg_type == IP_ORIGDSTADDR) ||
                (c->cmsg_level == SOL_IPV6 && c->cmsg_type == IPV6_ORIGDSTADDR))
                memcpy(&orig, CMSG_DATA(c), c->cmsg_level == SOL_IP ? sizeof(struct sockaddr_in)
                                                                     : sizeof(struct sockaddr_in6));
        if (!orig.ss_family || n == 0)
            continue;
        unmap(&peer);
        unmap(&orig);
        struct sockaddr_storage key = orig;
#elif defined(__OpenBSD__)
        /* pf's divert-to: the original destination, address and port, of each datagram */
        uint16_t dport = 0;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVDSTADDR &&
                c->cmsg_len >= CMSG_LEN(sizeof(struct in_addr))) {
                struct sockaddr_in *o4 = (struct sockaddr_in *)&orig;
                o4->sin_len = sizeof *o4;
                o4->sin_family = AF_INET;
                memcpy(&o4->sin_addr, CMSG_DATA(c), sizeof o4->sin_addr);
            } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO &&
                       c->cmsg_len >= CMSG_LEN(sizeof(struct in6_pktinfo))) {
                struct sockaddr_in6 *o6 = (struct sockaddr_in6 *)&orig;
                o6->sin6_len = sizeof *o6;
                o6->sin6_family = AF_INET6;
                memcpy(&o6->sin6_addr, &((const struct in6_pktinfo *)CMSG_DATA(c))->ipi6_addr, sizeof o6->sin6_addr);
            } else if (((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVDSTPORT) ||
                        (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVDSTPORT)) &&
                       c->cmsg_len >= CMSG_LEN(sizeof dport)) {
                memcpy(&dport, CMSG_DATA(c), sizeof dport);       /* network order */
            }
        }
        if (!orig.ss_family || !dport || n == 0)
            continue;
        if (orig.ss_family == AF_INET)
            ((struct sockaddr_in *)&orig)->sin_port = dport;
        else
            ((struct sockaddr_in6 *)&orig)->sin6_port = dport;
        struct sockaddr_storage key = orig;
#else
        /* the address this datagram came to, with the listener's port: where pf's rdr-to sent it */
        struct sockaddr_storage key = { 0 };
        uint16_t lport = port_of(&g_c->listeners[s->li].addr);
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
            if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_RECVDSTADDR) {
                struct sockaddr_in *k4 = (struct sockaddr_in *)&key;
                k4->sin_len = sizeof *k4;
                k4->sin_family = AF_INET;
                k4->sin_port = htons(lport);
                memcpy(&k4->sin_addr, CMSG_DATA(c), sizeof k4->sin_addr);
            } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_PKTINFO) {
                struct sockaddr_in6 *k6 = (struct sockaddr_in6 *)&key;
                k6->sin6_len = sizeof *k6;
                k6->sin6_family = AF_INET6;
                k6->sin6_port = htons(lport);
                memcpy(&k6->sin6_addr, &((const struct in6_pktinfo *)CMSG_DATA(c))->ipi6_addr, sizeof k6->sin6_addr);
            }
        if (!key.ss_family || n == 0)
            continue;
        unmap(&peer);
        unmap(&key);
        flow *f0 = find(s->li, &peer, &key);
        if (f0) {
            from_client(f0, g_buf, (size_t)n);
            continue;
        }
        /* a new flow: its original destination from pf's state; none, it was sent to this host itself */
        if (!pfnat_lookup_addr(IPPROTO_UDP, &peer, &key, &orig))
            orig = key;
        unmap(&orig);
#endif
        flow *f = find(s->li, &peer, &key);
        if (!f && !(f = flow_new(s->li, &peer, &orig, &key))) {
            g_dropped++;                /* logged at most every 10 s: a flood must not flood the log */
            uint64_t now = mono_ms();
            if (!g_drop_logged_ms || now - g_drop_logged_ms >= 10000) {
                log_warn("quic: %llu new flow(s) dropped: %zu flows, %zu waiting for a hello (limits: "
                         "max_connections, max_connections_per_client, %d waiting, %d per client)",
                         (unsigned long long)g_dropped, g_nflows, g_npending, QUIC_PENDING, QUIC_PENDING_CLIENT);
                g_dropped = 0;
                g_drop_logged_ms = now;
            }
            continue;
        }
        from_client(f, g_buf, (size_t)n);
    }
}

#ifdef __linux__
/* m, which has room for it behind its control messages, sends datagrams of seg bytes each, the last one maybe shorter */
static void add_segment(struct msghdr *m, size_t seg)
{
    uint16_t v = (uint16_t)seg;
    struct cmsghdr *c = (struct cmsghdr *)((uint8_t *)m->msg_control + m->msg_controllen);
    c->cmsg_level = IPPROTO_UDP;
    c->cmsg_type = UDP_SEGMENT;
    c->cmsg_len = CMSG_LEN(sizeof v);
    memcpy(CMSG_DATA(c), &v, sizeof v);
    m->msg_controllen += CMSG_SPACE(sizeof v);
}
#endif

/* A reply for a flow sent to titer's own address: from that address, out of the listener (Linux; on FreeBSD every
 * relayed flow has its own socket). seg: 0, or several datagrams of that many bytes each (Linux, send_joined).
 * Returns false when it was not sent. */
static bool reply_via_listener(flow *f, uint8_t *d, size_t n, size_t seg)
{
#ifndef __linux__
    (void)seg;
    /* FreeBSD: from the address pf's rdr-to delivered the flow to (key), which pf's state turns back into the
     * original destination; through the sandbox helper in capability mode (a destination address) */
    int fd = -1;
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].li == f->li)
            fd = g_ls[i].fd;
    if (fd < 0)
        return false;
    union {
        uint8_t b[CMSG_SPACE(sizeof(struct in6_pktinfo))];
        struct cmsghdr align;
    } ctl;
    memset(&ctl, 0, sizeof ctl);
    struct sockaddr_storage to = f->peer;
    struct iovec iov = { d, n };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.b };
    struct cmsghdr *c = (struct cmsghdr *)ctl.b;
    if (g_c->listeners[f->li].addr.ss_family == AF_INET6 && to.ss_family == AF_INET) {
        /* a dual-stack listener (*:PORT) is an IPv6 socket: an IPv4 client in the mapped form, which udp6_send
         * hands to the IPv4 output with the IP_SENDSRCADDR below (an IPv4 address is refused, EAFNOSUPPORT) */
        struct sockaddr_in a4;
        memcpy(&a4, &to, sizeof a4);
        struct sockaddr_in6 a6 = { .sin6_len = sizeof a6, .sin6_family = AF_INET6, .sin6_port = a4.sin_port };
        a6.sin6_addr.s6_addr[10] = a6.sin6_addr.s6_addr[11] = 0xff;
        memcpy(a6.sin6_addr.s6_addr + 12, &a4.sin_addr, 4);
        memset(&to, 0, sizeof to);
        memcpy(&to, &a6, sizeof a6);
    }
    if (f->key.ss_family == AF_INET) {
        c->cmsg_level = IPPROTO_IP;
        c->cmsg_type = IP_SENDSRCADDR;
        c->cmsg_len = CMSG_LEN(sizeof(struct in_addr));
        memcpy(CMSG_DATA(c), &((const struct sockaddr_in *)&f->key)->sin_addr, sizeof(struct in_addr));
        m.msg_controllen = CMSG_SPACE(sizeof(struct in_addr));
    } else {
        struct in6_pktinfo pi = { .ipi6_addr = ((const struct sockaddr_in6 *)&f->key)->sin6_addr };
        c->cmsg_level = IPPROTO_IPV6;
        c->cmsg_type = IPV6_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof pi);
        memcpy(CMSG_DATA(c), &pi, sizeof pi);
        m.msg_controllen = CMSG_SPACE(sizeof pi);
    }
    m.msg_name = &to;
    m.msg_namelen = sa_len(&to);
    if (sendmsg(fd, &m, 0) < 0)
        return false;
    flow_moved(f, false, (uint64_t)n);
    return true;
}
#else
    int fd = -1;
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].li == f->li)
            fd = g_ls[i].fd;
    if (fd < 0)
        return false;                   /* drained */
    union {
        uint8_t b[CMSG_SPACE(sizeof(struct in6_pktinfo)) + CMSG_SPACE(sizeof(uint16_t))];
        struct cmsghdr align;
    } ctl;
    memset(&ctl, 0, sizeof ctl);
    struct sockaddr_storage to = f->peer;
    struct iovec iov = { d, n };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.b };
    struct cmsghdr *c = (struct cmsghdr *)ctl.b;
    bool v6sock = g_c->listeners[f->li].addr.ss_family == AF_INET6;
    if (v6sock && to.ss_family == AF_INET) {            /* back to the mapped form for that socket */
        struct sockaddr_in a4;
        memcpy(&a4, &to, sizeof a4);
        struct sockaddr_in6 a6 = { .sin6_family = AF_INET6, .sin6_port = a4.sin_port };
        a6.sin6_addr.s6_addr[10] = a6.sin6_addr.s6_addr[11] = 0xff;
        memcpy(a6.sin6_addr.s6_addr + 12, &a4.sin_addr, 4);
        memset(&to, 0, sizeof to);
        memcpy(&to, &a6, sizeof a6);
    }
    if (f->orig.ss_family == AF_INET) {
        c->cmsg_level = SOL_IP;
        c->cmsg_type = IP_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(struct in_pktinfo));
        ((struct in_pktinfo *)CMSG_DATA(c))->ipi_spec_dst = ((const struct sockaddr_in *)&f->orig)->sin_addr;
        m.msg_controllen = CMSG_SPACE(sizeof(struct in_pktinfo));
    } else {
        c->cmsg_level = SOL_IPV6;
        c->cmsg_type = IPV6_PKTINFO;
        c->cmsg_len = CMSG_LEN(sizeof(struct in6_pktinfo));
        ((struct in6_pktinfo *)CMSG_DATA(c))->ipi6_addr = ((const struct sockaddr_in6 *)&f->orig)->sin6_addr;
        m.msg_controllen = CMSG_SPACE(sizeof(struct in6_pktinfo));
    }
    m.msg_name = &to;
    m.msg_namelen = sa_len(&to);
    if (seg)
        add_segment(&m, seg);
    if (sendmsg(fd, &m, 0) < 0)
        return false;
    flow_moved(f, false, (uint64_t)n);
    return true;
}
#endif

static void to_client(flow *f, uint8_t *d, size_t n)
{
    if (f->cfd < 0)
        reply_via_listener(f, d, n, 0);
    else if (send(f->cfd, d, n, 0) >= 0)
        flow_moved(f, false, (uint64_t)n);
}

/* What fd holds next, into g_buf: one datagram, or several the kernel joined (UDP_GRO), which are of one sender, in
 * the order they came, *seg bytes each, the last one maybe shorter. *seg is never 0; g_buf holds the most the kernel
 * joins (below 64 KiB, as one datagram). from: their sender, NULL when it is not asked for. */
static ssize_t read_joined(int fd, struct sockaddr_storage *from, size_t *seg)
{
#ifdef __linux__
    union {
        uint8_t b[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctl;
    struct iovec iov = { g_buf, sizeof g_buf };
    struct msghdr m = { .msg_name = from, .msg_namelen = from ? sizeof *from : 0, .msg_iov = &iov, .msg_iovlen = 1,
                        .msg_control = ctl.b, .msg_controllen = sizeof ctl.b };
    ssize_t n = recvmsg(fd, &m, 0);
    int joined = 0;
    const struct cmsghdr *c = n > 0 ? CMSG_FIRSTHDR(&m) : NULL;
    if (c && c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_GRO)
        memcpy(&joined, CMSG_DATA(c), sizeof joined);
    *seg = joined > 0 ? (size_t)joined : n > 0 ? (size_t)n : 1;
#else
    socklen_t fl = sizeof *from;
    ssize_t n = recvfrom(fd, g_buf, sizeof g_buf, 0, (struct sockaddr *)from, from ? &fl : NULL);
    *seg = n > 0 ? (size_t)n : 1;
#endif
    return n;
}

#ifdef __linux__
/* Datagrams of seg bytes each (the last one maybe shorter), at most JOINED of them, sent in one call that the kernel
 * takes apart (UDP_SEGMENT). Returns false when none of them was sent. The kernel refuses a route or an interface it
 * cannot take them apart for (EIO), and a seg above the path's MTU (EINVAL or EMSGSIZE, by version), where a datagram
 * alone goes out in fragments: from then on the flow's datagrams that way go one by one. */
static bool send_joined(flow *f, bool up, uint8_t *d, size_t n, size_t seg)
{
    bool sent;
    if (up || f->cfd >= 0) {
        union {
            uint8_t b[CMSG_SPACE(sizeof(uint16_t))];
            struct cmsghdr align;
        } ctl = { 0 };
        struct iovec iov = { d, n };
        struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.b };
        add_segment(&m, seg);
        sent = sendmsg(up ? f->sfd : f->cfd, &m, 0) >= 0;
        if (sent)
            flow_moved(f, up, (uint64_t)n);
    } else {
        sent = reply_via_listener(f, d, n, seg);
    }
    if (!sent && (errno == EIO || errno == EINVAL || errno == EMSGSIZE))
        f->apart[up] = true;
    return sent;
}
#endif

/* What read_joined gave sent on, up to the server or down to the client: the same datagrams in the same order. Those
 * the kernel does not take joined, for whatever reason, go one by one, each with a result of its own. */
static void send_on(flow *f, bool up, uint8_t *d, size_t n, size_t seg)
{
#ifdef __linux__
    while (n > seg && !f->apart[up]) {
        size_t k = n < seg * JOINED ? n : seg * JOINED;
        if (!send_joined(f, up, d, k, seg))
            break;
        d += k;
        if (!(n -= k))
            return;
    }
#endif
    for (size_t o = 0; !o || o < n; o += seg) {         /* an empty datagram is sent on too */
        size_t len = n - o < seg ? n - o : seg;
        if (up)
            to_server(f, d + o, len);
        else
            to_client(f, d + o, len);
    }
}

static void server_read(flow *f)
{
    for (int k = 0; k < 64;) {        /* only relayed flows have sockets */
        size_t seg;
        ssize_t r = read_joined(f->sfd, NULL, &seg);
        if (r < 0)
            return;                     /* EAGAIN, or an ICMP error: the client's QUIC handles it */
        size_t n = (size_t)r;
        f->last_ms = mono_ms();
        for (size_t o = 0; !o || o < n; o += seg, k++)
            retry_seen(f, g_buf + o, n - o < seg ? n - o : seg);
        send_on(f, false, g_buf, n, seg);
    }
}

/* The flow's socket is bound to the listener's address before it is connected to the client: a datagram of
 * another client that arrives in between is queued on it (the newest socket of an address takes it), and is not
 * this client's: it is dropped (QUIC sends it again, to the listener then) */
static void client_read(flow *f)
{
    for (int k = 0; k < 64;) {
        struct sockaddr_storage from;
        size_t seg;
        ssize_t r = read_joined(f->cfd, &from, &seg);
        if (r < 0)
            return;
        if (!sockaddr_same(&from, &f->peer)) {
            k++;
            continue;
        }
        /* on a relayed flow from_client only sends a datagram with a short header on: those go on together. Any other
         * is a datagram for from_client by itself, after the ones before it were sent */
        size_t n = (size_t)r, run = 0;
        f->last_ms = mono_ms();
        for (size_t o = 0; !o || o < n; o += seg, k++) {
            if (n && f->state == F_RELAY && !(g_buf[o] & 0x80))
                continue;
            if (o > run)
                send_on(f, true, g_buf + run, o - run, seg);
            size_t len = n - o < seg ? n - o : seg;
            from_client(f, g_buf + o, len);
            run = o + len;
        }
        if (n > run)
            send_on(f, true, g_buf + run, n - run, seg);
    }
}

/* ---- the thread ------------------------------------------------------------- */

static int expire(void)
{
    const config *lc = live_acquire();
    uint64_t hello = lc ? lc->hello_timeout_ms : 10000, idle = lc ? lc->idle_timeout_ms : 300000;
    uint64_t lookup = lc ? lc->connect_timeout_ms : 10000;
    live_release(lc);
    uint64_t now = mono_ms(), next = UINT64_MAX, dl = atomic_load(&g_deadline);
    bool cut = g_drained && dl && now >= dl;
    unsigned ncut = 0;
    for (flow *f = g_flows, *nx; f; f = nx) {
        nx = f->next;
        /* a dropped flow holds nothing but its counters: it ends hello_timeout after its last datagram,
         * not idle_timeout, so a client that has gone is not listed as connected for long; a later
         * datagram of the same addresses starts a new flow, decided (and logged) again */
        uint64_t at = f->state == F_HELLO ? f->start_ms + hello
                    : f->state == F_RESOLVE ? f->res_ms + lookup
                    : f->state == F_DROP ? f->last_ms + hello : f->last_ms + idle;
        if (cut) {
            ncut += f->state != F_DROP;
            flow_free(f, f->state == F_DROP ? NULL : "drained");
        }
        else if (at <= now && f->state == F_RESOLVE && f->hf && f->hf->check) {
            log_info("cannot resolve %s within connect_timeout", f->res->host);
            resolve_cancel(f->res);
            f->res = NULL;
            checked(f, false, "resolve-timeout");      /* counts as a mismatch */
            next = now;                 /* its new state's deadline: the next pass */
        } else if (at <= now && f->state == F_RESOLVE) {
            log_info("cannot resolve %s within connect_timeout", f->res->host);
            flow_free(f, "resolve-timeout");
        } else if (at <= now && f->state == F_HELLO) {
            f->proto = f->qs->version ? P_QUIC : P_UDP;     /* as decide would have said */
            kind_move(f);
            flow_free(f, "hello-timeout");
        } else if (at <= now)
            flow_free(f, f->state == F_RELAY ? "closed" : NULL);
        else if (at < next)
            next = at;
    }
    if (ncut)
        log_info("quic: the drain's deadline has passed; %u flow(s) still open closed (access log result drained)", ncut);
    if (g_drained && dl && dl < next)
        next = dl;
    if (next == UINT64_MAX)
        return -1;
    return next <= now ? 0 : next - now > 1000 ? 1000 : (int)(next - now);
}

static void drain_listeners(void)
{
    pthread_mutex_lock(&g_mu);
    for (size_t i = 0; i < g_nls; i++)
        close_fd(&g_ls[i].fd);
    pthread_mutex_unlock(&g_mu);
    g_drained = true;
}

static void *quic_main(void *arg)
{
    (void)arg;
    thread_signals();
    evq_event ev[64];
    for (;;) {
        if (atomic_load(&g_drain) && !g_drained)
            drain_listeners();
        serve_req();
        int t = acct_pass(expire());
        free_dead();
        if (atomic_load(&g_stop) || (g_drained && !g_flows))
            break;
        int n = evq_wait(g_ep, ev, 64, t);
        for (int i = 0; i < n; i++) {
            int *kind = (int *)(uintptr_t)EVQ_TAG(ev[i]);
            switch (*kind) {
            case K_WAKE: {
                evq_wake_drain(g_wake[0]);
                for (res_job *j = resolve_take(&g_resq), *nx; j; j = nx) {
                    nx = j->next;
                    if (j->owner)
                        resolved(j->owner, j);
                    else
                        free(j);        /* its flow is gone */
                }
                break;
            }
            case K_LISTEN:
                if (!g_drained)
                    listen_read((lsock *)kind);
                break;
            case K_CLIENT:
                client_read(((tag *)kind)->f);
                break;
            case K_SERVER:
                server_read(((tag *)kind)->f);
                break;
            default:                    /* K_DEAD: freed by an earlier event of this batch */
                break;
            }
        }
    }
    atomic_store(&g_exited, true);      /* a request stored from now on is taken back by its sender */
    return NULL;
}

bool quic_start(char *err, size_t errlen)
{
    if (!g_nls)
        return true;
    if (!random_bytes(&g_seed, sizeof g_seed))
        g_seed = (uint64_t)mono_ms() ^ (uint64_t)getpid() << 32;
    g_climit_max = g_c->max_connections_per_client;
    g_climit_cap = g_c->max_connections;
    if (!(g_climit = climit_new(g_climit_max, g_climit_cap)) || !(g_hellos = climit_new(QUIC_PENDING_CLIENT, QUIC_PENDING))) {
        snprintf(err, errlen, "quic: out of memory");
        return false;
    }
    g_ep = evq_open();
    if (g_ep < 0 || evq_wake_open(g_wake) != 0) {
        snprintf(err, errlen, "quic: %s: %s", EVQ_OPEN_CALL, strerror(errno));
        return false;
    }
#ifdef __FreeBSD__
    if (!open_deferred(err, errlen))
        return false;
#endif
#ifdef __OpenBSD__
    /* the reply sockets of diverted flows come from titer-opener: asked at the start; no opener: titer starts all the
     * same (TCP is not held back) and the flows that need one are dropped until it runs */
    {
        uint16_t op[OPENER_PORTS];
        unsigned nop = 0;
        char why[160];
        if (!opener_hello(op, &nop, why, sizeof why)) {
            log_error("quic: %s: the flows diverted to the quic listener are dropped until it runs (rcctl enable "
                      "titeropener; rcctl start titeropener)", why);
        } else {
            for (uint32_t i = 0; FEAT_firewall && g_c->firewall && !g_c->fw_quic_all && i < g_c->n_fw_quic_ports; i++) {
                bool given = false;
                for (unsigned k = 0; k < nop && !given; k++)
                    given = op[k] == g_c->fw_quic_ports[i];
                if (!given)
                    log_warn("quic: firewall_quic_ports %u: titer-opener does not give that port (its -p); the flows "
                             "to it are dropped", (unsigned)g_c->fw_quic_ports[i]);
            }
            /* titer-opener's guard refuses the UDP of titer's user from or to a port of its -p on this machine's
             * addresses: a quic or dns listener of titer's own on such a port would get nothing */
            for (uint32_t i = 0; i < g_c->n_listeners; i++) {
                const listener_cfg *l = &g_c->listeners[i];
                if (l->mode != LM_QUIC && l->mode != LM_DNS)
                    continue;
                for (unsigned k = 0; k < nop; k++)
                    if (op[k] == port_of(&l->addr))
                        log_error("quic: listener %s (udp port %u): titer-opener's guard refuses the UDP of titer's user "
                                  "on its ports (-p); the listener gets nothing: another port for it, or another -p",
                                  l->name[0] ? l->name : "(unnamed)", (unsigned)op[k]);
            }
        }
    }
#endif
    static int wake_kind = K_WAKE;
    bool watched = ep_add(g_wake[0], &wake_kind);
    g_resq.wake = g_wake[1];
    for (size_t i = 0; watched && i < g_nls; i++)
        watched = ep_add(g_ls[i].fd, &g_ls[i]);
    if (!watched) {
        snprintf(err, errlen, "quic: %s: %s", EVQ_CALL, strerror(errno));
        return false;
    }
    atomic_store(&g_alive, true);
    if (pthread_create(&g_th, NULL, quic_main, NULL) != 0) {
        atomic_store(&g_alive, false);
        snprintf(err, errlen, "quic: cannot start its thread");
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

void quic_drain(uint64_t deadline_ms)
{
    atomic_store(&g_deadline, deadline_ms);
    atomic_store(&g_drain, true);
    wake();
}

void quic_halt(void)
{
    atomic_store(&g_stop, true);
    wake();
}

void quic_stop(void)
{
    if (!atomic_load(&g_drain))
        atomic_store(&g_stop, true);
    wake();
    if (g_running)
        pthread_join(g_th, NULL);
    g_running = false;
    while (g_flows)
        flow_free(g_flows, g_flows->state == F_DROP ? NULL : "stopped");
    free_dead();
    climit_free(g_climit);
    climit_free(g_hellos);
    g_climit = g_hellos = NULL;
    for (res_job *j = resolve_take(&g_resq), *nx; j; j = nx) {   /* delivered after the thread ended */
        nx = j->next;
        free(j);
    }
    g_resq.wake = -1;
    for (size_t i = 0; i < g_nls; i++)
        if (g_ls[i].fd >= 0)
            close(g_ls[i].fd);
    g_nls = 0;
    if (g_ep >= 0)
        close(g_ep);
    evq_wake_close(g_wake);
    g_ep = g_wake[0] = g_wake[1] = -1;
}

/* ---- titerctl and the metrics (the admin thread) ------------------------------------------------ */

/* As proxy.c's conn_line, with the flow's proto at the end. */
static void flow_line(const flow *f, sbuf *b, bool web)
{
    static const char *const st[] = { "hello", "flow", "dropped", "resolve" };   /* F_HELLO, F_RELAY, F_DROP, F_RESOLVE */
    char cl[CLIENTADDR_LEN], ds[64];
    clientaddr_text(&f->peer, true, cl, sizeof cl);
    sockaddr_format(f->dst.ss_family ? &f->dst : &f->orig, ds, sizeof ds);
    const char *lname = g_c->listeners[f->li].name;
    bool quic = f->state == F_HELLO ? f->qs->version != 0 : f->proto == P_QUIC;   /* as decide would say */
    sbuf_printf(b, "%llu %s %s %s %s %s up=%llu down=%llu age=%llus proto=%s", (unsigned long long)f->id,
                lname[0] ? lname : "-", cl, ds, f->host[0] ? f->host : "-", st[f->state], (unsigned long long)f->up,
                (unsigned long long)f->down, (unsigned long long)((mono_ms() - f->start_ms) / 1000), quic ? "quic" : "udp");
    (void)web;
    sbuf_add(b, "\n", 1);
}

/* On the quic thread: the request waiting, if any. */
static void serve_req(void)
{
    qctl_req *r = atomic_exchange(&g_req, NULL);
    if (!r)
        return;
    bool found = false;
    for (flow *f = g_flows; f; f = f->next) {
        if (!r->id) {
            flow_line(f, r->out, r->web);
        } else if (f->id == r->id) {
            if (f->state == F_HELLO)
                f->proto = f->qs->version ? P_QUIC : P_UDP;     /* as decide would have said */
            kind_move(f);
            flow_free(f, f->state == F_DROP ? NULL : "killed");     /* a dropped flow was logged when decided */
            found = true;
            break;
        }
    }
    pthread_mutex_lock(&g_req_lock);
    r->found = found;
    r->done = true;
    pthread_cond_broadcast(&g_req_cond);
    pthread_mutex_unlock(&g_req_lock);
}

/* Hand r to the quic thread and wait for its answer. False when there is no thread to answer
 * (none was started, or its loop has ended: no flow exists then). */
static bool request(qctl_req *r)
{
    pthread_mutex_lock(&g_req_one);
    if (!atomic_load(&g_alive) || atomic_load(&g_exited)) {
        pthread_mutex_unlock(&g_req_one);
        return false;
    }
    atomic_store(&g_req, r);
    wake();
    pthread_mutex_lock(&g_req_lock);
    while (!r->done) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 100000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        pthread_cond_timedwait(&g_req_cond, &g_req_lock, &ts);
        qctl_req *exp = r;              /* the loop ended without taking it: take it back (taken, it is answered) */
        if (!r->done && atomic_load(&g_exited) && atomic_compare_exchange_strong(&g_req, &exp, NULL))
            break;
    }
    bool done = r->done;
    pthread_mutex_unlock(&g_req_lock);
    pthread_mutex_unlock(&g_req_one);
    return done;
}

bool quic_conns(sbuf *out, bool web)
{
    qctl_req r = { .out = out, .web = web };
    request(&r);
    return !out->failed;
}

bool quic_kill(uint64_t id)
{
    qctl_req r = { .id = id };
    return request(&r) && r.found;
}

size_t quic_stats(quic_listener_stats *out, size_t max)
{
    for (size_t i = 0; i < g_nls && i < max; i++) {     /* g_ls is fixed once the threads run */
        const listener_cfg *l = &g_c->listeners[g_ls[i].li];
        if (l->name[0])
            snprintf(out[i].listener, sizeof out[i].listener, "%s", l->name);
        else
            sockaddr_format(&l->addr, out[i].listener, sizeof out[i].listener);
        out[i].active = atomic_load_explicit(&g_m_active[g_ls[i].li], memory_order_relaxed);
        for (int r = 0; r < QR_COUNT; r++)
            out[i].total[r] = atomic_load_explicit(&g_m_total[g_ls[i].li][r], memory_order_relaxed);
    }
    return g_nls;
}

void quic_bytes(uint64_t up[2], uint64_t down[2])
{
    for (int p = 0; p < 2; p++) {
        up[p] = atomic_load_explicit(&g_m_up[p], memory_order_relaxed);
        down[p] = atomic_load_explicit(&g_m_down[p], memory_order_relaxed);
    }
}
