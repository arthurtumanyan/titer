/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Listeners, worker threads and the per-connection state machine:
 *
 *   HELLO   read the start of the stream (bounded, with a deadline) until the
 *           TLS ClientHello or HTTP request head is complete, or it is clear
 *           that it is neither;
 *   decide  build the connection facts and match the current rules;
 *   CONNECT non-blocking connect to the original destination or to an upstream
 *           chosen from the rule's list; a failed attempt moves on to the next upstream;
 *   CLASSIFY  with 'bind classifier': ask the classifier for the source address (cached);
 *   VIA     with a 'via' proxy: the SOCKS5 or HTTP CONNECT handshake;
 *   RELAY   send the buffered bytes, then move data both ways with backpressure
 *           and half-close: on Linux with splice(2) through a pipe per direction,
 *           on OpenBSD with socket splicing (SO_SPLICE) in the kernel, elsewhere
 *           and for rate-limited directions through a buffer per direction.
 *
 * Each worker owns its epoll or kqueue instance (evq.h), its listening sockets
 * (its own SO_REUSEPORT socket on Linux, SO_REUSEPORT_LB on FreeBSD, one
 * socket shared by every worker elsewhere) and its connections; nothing on the data path is shared between
 * threads.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#ifdef __linux__
#include <linux/capability.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6/ip6_tables.h>
#endif
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#ifdef __OpenBSD__
#include <sys/event.h>
#endif
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <stddef.h>

#include "pfnat.h"
#include "account.h"
#include "chain.h"
#include "clientaddr.h"
#include "classify.h"
#include "climit.h"
#include "connstats.h"
#include "denypage.h"
#include "inthost.h"
#include "pages.h"
#include "dns.h"
#include "egress.h"
#include "feature.h"
#include "events.h"
#include "evq.h"
#include "fetch.h"
#include "headers.h"
#include "health.h"
#if FEAT_firewall
#include "fwlog.h"
#endif
#include "http_host.h"
#include "httpproxy.h"
#include "live.h"
#include "socks.h"
#include "sysd.h"
#include "upgrade.h"
#include "lb.h"
#include "log.h"
#include "logfmt.h"
#include "priv.h"
#include "proxy.h"
#include "seccomp.h"
#include "proxyproto.h"
#include "quicrelay.h"
#include "ratelimit.h"
#include "resolve.h"
#include "sbuf.h"
#include "rules.h"
#include "theap.h"
#include "tls_hello.h"
#include "util.h"

#define MAX_WORKERS 1024
#define EV_BATCH    256
#define PIPE_CHUNK  (1 << 16)
/* a response head read by the HTTP proxy: up to 256 KiB, as browsers take (the buffer starts at hello_max) */
#define PX_RESP_HEAD_MAX (256u << 10)
/* the longest response head a connection takes */
#define PX_RESP_MAX(c) ((void)(c), PX_RESP_HEAD_MAX)
#define PIPE_POOL   PROXY_PIPE_POOL

/* How a relay direction holds the bytes read from one side and not yet written to the other (pump):
 * on Linux a pipe, filled and drained with splice(2), so that the bytes never enter user space; elsewhere
 * (and with -DTITER_RELAY_COPY, which tests that path on Linux) a buffer of PIPE_CHUNK bytes, taken when
 * bytes are read and given back to the worker once they are written. With SO_SPLICE (OpenBSD) a direction
 * without a rate limit is spliced in the kernel instead (setsockopt(2) SO_SPLICE): the buffer is then
 * only used by rate-limited directions. */
#if defined(__linux__) && !defined(TITER_RELAY_COPY)
#define RELAY_PIPE 1
typedef struct {
    int      fd[2];
} rhold;
#else
#if defined(SO_SPLICE)
#define RELAY_SPLICE 1
#endif
/* (one pointer in struct conn, as large as the pipe's two descriptors: the state is in the block) */
typedef struct {
    uint32_t off;                 /* d[off .. off + pend) waits to be written */
    bool     spliced;             /* the kernel moves this direction (a block without d): its source is
                                   * readable when that ends */
    uint64_t seen;                /* the bytes of that splice counted already (getsockopt SO_SPLICE) */
    uint8_t  d[];                 /* PIPE_CHUNK bytes */
} rbuf;
typedef struct {
    rbuf    *b;                   /* while bytes wait or the direction is spliced, else NULL */
} rhold;
#endif

enum cstate { CS_HELLO, CS_CLASSIFY, CS_CONNECT, CS_VIA, CS_RELAY, CS_PXREQ, CS_RESOLVE, CS_SOCKS, CS_LINGER,
              CS_UDP, CS_COUNT };
enum via_step { VS_NONE, VS_SOCKS_METHOD, VS_SOCKS_REPLY, VS_HTTP_REPLY };
/* epoll tags: a pointer with the kind in its low 3 bits (every tagged object is 8-aligned: _Alignas(8) on
   its first member, since uint64_t and pointers are only 4-aligned on 32-bit targets such as i386) */
enum side { SIDE_CLIENT = 0, SIDE_UPSTREAM = 1, SIDE_LISTENER = 2, SIDE_WAKE = 3, SIDE_UDP = 4, SIDE_LIMIT = 5 };
#define TAG_BITS ((uint64_t)7)

typedef struct {
    _Alignas(8) int fd;
    uint32_t index;               /* into config listeners */
    bool     own;                 /* its socket's first holder: the one a binary upgrade hands over */
    bool     shared;              /* other workers wait on the same socket (EVQ_EXCLUSIVE) */
    bool     paused;              /* out of the epoll set until the worker's resume_at (accept_pause) */
    bool     v4;                  /* the IPv4 socket of a "*:PORT" whose IPv6 sockets take no IPv4 (BSD) */
} lsock;

typedef struct conn {
    _Alignas(8) uint64_t id;      /* titerctl conns / kill */
    /* for the records (access_log_format, events_format): the proxy login that succeeded, the hello's facts */
    char      user[PX_USER_MAX];
    uint8_t   ufeat;              /* the proxy_user_features bit this connection uses (PXF_*); 0: none checked */
    uint64_t  upass;              /* px_pass_fp of the password of the login (user[0] set) */
    char      ja4[JA4_LEN + 1];
    char      alpn[40];           /* the offered ALPN protocols, joined by ',' (cut) */
    uint16_t  tls_ver;            /* the best version offered; 0: no TLS hello */
    bool      ech;
    int       cfd, ufd;
    uint8_t   state;
    uint8_t   proto;              /* enum proto_mask bit, 0 = unknown */
    uint32_t  listener;
    struct sockaddr_storage peer, dst;
    uint8_t  *buf;                /* hello bytes; freed once sent upstream */
    uint32_t  blen, boff;
    rhold     h_cu, h_uc;         /* what holds each direction's bytes (rhold) */
    uint32_t  pend_cu, pend_uc;   /* bytes sitting in each */
    tls_again *again;             /* TLS relayed as it is: until the server's ServerHello, else NULL */
    bool      eof_c, eof_u, shut_u, shut_c;
    bool      fin_left;             /* spliced: client bytes the server had not acknowledged when it ended its side */
    bool      ready[2];           /* by side: reported readable, and not spliced from since (fill) */
    uint32_t  ev[2];              /* events currently registered, by side (client, upstream) */
    uint64_t  up, down;
    uint64_t  up_seen, down_seen; /* of up and down, what the worker's totals hold already (bytes_flush) */
    uint64_t  up_acct, down_acct;  /* of up and down, what accounting holds already */
    uint32_t  aidx;               /* 1 + its place in its worker's acc (bytes accounting does not hold yet), 0: none */
    /* keepalive: a peer that acknowledges nothing while data waits for it (ka_check). ka_s: the second (of the
     * worker's clock) of the last check, the next one INTERVAL later; 0 none (nothing sent since a check found
     * nothing waiting). ka_bits: bit by side, found unanswered for the keepalive's total at that check. */
    uint32_t  ka_s : 30, ka_bits : 2;
    uint64_t  start_ms, last_ms;
    theap_node tn;                /* timer: hello, connect or idle deadline */
    ruleset  *rs;
    const config *cfg;            /* the configuration it was accepted with (live.h) */
    const rule_t *rule;
    char      host[TITER_HOST_MAX + 1];
    struct worker *w;
    bool      dead;               /* freed in this batch; memory released after it */
    struct conn *next_dead;
    struct sockaddr_storage orig; /* where the client wanted to go (or the PROXY header said) */
    bool      pp_done;            /* PROXY header read (listeners with proxy_protocol) */
    bool      limit_held;         /* counted in the per-client table under limit_addr */
    bool      has_cbind;          /* 'bind classifier' gave cbind */
    uint32_t  up_overhead;        /* PROXY header bytes at the start of buf, not counted in "up" */
    uint8_t   limit_addr[16];
    /* upstream lists and 'via' */
    uint32_t  tried;              /* bit i: upstreams[i] was tried */
    uint32_t  attempts;
    uint64_t  seq;                /* this connection's number in the rule (lb) */
    backend  *be;                 /* state of the upstream in use, counted in be->active */
    uint8_t   via_step;           /* enum via_step */
    uint16_t  via_len;            /* reply bytes read into via_buf */
    uint8_t  *via_buf;
    /* 'ratelimit': GCRA times by direction (0 client->upstream, 1 back), see ratelimit.h */
    uint64_t  rl_rate;
    atomic_uint_fast64_t *rl_tat[2];
    atomic_uint_fast64_t rl_own[2];   /* 'per conn' */
    rl_entry *rl_e;               /* 'per client' */
    bool      rl_block[2];        /* reading that direction waits for the limit */
    uint64_t  wake_ms;            /* when a waiting direction may read again */
    /* 'bind classifier' */
    struct sockaddr_storage cbind;     /* has_cbind */
    /* explicit proxy (listen ... proxy) */
    bool      px_connect;         /* a CONNECT tunnel */
    bool      px_named;           /* px_target is a name (not an address), resolved by titer or a 'via' proxy */
    uint16_t  px_port;
    bool      px_plain;           /* an absolute-form request (GET http://...): px_rewrite rewrote its head
                                   * (and added titer's Via): hdr_setup frames it, neither adds nor checks Via */
    uint16_t  aref;               /* account_key's reference: the row of a connection without a host name (in the
                                   * padding before pp_dst) */
    struct sockaddr_storage pp_dst;    /* sni, reverse: the destination a PROXY header named (never connected to) */
    char     *via_in;             /* the Via entries the request came with, for a CONNECT to a 'via' proxy */
    bool      via_loop;           /* the 'via' proxy of the last attempt answered 508 Loop Detected */
    char      px_target[TITER_HOST_MAX + 1];   /* the host the client asked for; "" otherwise */
    struct res_job *res;          /* a name being resolved (enum res_for says which) */
    uint8_t   res_for;
    bool      resolved;           /* the destination came from the resolver (a loop then has a likely cause) */
    int8_t    upi;                /* the upstream of the current attempt, -1 before the first */
    struct sockaddr_storage via_addr;  /* a 'via' proxy given by name: its address, once resolved */
    struct sockaddr_storage *px_alt;   /* the resolved name's other addresses, tried in turn when one fails */
    uint8_t   px_nalt;
    struct held_facts *hf;        /* a decision waiting for the destination name's addresses ('dst' rules) */
    uint8_t   sk_step;            /* SOCKS5: 0 greeting, 1 login, 2 request */
    uint8_t   sk_ver;             /* the SOCKS version of the request served: SKV_NONE, SKV_4, SKV_4A, SKV_5 */
    const char *linger_result;    /* LINGER: the access-log result once it is closed */
    struct udp_assoc *udp;        /* SOCKS5 UDP ASSOCIATE (state UDP); ufd is the client's UDP socket */
    /* 'header' (plain HTTP): one request per connection, its heads rewritten */
    const struct hdr_policy *hp;  /* the rule's (an empty one for px_plain); NULL: the bytes pass unchanged */
    hdr_body  hb;                 /* where the request ends */
    uint8_t  *rh;                 /* response bytes read, not yet passed on (until the final head) */
    uint8_t  *ro;                 /* a rewritten response head (and the body's first bytes) being sent */
    uint32_t  rhlen, rolen, rooff;
    uint32_t  rhcap;              /* the size of rh: hello_max, grown up to PX_RESP_HEAD_MAX for a long head */
    uint32_t  rhscan;             /* rh[0..rhscan) holds no end of a head: a head is parsed once it has one */
    bool      rh_done;            /* the final response head was passed on: the rest is spliced */
    bool      head_req;           /* the request is a HEAD (its response has no body) */
    bool      rframed;            /* the response's end is known (rb): its body is read here, not spliced */
    bool      resp_done;          /* that end has been read: the connection ends once it is sent */
    hdr_body  rb;                 /* where the response body ends */
    bool      upg;                /* the request asks for an upgrade: the client is not read until the final head */
    bool      switched;           /* 101: both directions spliced unchanged */
    uint8_t  *hold;               /* client bytes after an upgrade request, sent once switched */
    uint32_t  hold_len;
    /* a CONNECT of a proxy or socks listener, decided (on the name or address asked for) and connected before it
     * is answered, so that a refusal or a failure gets its own answer (403/502/504, a SOCKS reply code) */
    uint8_t   early;              /* enum early_kind: the answer still to send; EK_NONE once it was sent */
    bool      preconn : 1;        /* answered with the upstream connected: the tunnel's first bytes decide again */
    bool      pre_moved : 1;      /* the tunnel was decided with the address the early connection reached (c->dst) */
    bool      pre_probed : 1;     /* decide() asked upstream_gone of the early connection: pre_gone is its answer, */
    bool      pre_gone : 1;       /* which decided() uses (never a second probe) */
    bool      in_pages : 1;       /* a CONNECT or SOCKS tunnel to an internal host (src/inthost.h): terminal, its */
                                  /* bytes answered by titer or refused, never decided or relayed */
    bool      ipage : 1;          /* the TLS session of dpage_begin serves the pages host (internal_tls) */
    bool      px_html;            /* the CONNECT's head accepts text/html (the page of its answer) */
    bool      hello_tls;          /* a ClientHello was read: a failure gets a TLS alert */
    const rule_t *pre_rule;       /* the rule the CONNECT was decided by (NULL: none, or another rule set) */
    bool      pre_denied;         /* a CONNECT denied with an answer inside the tunnel (deny alert): answered with
                                  * success, its first bytes only get that answer */
    int       cerr;               /* the errno of the last failed connection attempt */
} conn;
/* A held connection costs little more than this struct (its calloc chunk; the hello buffer is freed once the
 * relay starts), so a larger one is a decision of its own: the bound moves with the reason in the same change
 * (docs/DEVELOPER.md, src/proxy.c row). The bound is its size on 64-bit targets rounded up to 16 bytes, the
 * step of malloc's chunks; 32-bit targets stay below it. The six struct sockaddr_storage in it are 128 bytes on
 * Linux and 256 on OpenBSD, so the bound there is 768 bytes higher (2768). */
_Static_assert(sizeof(conn) <= 2000 + 6 * (sizeof(struct sockaddr_storage) - 128),
               "struct conn grew: the memory of every open connection grows with it");

enum early_kind { EK_NONE, EK_HTTP, EK_SOCKS5, EK_SOCKS4 };

/* The classifier's answers, shared by the workers: host -> source address, until exp. Only
 * connections with 'bind classifier' take the lock, once each. */
#define CCACHE 1024
typedef struct {
    char     host[TITER_HOST_MAX + 1];
    uint64_t exp;                 /* 0 = empty */
    bool     none;                /* "no particular address" (0.0.0.0, or ::) */
    struct sockaddr_storage addr;
} ccache_ent;

/* A client of a proxy listener over a connection limit whose request had not arrived when it was accepted: kept
 * LIMIT_WAIT_MS at most, LIMIT_PARK of them a worker, so that a browser's request tells whether it takes the page
 * (limit_refuse). until 0: a free place. */
#define LIMIT_PARK    8
#define LIMIT_WAIT_MS 1000
typedef struct limit_wait {
    _Alignas(8) int fd;
    bool     all;                 /* over max_connections (503), else max_connections_per_client (429) */
    uint32_t len;
    uint64_t until;
    struct sockaddr_storage peer;
    uint8_t  buf[4096];
} limit_wait;

typedef struct worker {
    pthread_t th;
    int       ep, wake, wake_r;   /* its evq, and its wake-up descriptor (written, waited on) */
    lsock    *ls;
    uint32_t  n_ls;
    theap     timers;
    ruleset  *rs;                 /* current rules, re-acquired when the version changes */
    uint64_t  rs_version;
    const config *cfg;            /* current configuration, the same way */
    uint64_t  cfg_version;
    uint64_t  now_ms;
    uint16_t  mow;                /* minute of week, refreshed with now_ms */
    uint64_t  mow_at;
    uint32_t  n_conns;
    conn     *dead;               /* connections closed during the current batch */
    /* the connections whose bytes accounting does not hold yet (conn.aidx): all moved into the rows at acc_at, set
     * ACCOUNT_FLUSH_MS after the first of them joined, so that a burst is counted whole within ACCOUNT_FLUSH_MS of
     * its last byte whether or not more bytes come */
    conn    **acc;                /* NULL: a place left by a connection that ended */
    uint32_t  acc_n, acc_cap;
    uint64_t  acc_at;
    uint64_t  splice_at;          /* the next count of what the kernel moved on spliced connections (splice_pass) */
    struct ctl_req *_Atomic req;  /* a titerctl request waiting for this worker */
    bool      draining;           /* listeners closed: exits when its connections are done */
    uint64_t  resume_at;          /* paused listeners go back into the epoll set then (0: none paused) */
    uint64_t  accept_warn_at;     /* the last accept warning, so that one is written a second at most */
    limit_wait park[LIMIT_PARK];  /* clients over a limit waited for (limit_refuse) */
    uint32_t  n_park;
    atomic_bool exited;
    res_done_q resq;              /* names resolved for this worker's connections */
#ifdef RELAY_PIPE
    int       pipes[PIPE_POOL][2];/* empty pipes of closed connections, taken before pipe2 makes new ones */
#else
    rbuf     *bufs[PIPE_POOL];    /* relay buffers given back, taken before malloc makes new ones */
#endif
    uint32_t  n_pipes;
    uint32_t  port_range;         /* IP_LOCAL_PORT_RANGE for upstream connects: this worker's share, 0 = none */
    /* a connection's socket(2) or pipe2(2) that failed (enum fd_err): when its last line was written, and how many
     * failed since then; one line a second at most for each, as a client's connections may fail at any rate */
    uint64_t  fd_err_at[2];
    uint32_t  fd_err_n[2];
    int       fd_err_e[2];        /* the errno of the last failure counted, for the count tick() writes */
    /* the bytes this worker's connections moved (titer_bytes_total): written by the worker alone as the
     * bytes move, read by the metrics; apart from the next worker's fields */
    atomic_uint_fast64_t m_up, m_down;
    char      m_pad[64];
} worker;

/* A request from the admin thread to every worker (titerctl conns, kill), or from the main
 * thread (the watchdog's ping, answered by every worker that still runs its loop). */
enum ctl_op { CTL_CONNS, CTL_KILL, CTL_PING, CTL_REVOKE };
typedef struct ctl_req {
    enum ctl_op op;
    uint64_t    id;               /* CTL_KILL */
    const px_users *users;        /* CTL_REVOKE: the logins now in use */
    uint32_t    revoked;          /* CTL_REVOKE: connections ended; under g_ctl_lock */
    sbuf       *out;              /* CTL_CONNS: one line per connection */
    bool        web;              /* CTL_CONNS: include web target metadata for the JSON API */
    bool        found;            /* CTL_KILL */
    uint32_t    done;             /* workers that answered; under g_ctl_lock */
} ctl_req;

static const config *g_cfg;           /* as at the start: only for the settings a reload does not change
                                         (live_fixed_keep); the others come from w->cfg and c->cfg */
static climit *g_climit;
static ccache_ent *g_ccache;          /* CCACHE entries, when a classifier is configured */
static pthread_mutex_t g_ccache_lock = PTHREAD_MUTEX_INITIALIZER;
static rl_table *g_rl;
static char g_self_rand[16];          /* "titer-" and 8 hex digits: the proxy_name when none is set */
static worker *g_w;
static uint32_t g_nw;
static atomic_bool g_stop;
static atomic_uint_fast64_t g_next_id;
static pthread_mutex_t g_tot = PTHREAD_MUTEX_INITIALIZER;        /* the workers' byte totals against their free */
static pthread_mutex_t g_ctl_one = PTHREAD_MUTEX_INITIALIZER;    /* one titerctl request at a time; g_w stays
                                                                    while it is held */
static pthread_mutex_t g_ctl_lock = PTHREAD_MUTEX_INITIALIZER;   /* the answers to it */
static pthread_cond_t g_ctl_cond = PTHREAD_COND_INITIALIZER;
static atomic_bool g_draining;
static atomic_uint_fast64_t g_drain_deadline;     /* monotonic ms; 0 = no deadline */
static atomic_uint_fast64_t g_drain_cap;          /* drain_timeout as reloaded, for proxy_term (0: none) */
/* the sender of the last SIGTERM or SIGINT (proxy_signal_from), logged by the main thread; g_sig_no last */
static atomic_int g_sig_no, g_sig_code, g_sig_pid;
static atomic_uint g_sig_uid;
static atomic_uint g_drain_cut;                    /* connections closed at the drain's deadline */
static atomic_bool g_term_seen;                   /* a SIGTERM came during the drain (a second one stops) */
static atomic_uint_fast64_t g_term_note;          /* its deadline, for the main thread to log (0: nothing) */
static int g_main_wake = -1, g_main_wake_r = -1;  /* the main thread's wake-up (written, waited on): a worker
                                                     exited, an upgrade */
static atomic_bool g_upgrade_req;
static pthread_mutex_t g_ls_lock = PTHREAD_MUTEX_INITIALIZER;   /* no listener closes while it is held */
/* how denials were answered (enum deny_answer) */
static atomic_uint_fast64_t st_deny_ans[DA_N];
/* how failures before the relay were answered (enum error_answer) */
static atomic_uint_fast64_t st_err_ans[EA_N];
/* SOCKS requests served, by version (enum sk_ver less one) */
enum sk_ver { SKV_NONE, SKV_4, SKV_4A, SKV_5 };
static atomic_uint_fast64_t st_socks[SKV_5];
static atomic_uint_fast64_t st_accepted, st_active, st_refused_limit, st_refused_loop, st_denied, st_closed,
                            st_up, st_down;

/* ---- time --------------------------------------------------------------- */
static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
}

static void fd_err_flush(worker *w);
static void tick(worker *w)
{
    w->now_ms = mono_ms();
    fd_err_flush(w);
    if (w->now_ms - w->mow_at >= 1000 || !w->mow_at) {
        w->mow = minute_of_week_now();
        w->mow_at = w->now_ms;
    }
}

/* ---- timers ------------------------------------------------------------- */
static inline conn *conn_of(theap_node *n) { return (conn *)((char *)n - offsetof(conn, tn)); }
/* false: the timer heap could not grow (out of memory); the caller closes the connection */
static bool timer_set(worker *w, conn *c, uint64_t deadline)
{
    if (theap_set(&w->timers, &c->tn, deadline))
        return true;
    log_warn("out of memory for a connection's timer: the connection is closed");
    return false;
}

/* the keepalive's clock: whole seconds of the worker's, never 0 (0 is "no check"; 30 bits: 34 years of uptime) */
static uint32_t ka_sec(uint64_t now_ms)
{
    uint64_t sec = now_ms / 1000u;
    return sec ? (uint32_t)(sec & 0x3fffffffu) : 1u;
}

/* when a relayed connection's next keepalive check is due (ka_s set) */
static uint64_t ka_due(const conn *c)
{
    return ((uint64_t)c->ka_s + c->cfg->keepalive_intvl_s) * 1000u;
}

/* A relayed connection's next timer: the earliest of its idle deadline, a rate-limited direction's wake-up
 * and its next keepalive check. */
static uint64_t relay_deadline(const conn *c)
{
    uint64_t at = c->last_ms + c->cfg->idle_timeout_ms;
    if (c->wake_ms && c->wake_ms < at)
        at = c->wake_ms;
    if (c->ka_s && ka_due(c) < at)
        at = ka_due(c);
    return at;
}

/* ---- epoll helpers ------------------------------------------------------ */
static uint64_t tag(conn *c, int side) { return (uint64_t)(uintptr_t)c | (uint64_t)side; }

static int ep_set(worker *w, conn *c, int side, uint32_t ev)
{
    int fd = side == SIDE_CLIENT ? c->cfd : c->ufd;
    uint32_t *cur = &c->ev[side];
    if (fd < 0 || *cur == ev)
        return 0;
    uint32_t old = *cur;
    *cur = ev;
    return evq_mod(w->ep, fd, old, ev, tag(c, side));
}

static int ep_add(worker *w, conn *c, int side, uint32_t ev)
{
    int fd = side == SIDE_CLIENT ? c->cfd : c->ufd;
    c->ev[side] = ev;
    return evq_add(w->ep, fd, ev, tag(c, side));
}

/* SOCKS5 UDP ASSOCIATE (see the section of that name) */
struct udp_dest;
static void udp_close_all(worker *w, conn *c);
static void udp_client_read(worker *w, conn *c);
static void udp_control_read(worker *w, conn *c);
static void udp_dest_read(worker *w, struct udp_dest *d);
static void udp_resolved(worker *w, struct udp_dest *d, res_job *j);

/* ---- closing ------------------------------------------------------------ */
static const char *proto_name(uint8_t p)
{
    return p == P_TLS ? "tls" : p == P_HTTP ? "http" : p == P_QUIC ? "quic" : p == P_UDP ? "udp" : "unknown";
}

static uint16_t port_of(const struct sockaddr_storage *ss);

/* the offered ALPN protocols as text, joined by ',' and cut at a protocol boundary */
static void alpn_text(const uint8_t *w, uint16_t len, char *out, size_t cap)
{
    size_t n = 0;
    out[0] = 0;
    for (size_t i = 0; i < len;) {
        size_t l = w[i++];
        if (i + l > len || n + (n ? 1 : 0) + l >= cap)
            break;
        if (n)
            out[n++] = ',';
        memcpy(out + n, w + i, l);
        n += l;
        out[n] = 0;
        i += l;
    }
}

static const char *tls_ver_text(uint16_t v, char b[8])
{
    if (v >= 0x0301 && v <= 0x0304)
        snprintf(b, 8, "1.%u", (unsigned)(v - 0x0301));
    else
        snprintf(b, 8, "%04x", v);
    return b;
}

/* The record of a finished connection in the fields of fmt: the access-log line, and for denied
 * connections the event. json: one JSON object (with a newline when nl). Returns its length, 0 on
 * failure. */
static size_t record(const conn *c, const char *result, const logfmt *fmt, bool json, bool nl, char *line, size_t cap)
{
    char cl[CLIENTADDR_LEN], ip[CLIENTADDR_LEN], ds[64], when[32], user[PX_USER_MAX + 24], tv[8];
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm);
    clientaddr_text(&c->peer, true, cl, sizeof cl);
    clientaddr_text(&c->peer, false, ip, sizeof ip);
    sockaddr_format(&c->dst, ds, sizeof ds);
    clientaddr_user(c->user, user, sizeof user);
    logrec r = {
        .time = when, .listener = g_cfg->listeners[c->listener].name, .client = cl, .client_ip = ip, .dst = ds,
        .host = c->host, .proto = proto_name(c->proto), .result = result, .user = user, .alpn = c->alpn,
        .ja4 = c->ja4, .tls = c->tls_ver ? tls_ver_text(c->tls_ver, tv) : NULL, .ech = c->tls_ver ? c->ech : -1,
        .socks = c->sk_ver ? (const char *const[]){ "4", "4a", "5" }[c->sk_ver - 1] : NULL,
        /* the port only where the address is written whole: with truncate or hash it would single the
         * client out again */
        .client_port = c->cfg->client_address == CA_FULL ? port_of(&c->peer) : 0,
        .rule = c->rule && c->rs ? rules_position(c->rs, c->rule) : 0, .conn = c->id, .up = c->up, .down = c->down,
        .ms = c->w->now_ms - c->start_ms,
    };
    size_t n = logfmt_render(fmt, &r, json, nl, line, cap);
    return n;
}

static void access_log(const conn *c, const char *result)
{
    if (!access_log_enabled())
        return;
    char line[2048];
    size_t n = record(c, result, &c->cfg->access_fmt, c->cfg->access_log_json, true, line, sizeof line);
    if (n)
        access_log_write(line, n);
}

/* The host row of a connection: its host name, else the name its client looked up for its original destination
 * (a dns listener's answer) or that address (account_key; the choice is kept in c->aref), else "(none)" (also on a
 * reverse or sni listener, which the client reached at titer's own address) */
static const char *acct_host(conn *c, char key[ACC_KEY_MAX])
{
    if (c->host[0])
        return c->host;
    int mode = c->cfg->listeners[c->listener].mode;   /* a reverse or sni listener: its own address is no destination
                                                     * the client chose */
    bool chosen = mode != LM_REVERSE && mode != LM_SNI && c->orig.ss_family;
    account_key(&c->peer, chosen ? &c->orig : NULL, &c->aref, key, ACC_KEY_MAX);
    return key;
}

/* Accounting and the deny event of a finished connection. */
static void account_end(conn *c, const char *result)
{
    bool denied = !strcmp(result, "denied");
    if (FEAT_account && account_enabled()) {
        char cl[CLIENTADDR_LEN] = "";
        if (account_clients_enabled())
            clientaddr_text(&c->peer, false, cl, sizeof cl);
        char key[ACC_KEY_MAX];
        account_add(acct_host(c, key), cl, c->up - c->up_acct, c->down - c->down_acct, denied);
    }
    char ev[EVENTS_LINE];
    size_t n;
    if (FEAT_events && denied && events_enabled() && (n = record(c, result, &c->cfg->events_fmt, true, false, ev, sizeof ev)))
        events_push(ev, n);
}

/* Out of epoll first: close() removes a socket only when no other descriptor refers to it, and
 * while a binary upgrade starts, the new process has copies of all of them for a moment (its
 * events would then come tagged with a connection that is gone, or with the next one at its
 * address). */
static void close_fd(worker *w, int *fd, bool reset)
{
    if (*fd < 0)
        return;
    evq_del(w->ep, *fd);
    if (reset) {
        struct linger l = { 1, 0 };   /* close with RST */
        setsockopt(*fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
    }
    close(*fd);
    *fd = -1;
}

#ifdef RELAY_PIPE
static void hold_init(rhold *h) { h->fd[0] = h->fd[1] = -1; }

/* A pipe for a connection's relay: an empty one of the worker's pool, or a new one. */
static int hold_get(worker *w, rhold *h)
{
    if (w->n_pipes) {
        w->n_pipes--;
        h->fd[0] = w->pipes[w->n_pipes][0];
        h->fd[1] = w->pipes[w->n_pipes][1];
        return 0;
    }
    return pipe2(h->fd, O_NONBLOCK | O_CLOEXEC);
}

/* A connection's pipe after its end: kept for the next connection only when it is empty (`pend`
 * says so, and the kernel agrees: a byte left behind would reach another client), else closed. */
static void hold_put(worker *w, rhold *h, uint32_t pend)
{
    int *p = h->fd;
    if (p[0] < 0)
        return;
    int left = -1;
    if (!pend && w->n_pipes < PIPE_POOL && ioctl(p[0], FIONREAD, &left) == 0 && left == 0) {
        w->pipes[w->n_pipes][0] = p[0];
        w->pipes[w->n_pipes][1] = p[1];
        w->n_pipes++;
    } else {
        close(p[0]);
        close(p[1]);
    }
    p[0] = p[1] = -1;
}

static void hold_pool_free(worker *w)
{
    for (uint32_t j = 0; j < w->n_pipes; j++) {
        close(w->pipes[j][0]);
        close(w->pipes[j][1]);
    }
    w->n_pipes = 0;
}
#else
static void hold_init(rhold *h) { memset(h, 0, sizeof *h); }

/* Nothing is taken when the relay starts: a buffer only once bytes are read (hold_buf). */
static int hold_get(worker *w, rhold *h)
{
    (void)w;
    (void)h;
    return 0;
}

/* A buffer for bytes about to be read: one of the worker's pool, or a new one; NULL when out of memory. */
static uint8_t *hold_buf(worker *w, rhold *h)
{
    if (!h->b && !(h->b = w->n_pipes ? w->bufs[--w->n_pipes] : malloc(sizeof(rbuf) + PIPE_CHUNK)))
        return NULL;
    h->b->off = 0;
    h->b->spliced = false;
    return h->b->d;
}

/* A buffer whose bytes were all written goes back to the pool (or is freed when the pool is full).
 * Whatever it still held is not looked at again: the next connection reads over it. */
static void hold_put(worker *w, rhold *h, uint32_t pend)
{
    (void)pend;
    if (!h->b)
        return;
    if (!h->b->spliced && w->n_pipes < PIPE_POOL)
        w->bufs[w->n_pipes++] = h->b;
    else
        free(h->b);
    h->b = NULL;
}

static void hold_pool_free(worker *w)
{
    for (uint32_t j = 0; j < w->n_pipes; j++)
        free(w->bufs[j]);
    w->n_pipes = 0;
}

#ifdef RELAY_SPLICE
/* The bytes a direction's splice has moved since the last look, added to count; true when there were any. */
static bool splice_count(int src, rhold *h, uint64_t *count)
{
    off_t n = 0;
    socklen_t l = sizeof n;
    if (getsockopt(src, SOL_SOCKET, SO_SPLICE, &n, &l) != 0 || n < 0 || (uint64_t)n <= h->b->seen)
        return false;
    *count += (uint64_t)n - h->b->seen;
    h->b->seen = (uint64_t)n;
    return true;
}

/* The client's bytes a splice towards the upstream has not moved yet: they wait in the receive buffer of the
 * client's socket (the kernel's, not titer's: on Linux they wait in the pipe, pend_cu). A reset of the upstream
 * while they wait is the upstream's reset, as on Linux. */
static bool splice_waits(conn *c)
{
    int n = 0;
    if (!c->h_cu.b || !c->h_cu.b->spliced)
        return false;
    if (ioctl(c->cfd, FIONREAD, &n) == 0 && n > 0)
        return true;
#ifdef FIONWRITE
    /* FreeBSD drops the upstream's send queue at its reset, and the splice moves what waited in the client's socket
     * into it, so neither is left to see then: client bytes the server had not acknowledged when it ended its side
     * (fin_left), and bytes the splice moved since, are the bytes that waited for it */
    if (c->fin_left && splice_count(c->cfd, &c->h_cu, &c->up))
        return true;
#endif
    return false;
}

/* The bytes the spliced directions of c moved since the last look, counted; true when there were any
 * (the kernel moves them without an event: the idle timer and the end of a connection ask). */
static bool splice_settle(conn *c)
{
    bool any = false;
    if (c->h_cu.b && c->h_cu.b->spliced && splice_count(c->cfd, &c->h_cu, &c->up))
        any = true;
    if (c->h_uc.b && c->h_uc.b->spliced && splice_count(c->ufd, &c->h_uc, &c->down))
        any = true;
    return any;
}
#endif
#endif

/* Closes everything now; the memory is released after the current event batch, because
 * a later event of the same batch may still refer to this connection. */

/* What c moved since the last call goes into its worker's totals: the metrics show throughput while a
 * connection lasts, not all of it when it ends. The worker alone writes them (no read-modify-write
 * between threads). */

static void bytes_flush(worker *w, conn *c)
{
    uint64_t du = c->up - c->up_seen, dd = c->down - c->down_seen;
    if (du) {
        atomic_store_explicit(&w->m_up, atomic_load_explicit(&w->m_up, memory_order_relaxed) + du, memory_order_relaxed);
        c->up_seen = c->up;
    }
    if (dd) {
        atomic_store_explicit(&w->m_down, atomic_load_explicit(&w->m_down, memory_order_relaxed) + dd,
                              memory_order_relaxed);
        c->down_seen = c->down;
    }
    /* a connection that lasts adds its bytes to accounting on its worker's next pass (acct_pass), the rest when it
     * ends (account_end) */
    if (FEAT_account && (du | dd) && !c->dead && !c->aidx && account_enabled()) {
        if (w->acc_n == w->acc_cap) {           /* grows with the connections that move bytes in one period */
            uint32_t nc = w->acc_cap ? w->acc_cap * 2 : 64;
            conn **g = realloc(w->acc, nc * sizeof *g);
            if (!g)
                return;                         /* out of memory: its end accounts the bytes */
            w->acc = g;
            w->acc_cap = nc;
        }
        if (!w->acc_n)
            w->acc_at = w->now_ms + ACCOUNT_FLUSH_MS;
        w->acc[w->acc_n++] = c;
        c->aidx = w->acc_n;
    }
}

/* c out of its worker's list of connections with bytes not accounted (its end accounts them) */
static void acct_unlink(worker *w, conn *c)
{
    if (c->aidx)
        w->acc[c->aidx - 1] = NULL;
    c->aidx = 0;
}

/* Every ACCOUNT_FLUSH_MS while connections have bytes accounting does not hold: those bytes into the rows of their
 * client and host (one add per connection that moved bytes, not a walk over all of them) */
static void acct_pass(worker *w)
{
    if (!FEAT_account || !w->acc_n || w->now_ms < w->acc_at)
        return;
    bool on = account_enabled(), cls = on && account_clients_enabled();
    for (uint32_t i = 0; i < w->acc_n; i++) {
        conn *c = w->acc[i];
        if (!c)
            continue;
        c->aidx = 0;
        if (!on)
            continue;
        char cl[CLIENTADDR_LEN] = "";
        if (cls)
            clientaddr_text(&c->peer, false, cl, sizeof cl);
        char key[ACC_KEY_MAX];
        account_bytes(acct_host(c, key), cl, c->up - c->up_acct, c->down - c->down_acct);
        c->up_acct = c->up;
        c->down_acct = c->down;
    }
    w->acc_n = 0;
}

static void conn_free(worker *w, conn *c, const char *result, bool reset_c, bool reset_u)
{
    if (c->dead)
        return;
    c->dead = true;
    acct_unlink(w, c);                  /* account_end adds what accounting does not hold yet */
    if (c->res) {                       /* the lookup ends without it */
        resolve_cancel(c->res);
        c->res = NULL;
    }
    free(c->px_alt);
    c->px_alt = NULL;
    free(c->hf);
    c->hf = NULL;
    tls_again_free(c->again);
    c->again = NULL;
    if (FEAT_socks && c->udp)
        udp_close_all(w, c);
    /* the slot is free before the client can see the close (and before the access-log line) */
    if (c->limit_held)
        climit_release(g_climit, c->limit_addr);
#ifdef RELAY_SPLICE
    splice_settle(c);
#endif
    access_log(c, result);
    account_end(c, result);
    {
        char user[PX_USER_MAX + 24];
        clientaddr_user(c->user, user, sizeof user);
        connstats_end(result, w->now_ms - c->start_ms, user, c->up, c->down);
    }
    theap_del(&w->timers, &c->tn);
    close_fd(w, &c->cfd, reset_c);
    close_fd(w, &c->ufd, reset_u);
    hold_put(w, &c->h_cu, c->pend_cu);
    hold_put(w, &c->h_uc, c->pend_uc);
    bytes_flush(w, c);
    atomic_fetch_add(&st_closed, 1);
    atomic_fetch_sub(&st_active, 1);
    w->n_conns--;
    if (c->be)
        atomic_fetch_sub(&c->be->active, 1);
    if (FEAT_ratelimit && c->rl_e)
        rl_table_put(g_rl, c->rl_e);
    free(c->via_buf);
    c->via_buf = NULL;
    free(c->buf);
    c->buf = NULL;
    free(c->rh);
    free(c->ro);
    free(c->hold);
    c->rh = c->ro = c->hold = NULL;
    free(c->via_in);
    c->via_in = NULL;
    rules_release(c->rs);
    c->rs = NULL;
    live_release(c->cfg);
    c->cfg = NULL;
    c->next_dead = w->dead;
    w->dead = c;
}

static void reap(worker *w)
{
    while (w->dead) {
        conn *c = w->dead;
        w->dead = c->next_dead;
        free(c->udp);                   /* its sockets are closed; events of this batch may still point here */
        free(c);
    }
}

/* ---- deny --------------------------------------------------------------- */
static void answer_close(worker *w, conn *c, const void *m, size_t n, const char *result);

/* LINGER (linger_read): the bounds of what a client still sends after the last answer */
#define LINGER_MAX (256u * 1024)
#define LINGER_MS  1000
#define ANSWER_MS  10000                /* a longer answer (the 403 page): the time to send it */

static void answer_page(worker *w, conn *c);
static void linger_read(worker *w, conn *c);
static char *deny_answer(const conn *c, const uint8_t *b, size_t len, size_t *n);

static void deny_alert(worker *w, conn *c)
{
    static const uint8_t tls_alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31 };  /* fatal access_denied */
    atomic_fetch_add(&st_deny_ans[DA_ALERT], 1);
    answer_close(w, c, tls_alert, sizeof tls_alert, "denied");
}

/* A ClientHello whose connection failed before the relay: the fatal alert of the failure (dp_failure_of). */
static void fail_alert(worker *w, conn *c, const char *result)
{
    dp_failure fl;
    dp_failure_of(result, c->cerr, c->via_loop, &fl);
    const uint8_t alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, fl.alert };
    atomic_fetch_add(&st_err_ans[EA_ALERT], 1);
    answer_close(w, c, alert, sizeof alert, result);
}

static bool early_open(worker *w, conn *c);
static void early_answer(worker *w, conn *c, bool denied, const char *result);

static void deny(worker *w, conn *c)
{
    uint8_t mode = c->rule ? c->rule->deny_mode : DENY_DEFAULT;
    if (FEAT_httpproxy && mode == DENY_CLOSE && c->px_target[0] && !c->px_connect)
        mode = DENY_DEFAULT;                    /* a proxy's client asked for the page: it gets a 403 */
    if (c->early && mode == DENY_ALERT) {
        /* a CONNECT whose rule asks for an answer inside the tunnel (an alert): it is answered with success,
         * and the tunnel's first bytes are decided again, by the same rules */
        c->pre_denied = true;
        if (early_open(w, c))
            log_debug("%s: the denial comes inside the tunnel", c->host[0] ? c->host : c->px_target);
        return;
    }
    atomic_fetch_add(&st_denied, 1);
    if (c->early) {                             /* before the CONNECT's answer: 403 or the SOCKS reply */
        if (mode == DENY_RESET) {
            atomic_fetch_add(&st_deny_ans[DA_RESET], 1);
            conn_free(w, c, "denied", true, false);
        } else {
            early_answer(w, c, true, "denied");
        }
        return;
    }
    bool page = mode == DENY_DEFAULT || mode == DENY_ALERT;
    if (c->proto == P_HTTP && page) {
        answer_page(w, c);
    } else if (mode == DENY_ALERT || (c->proto == P_TLS && page)) {
        deny_alert(w, c);
    } else {
        atomic_fetch_add(&st_deny_ans[mode == DENY_RESET ? DA_RESET : DA_CLOSE], 1);
        conn_free(w, c, "denied", mode == DENY_RESET, false);
    }
}

/* ---- deciding and connecting ------------------------------------------- */
static bool original_dst(conn *c)
{
    socklen_t l = sizeof c->dst;
    memset(&c->dst, 0, sizeof c->dst);
#ifdef SO_ORIGINAL_DST
    if (g_cfg->listeners[c->listener].mode != LM_TRANSPARENT) {
        /* tproxy: the socket's local address is the original destination;
         * reverse: titer's own address (used in logs and in PROXY headers) */
        return getsockname(c->cfd, (struct sockaddr *)&c->dst, &l) == 0;
    }
    /* IPv4 or IPv6 is a property of the connection to titer (an IPv4 client of a dual-stack
     * listener has a mapped local address), not of c->peer: a PROXY header may name a client
     * of the other family */
    struct sockaddr_storage me;
    socklen_t ml = sizeof me;
    if (getsockname(c->cfd, (struct sockaddr *)&me, &ml) != 0)
        return false;
    if (me.ss_family == AF_INET || IN6_IS_ADDR_V4MAPPED(&((struct sockaddr_in6 *)&me)->sin6_addr)) {
        struct sockaddr_in d4;
        l = sizeof d4;
        if (getsockopt(c->cfd, SOL_IP, SO_ORIGINAL_DST, &d4, &l) != 0)
            return false;
        memcpy(&c->dst, &d4, sizeof d4);
    } else {
        if (getsockopt(c->cfd, SOL_IPV6, IP6T_SO_ORIGINAL_DST, &c->dst, &l) != 0)
            return false;
    }
    return true;
#elif defined(__FreeBSD__)
    /* pf rdr-to (FreeBSD): the original destination is in pf's state (DIOCNATLOOK, pfnat.c), for transparent and
     * tproxy listeners alike; reverse: titer's own address */
    if (g_cfg->listeners[c->listener].mode == LM_TRANSPARENT || g_cfg->listeners[c->listener].mode == LM_TPROXY)
        return pfnat_lookup(c->cfd, &c->dst);
    return getsockname(c->cfd, (struct sockaddr *)&c->dst, &l) == 0;
#else
    /* pf divert-to (OpenBSD): the socket's local address is the original destination, for transparent
     * and tproxy listeners alike; reverse: titer's own address */
    return getsockname(c->cfd, (struct sockaddr *)&c->dst, &l) == 0;
#endif
}

static void start_connect(worker *w, conn *c);
static void hello_parse(worker *w, conn *c, bool timed_out);
static void relay(worker *w, conn *c);
static bool find_orig(conn *c);

/* What every decision knows: the client, the listener, the protocol, the time. */
static void base_facts(worker *w, const conn *c, conn_facts *f)
{
    memset(f, 0, sizeof *f);
    uint8_t a[16];
    sockaddr_to16(&c->peer, a);
    if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)a)) {
        f->family = AF_INET;
        memcpy(f->client, a + 12, 4);
    } else {
        f->family = AF_INET6;
        memcpy(f->client, a, 16);
    }
    const char *lname = g_cfg->listeners[c->listener].name;
    f->listener = lname[0] ? lname : NULL;
    f->proto = c->proto;
    f->minute_of_week = w->mow;
}

/* The worker's rule set, taken again only when a new one was published. */
static void rules_refresh(worker *w)
{
    uint64_t v = rules_current_version();
    if (v != w->rs_version) {
        rules_release(w->rs);
        w->rs = rules_acquire();
        w->rs_version = v;
    }
}

/* The worker's configuration, taken again only when a new one was published. */
static void live_refresh(worker *w)
{
    uint64_t v = live_version();
    if (v != w->cfg_version) {
        live_release(w->cfg);
        w->cfg = live_acquire();
        w->cfg_version = v;
    }
}

/* The logins a login of c (whose version asks for logins: live_logins) is checked against, with a reference
 * (live_users_drop): those of the current version (a login that arrives after proxy_users changed is checked
 * against the new logins, which proxy_revoke_users applied to the open connections; an old version keeps no
 * table). NULL only when the current version asks for none: the login is refused then, never let through. */
static const px_users *login_users(worker *w)
{
    for (int i = 0; i < 3; i++) {               /* a publish between the refresh and the take: once more */
        live_refresh(w);
        const px_users *u = live_users_take(w->cfg);
        if (u || !live_logins(w->cfg))
            return u;
    }
    return NULL;
}

/* The facts of a decision that waits for the addresses of the destination's name ('dst' rules):
 * copies of what pointed into the hello and the configuration. */
typedef struct held_facts {
    conn_facts f;
    uint8_t    alpn[TLS_HELLO_ALPN_RAW];
    char       ja4[JA4_LEN + 1];
    char       listener[RULE_NAME_MAX];
} held_facts;

/* RF_DECIDE: for the 'dst' rules; RF_CHECK: whether the destination address is one of the name's (connect_mismatch) */
enum res_for { RF_TARGET, RF_UPSTREAM, RF_VIA, RF_DECIDE, RF_CHECK };
static bool find_orig(conn *c);
static uint16_t port_of(const struct sockaddr_storage *ss);
static struct sockaddr_storage unmapped(const struct sockaddr_storage *ss);
static void resolve_name(worker *w, conn *c, const char *host, uint16_t port, uint8_t what);
static void decided(worker *w, conn *c);
static void fail_before_relay(worker *w, conn *c, const char *result);
static const rule_t *match_with_dst(const conn *c, conn_facts *f, const struct sockaddr_storage *dst,
                                    bool *need_hello);
static const rule_t *decide_dst(const conn *c, conn_facts *f, const struct sockaddr_storage *dst, bool *need_hello);
static void keep_alternates(conn *c, conn_facts *f, const rule_t *r);
static bool goes_direct(const conn *c, const rule_t *r);

/* The connection made directly for a CONNECT before its answer reached another of the name's addresses than
 * the first (c->orig): the one it reached is c->dst, and the tunnel goes there if that connection is kept. */
static bool preconn_moved(const conn *c)
{
    return c->preconn && c->ufd >= 0 && c->upi < 0 && c->dst.ss_family && !sockaddr_same(&c->dst, &c->orig);
}

/* The destination address for 'dst', as far as it is known without a lookup: the address the
 * client asked for or was redirected from (or the one the connection made for a CONNECT reached);
 * a name not looked up yet; or none (reverse). */
static void dst_fact(conn *c, conn_facts *f)
{
    const listener_cfg *lc = &g_cfg->listeners[c->listener];
    c->pre_moved = false;
    if (c->orig.ss_family) {
        c->pre_moved = preconn_moved(c);
        facts_set_dst(f, c->pre_moved ? &c->dst : &c->orig);
        return;
    }
    switch (lc->mode) {
    case LM_TRANSPARENT:
    case LM_TPROXY:
        if (find_orig(c))
            facts_set_dst(f, &c->orig);
        else
            f->dst_state = DST_ABSENT;
        return;
    case LM_SNI:
        f->dst_state = c->host[0] ? DST_UNKNOWN : DST_ABSENT;
        return;
    case LM_PROXY:
    case LM_SOCKS:
        f->dst_state = c->px_target[0] ? DST_UNKNOWN : DST_ABSENT;
        return;
    default:
        f->dst_state = DST_ABSENT;
    }
}

/* The facts of a decision that waits for a lookup, kept in c->hf; false: the connection is gone. */
static bool hold_facts(worker *w, conn *c, const conn_facts *f)
{
    held_facts *h = malloc(sizeof *h);
    if (!h) {
        conn_free(w, c, "error", true, false);
        return false;
    }
    h->f = *f;
    if (f->alpn) {
        memcpy(h->alpn, f->alpn, f->alpn_len);
        h->f.alpn = h->alpn;
    }
    if (f->ja4) {
        snprintf(h->ja4, sizeof h->ja4, "%s", f->ja4);
        h->f.ja4 = h->ja4;
    }
    if (f->listener) {
        snprintf(h->listener, sizeof h->listener, "%s", f->listener);
        h->f.listener = h->listener;
    }
    h->f.host = f->host ? c->host : NULL;
    c->hf = h;
    return true;
}

/* A rule with 'dst' was reached while the destination is a name: the decision waits for its
 * addresses (decide_held). */
static void hold_decision(worker *w, conn *c, const conn_facts *f)
{
    const listener_cfg *lc = &g_cfg->listeners[c->listener];
    if (!hold_facts(w, c, f))
        return;
    if (lc->mode == LM_SNI)
        c->px_port = port_of(&lc->addr);        /* the port the client connected to */
    resolve_name(w, c, lc->mode == LM_SNI ? c->host : c->px_target, c->px_port, RF_DECIDE);
}

/* The name's addresses are known (ok; c->orig is the first, c->px_alt the others) or the lookup
 * failed (ok false, failed: its access-log result): the rules decide again, now with the address. A
 * direct connection goes only to addresses checked here: after a failed lookup it ends with that
 * result, never with a second, unchecked lookup (a DNS server that fails the first answer and gives
 * 127.0.0.1 to the next would otherwise get past a 'dst' rule). */
static void decide_held(worker *w, conn *c, bool ok, const char *failed)
{
    held_facts *h = c->hf;
    c->hf = NULL;
    conn_facts *f = &h->f;
    bool later;
    c->pre_moved = false;                       /* decided with the first address */
    c->pre_probed = false;
    c->rule = decide_dst(c, f, ok ? &c->orig : NULL, &later);
    if (later) {                                /* a CONNECT whose tunnel's first bytes decide */
        free(h);
        early_open(w, c);
        return;
    }
    const rule_t *r = c->rule;
    bool allow = r ? r->verdict == V_ALLOW : c->cfg->default_verdict == V_ALLOW;
    if (ok && goes_direct(c, r)) {
        keep_alternates(c, f, r);
    } else if (!ok && goes_direct(c, r)) {
        free(h);
        fail_before_relay(w, c, failed);
        return;
    } else if (ok && allow) {
        /* an upstream or a 'via' proxy: the connection goes on as without the lookup */
        memset(&c->orig, 0, sizeof c->orig);
        free(c->px_alt);
        c->px_alt = NULL;
        c->px_nalt = 0;
        c->resolved = false;
    }
    decided(w, c);
    free(h);
}

/* The connection goes to an address the client chose, not to a name titer resolves: a CONNECT to an
 * address (proxy, socks), or a transparent or tproxy listener's original destination (c->orig then). */
static bool addr_destination(conn *c)
{
    const listener_cfg *lc = &g_cfg->listeners[c->listener];
    if (FEAT_explicit && c->px_connect)
        return !c->px_named && c->orig.ss_family;
    return (lc->mode == LM_TRANSPARENT || lc->mode == LM_TPROXY) && find_orig(c);
}

/* A rule with connect_mismatch was reached (f->cm_unknown) on a connection to an address: the decision waits
 * for the lookup of the name the client sent (decide_checked), which tells whether the address is one of it. */
static void hold_check(worker *w, conn *c, const conn_facts *f)
{
    if (hold_facts(w, c, f))
        resolve_name(w, c, c->host, port_of(&c->orig), RF_CHECK);
}

/* The lookup of hold_check is back: found (the destination address is among the name's addresses), else no
 * address of the name is the destination, or the lookup failed (failed: its result). Both count as a mismatch:
 * a client that names an allowed host and connects elsewhere is what the condition is for, and an answer that
 * cannot be had proves nothing. The rules decide again, with the fact known. */
static void decide_checked(worker *w, conn *c, bool found, const char *failed)
{
    held_facts *h = c->hf;
    c->hf = NULL;
    conn_facts *f = &h->f;
    c->pre_moved = false;                       /* decided with the address asked for */
    c->pre_probed = false;
    f->cm_unknown = false;
    f->connect_mismatch = !found;
    if (!found) {
        char a[64];
        sockaddr_format(&c->orig, a, sizeof a);
        if (failed)
            log_info("connect_mismatch: %s: the name %s could not be looked up (%s): counted as a mismatch", a,
                     c->host, failed);
        else
            log_info("connect_mismatch: %s is not an address of %s", a, c->host);
    }
    bool later;
    c->rule = decide_dst(c, f, &c->orig, &later);
    (void)later;                                /* not before a CONNECT's answer: f->early is false */
    free(h);
    decided(w, c);
}

static const rule_t *match_with_dst(const conn *c, conn_facts *f, const struct sockaddr_storage *dst,
                                    bool *need_hello)
{
    facts_set_dst(f, dst);
    *need_hello = false;
    if (!c->rs)
        return NULL;
    if (f->early) {                             /* a CONNECT before its answer (rules_match_early) */
        bool nd;
        return rules_match_early(c->rs, f, &nd, need_hello);
    }
    return rules_match(c->rs, f);
}

/* The rule that decides the connection to dst (decide_held compares the decisions of each address). */
static const rule_t *decide_dst(const conn *c, conn_facts *f, const struct sockaddr_storage *dst, bool *need_hello)
{
    return match_with_dst(c, f, dst, need_hello);
}

/* Rule r (or the default verdict, r NULL) allows a connection to the destination itself: no upstream, no 'via'. */
static bool goes_direct(const conn *c, const rule_t *r)
{
    return (r ? r->verdict == V_ALLOW : c->cfg->default_verdict == V_ALLOW) && !(r && (r->n_upstreams || r->via_kind));
}

/* A direct connection allowed by r goes to the name's addresses: each of the others only when the same rule
 * decides it with the same facts, so that a later attempt never reaches what this decision did not allow. */
static void keep_alternates(conn *c, conn_facts *f, const rule_t *r)
{
    uint8_t k = 0;
    bool later;
    for (uint8_t i = 0; i < c->px_nalt; i++)
        if (decide_dst(c, f, &c->px_alt[i], &later) == r && !later)
            c->px_alt[k++] = c->px_alt[i];
    c->px_nalt = k;
}

static void preconn_drop(worker *w, conn *c);
static bool upstream_gone(int fd);
static bool hdr_setup(worker *w, conn *c);
static bool add_proxy_header(conn *c);
static void begin_relay(worker *w, conn *c);
static void to_hello(worker *w, conn *c);

/* the IH_* of the internal host c's tunnel goes to (0: none; src/inthost.h) */
static unsigned intunnel(const conn *c)
{
    unsigned k = c->in_pages ? IH_PAGES : 0u;
    return k;
}

static void decide(worker *w, conn *c, const tls_hello *th, const http_req *hr)
{
    if (intunnel(c)) {                          /* a tunnel to an internal host is never decided (internal_http) */
        conn_free(w, c, "internal-page", false, false);
        return;
    }
    conn_facts fs, *f = &fs;
    char ja4[JA4_LEN + 1];
    base_facts(w, c, f);
    f->early = c->early != EK_NONE;
    c->hello_tls = th != NULL;
    if (th) {
        if (th->sni_valid) {
            memcpy(c->host, th->sni, strlen(th->sni) + 1);
            f->host = c->host;
        }
        if (th->has_alpn) {
            f->alpn = th->alpn;
            f->alpn_len = th->alpn_len;
        }
        if (FEAT_ja4) {
            ja4_compute(th, ja4);
            f->ja4 = ja4;
            memcpy(c->ja4, ja4, sizeof c->ja4);
        }
        f->ech = th->has_ech;
        f->tls_version = th->best_version;
        c->ech = th->has_ech;
        c->tls_ver = th->best_version;
        if (th->has_alpn)
            alpn_text(th->alpn, th->alpn_len, c->alpn, sizeof c->alpn);
    } else if (hr && hr->host_valid) {
        memcpy(c->host, hr->host, strlen(hr->host) + 1);
        f->host = c->host;
    }
    if (FEAT_explicit && c->px_connect) {
        bool named = c->px_named;               /* CONNECT to a name, not to an address (also once resolved) */
        if (named && f->host && strcmp(f->host, c->px_target))
            f->connect_mismatch = true;         /* the TLS name is not the one asked for */
        if (named && !f->host) {                /* no name in the tunnel: the one asked for */
            memcpy(c->host, c->px_target, strlen(c->px_target) + 1);
            f->host = c->host;
        }
    }
    if (c->pre_denied) {
        /* a CONNECT refused before its answer, answered with success: its first bytes get the answer the
         * decision of the CONNECT asked for, they decide nothing */
        c->pre_denied = false;
        deny(w, c);
        return;
    }
    rules_refresh(w);
    ruleset *prev = c->rs;                      /* a CONNECT decided before: the rule set of that decision */
    c->rs = rules_retain(w->rs);                /* the connection keeps its own reference */
    if (prev != c->rs)
        c->pre_rule = NULL;                     /* rules of another version: none of them decides again */
    rules_release(prev);
    bool need_dst = false, need_hello = false;
    c->pre_moved = false;
    c->pre_probed = false;
    if (rules_have_dst(c->rs))
        dst_fact(c, f);
    else
        f->dst_state = DST_ABSENT;
    /* the name the client sent, to an address it chose: whether that address is one of the name's is known only
     * after a lookup, made when a rule asks for connect_mismatch */
    if (f->host && !f->early && rules_have_cmismatch(c->rs) && addr_destination(c))
        f->cm_unknown = f->dst_state != DST_UNKNOWN;
    if (c->rs && f->early)
        c->rule = rules_match_early(c->rs, f, &need_dst, &need_hello);
    else
        c->rule = c->rs ? rules_match_dst(c->rs, f, &need_dst) : NULL;
    if (need_hello) {                           /* the tunnel's first bytes decide (as before this answer) */
        early_open(w, c);
        return;
    }
    if (need_dst && f->cm_unknown) {            /* continues in decide_checked */
        hold_check(w, c, f);
        return;
    }
    if (need_dst) {                             /* continues in decide_held */
        hold_decision(w, c, f);
        return;
    }
    const rule_t *r = c->rule;
    if (goes_direct(c, r) && preconn_moved(c))
    {
        c->pre_gone = upstream_gone(c->ufd);    /* the one probe: decided() keeps to its answer */
        c->pre_probed = true;
    }
    if (goes_direct(c, r) && preconn_moved(c) && !(r == c->pre_rule && !c->pre_gone)) {
        /* the connection made for the CONNECT reached another of the name's addresses and is not kept: the
         * tunnel would go to the first address, so it is decided again with that one */
        log_debug("%s: connecting again: the tunnel is not decided as the connection made for the CONNECT",
                  c->host[0] ? c->host : "-");
        c->preconn = false;
        c->pre_probed = false;
        preconn_drop(w, c);
        dst_fact(c, f);
        c->rule = rules_match_dst(c->rs, f, &need_dst);
        r = c->rule;
    }
    if (goes_direct(c, r) && !f->early && c->px_nalt && rules_have_dst(c->rs)) {
        keep_alternates(c, f, r);               /* after a decision with the tunnel's first bytes */
    } else if (!goes_direct(c, r)) {
        /* an upstream, a 'via' proxy or a refusal: the name's other addresses are no destination of this
         * decision, so a failed upstream never falls back to them */
        free(c->px_alt);
        c->px_alt = NULL;
        c->px_nalt = 0;
    }
    decided(w, c);
}

/* The rest of a decision: c->rule is set. */
static void decided(worker *w, conn *c)
{
    const char *lname = g_cfg->listeners[c->listener].name;
    bool allow = c->rule ? c->rule->verdict == V_ALLOW : c->cfg->default_verdict == V_ALLOW;
    log_debug("%s host=%s proto=%s -> %s", lname, c->host[0] ? c->host : "-", proto_name(c->proto),
              allow ? "allow" : "deny");
    if (c->rule && c->rule->log) {              /* 'log' on the rule: each decision it makes */
        char cl[CLIENTADDR_LEN];
        clientaddr_text(&c->peer, true, cl, sizeof cl);
        log_info("%s %s host=%s proto=%s: rule %u (%s): %s", lname[0] ? lname : "-", cl, c->host[0] ? c->host : "-",
                 proto_name(c->proto), rules_position(c->rs, c->rule), rules_origin(c->rs, c->rule),
                 allow ? "allowed" : "denied");
    }
    if (!allow) {
        /* for the access log; a failure leaves it empty. A proxy request's address (asked for, or
         * looked up for a 'dst' rule) is logged too. */
        if (find_orig(c) && !c->dst.ss_family)
            c->dst = unmapped(&c->orig);
        deny(w, c);
        return;
    }
    if (c->early)
        c->pre_rule = c->rule;                  /* compared with the decision on the tunnel's first bytes */
    if (c->preconn) {
        /* the upstream was connected for the CONNECT: by the same rule, it carries the tunnel. Whether it is
         * still open is the answer decide() had when it chose the address to decide with (one probe: a close
         * between two would keep a decision made for one address and connect to another). A connection that
         * reached another address than the one decided with is kept only when no 'dst' rule decides. */
        bool moved = preconn_moved(c);
        c->preconn = false;
        const rule_t *r = c->rule;
        bool open = c->ufd >= 0 && (c->pre_probed ? !c->pre_gone : !upstream_gone(c->ufd));
        c->pre_probed = false;
        if (r == c->pre_rule && open && (!moved || c->pre_moved || !rules_have_dst(c->rs))) {
            if (FEAT_headers && r && r->hdr && c->proto == P_HTTP && !hdr_setup(w, c))
                return;
            if (FEAT_proxyproto && r && r->proxy_protocol && !add_proxy_header(c)) {
                conn_free(w, c, "error", true, true);
                return;
            }
            begin_relay(w, c);
            return;
        }
        /* another rule decides the tunnel, or the server closed the connection while the client was silent
         * (an idle timeout shorter than the client's pause): its own connection, as without the early one.
         * Nothing was sent on the early connection yet (a PROXY header goes with the first bytes). */
        if (c->pre_moved) {
            /* decided with the address that connection reached: a new connection would go to the first
             * address, which the decision never saw (fail closed) */
            log_info("%s: the connection made for the CONNECT, whose address decided the tunnel, is not usable",
                     c->host[0] ? c->host : "-");
            conn_free(w, c, "error", true, true);
            return;
        }
        log_debug("%s: %s: connecting again", c->host[0] ? c->host : "-",
                  r == c->pre_rule && c->ufd >= 0 ? "the server closed the connection made for the CONNECT"
                                                  : "the tunnel is decided by another rule than the CONNECT");
        preconn_drop(w, c);
    }
    start_connect(w, c);
}

/* An upstream connection made for a CONNECT that the server has closed or reset since: an end of stream or an
 * error waits on it. Bytes the server sent first (a banner) leave it open: they are relayed. */
static bool upstream_gone(int fd)
{
    uint8_t b;
    ssize_t n = recv(fd, &b, 1, MSG_PEEK | MSG_DONTWAIT);
    return n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
}

/* An upstream connection made for a CONNECT and no longer wanted (another rule decides the tunnel): what it
 * held is released, the destination's first address kept (the one the decision saw). */
static void preconn_drop(worker *w, conn *c)
{
    if (c->be) {
        atomic_fetch_sub(&c->be->active, 1);
        c->be = NULL;
    }
    close_fd(w, &c->ufd, true);
    if (FEAT_ratelimit && c->rl_e)
        rl_table_put(g_rl, c->rl_e);
    c->rl_e = NULL;
    c->rl_rate = 0;
    c->rl_tat[0] = c->rl_tat[1] = NULL;
    free(c->via_buf);
    c->via_buf = NULL;
    c->via_step = VS_NONE;
    memset(&c->via_addr, 0, sizeof c->via_addr);
    memset(&c->dst, 0, sizeof c->dst);
    c->attempts = c->tried = 0;
    c->upi = -1;
    c->has_cbind = false;
    free(c->px_alt);                            /* checked against the other rule: not taken */
    c->px_alt = NULL;
    c->px_nalt = 0;
}

/* c->orig: where the client wanted to go. Taken from the socket, unless a PROXY header
 * already supplied it. */
static bool find_orig(conn *c)
{
    if (c->orig.ss_family)
        return true;
    if (c->px_target[0])                /* a proxy request: where the client asked to go, or nothing yet */
        return false;
    if (!original_dst(c))
        return false;
    c->orig = c->dst;
    return true;
}

static uint16_t port_of(const struct sockaddr_storage *ss)
{
    return ntohs(ss->ss_family == AF_INET ? ((const struct sockaddr_in *)ss)->sin_port
                                          : ((const struct sockaddr_in6 *)ss)->sin6_port);
}

static struct sockaddr_storage unmapped(const struct sockaddr_storage *ss);

/* 0.0.0.0 or :: (also IPv4-mapped): no destination at all; connecting to it reaches this machine. DNS
 * blocklists answer blocked names with it. */
static bool is_unspecified(const struct sockaddr_storage *ss)
{
    struct sockaddr_storage a = unmapped(ss);
    if (a.ss_family == AF_INET)
        return ((const struct sockaddr_in *)&a)->sin_addr.s_addr == htonl(INADDR_ANY);
    return a.ss_family == AF_INET6 && IN6_IS_ADDR_UNSPECIFIED(&((const struct sockaddr_in6 *)&a)->sin6_addr);
}

/* Connecting to dst would reach one of titer's own sockets (a listener, the admin endpoint):
 * refuse, it would loop or hand a client titer's own endpoints from titer's address. What it is, or NULL. */
static const char *loops_back(const struct sockaddr_storage *dst)
{
    return config_own_socket(g_cfg, dst, false);
}

#ifdef __OpenBSD__
/* whether dst is an address of this machine in titer's rdomain: a datagram socket binds to it */
static bool this_machine(const struct sockaddr_storage *dst)
{
    struct sockaddr_storage a = *dst;
    socklen_t l = a.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (a.ss_family == AF_INET)
        ((struct sockaddr_in *)&a)->sin_port = 0;
    else
        ((struct sockaddr_in6 *)&a)->sin6_port = 0;
    int fd = socket(a.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return true;                            /* not known: not relayed */
    bool here = bind(fd, (struct sockaddr *)&a, l) == 0 || errno != EADDRNOTAVAIL;
    close(fd);
    return here;
}
#endif

/* IPv4-mapped IPv6 as plain IPv4, so that it can be used with IPv4 sockets. */
static struct sockaddr_storage unmapped(const struct sockaddr_storage *ss)
{
    struct sockaddr_storage r = *ss;
    const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)ss;
    if (ss->ss_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&a6->sin6_addr)) {
        struct sockaddr_in *a4 = (struct sockaddr_in *)&r;
        memset(&r, 0, sizeof r);
        a4->sin_family = AF_INET;
        a4->sin_port = a6->sin6_port;
        memcpy(&a4->sin_addr, a6->sin6_addr.s6_addr + 12, 4);
    }
    return r;
}

/* Socket options and source address for the connection to the destination, as the rule
 * and the listener ask. Returns NULL, or a short reason (errno is set). */
static const char *prepare_upstream(conn *c, int fam, const struct sockaddr_storage *hop)
{
    const rule_t *r = c->rule;
    int one = 1;
    const char *why = egress_apply(c->ufd, r, fam, hop);
    if (!why && c->has_cbind) {
        if (c->cbind.ss_family == fam)
            return egress_bind(c->ufd, &c->cbind, fam);
        return NULL;                            /* an address of the other family: the default route */
    }
    if (why || (r && r->has_bind) || !g_cfg->listeners[c->listener].keep_client_ip)
        return why;
    struct sockaddr_storage src = unmapped(&c->peer);
    if (src.ss_family == AF_INET)
        ((struct sockaddr_in *)&src)->sin_port = 0;
    else
        ((struct sockaddr_in6 *)&src)->sin6_port = 0;
#ifdef SO_BINDANY
    /* the answers come back to this machine through a pf divert-reply rule */
    if (setsockopt(c->ufd, SOL_SOCKET, SO_BINDANY, &one, sizeof one) != 0)
        return "cannot use the client's address (SO_BINDANY needs root)";
#elif defined(IP_BINDANY)
    /* FreeBSD: IP_BINDANY and IPV6_BINDANY (ip(4), ip6(4)), as root; the answers must be routed back to this machine */
    if (setsockopt(c->ufd, fam == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, fam == AF_INET ? IP_BINDANY : IPV6_BINDANY, &one,
                   sizeof one) != 0)
        return "cannot use the client's address (IP_BINDANY needs root)";
    uint32_t cookie = EGRESS_KEEP_COOKIE;       /* the state of titer's ipfw rules (sockarg) */
    if (setsockopt(c->ufd, SOL_SOCKET, SO_USER_COOKIE, &cookie, sizeof cookie) != 0)
        return "cannot mark the socket for ipfw (SO_USER_COOKIE)";
#else
    if (setsockopt(c->ufd, fam == AF_INET ? SOL_IP : SOL_IPV6, fam == AF_INET ? IP_TRANSPARENT : IPV6_TRANSPARENT,
                   &one, sizeof one) != 0)
        return "cannot use the client's address (needs CAP_NET_ADMIN)";
#endif
    return egress_bind(c->ufd, &src, fam);
}

/* 'ratelimit': the buckets this connection draws from. False when out of memory. */
static bool rl_setup(conn *c)
{
    const rule_t *r = c->rule;
    if (!FEAT_ratelimit || !r || !r->ratelimit)
        return true;
    c->rl_rate = r->ratelimit;
    if (r->rl_scope == RL_RULE) {
        c->rl_tat[0] = &r->rt->rl_tat[0];
        c->rl_tat[1] = &r->rt->rl_tat[1];
    } else if (r->rl_scope == RL_CLIENT) {
        uint8_t a[16];
        sockaddr_to16(&c->peer, a);
        if (!(c->rl_e = rl_table_get(g_rl, r, a)))
            return false;
        c->rl_tat[0] = rl_entry_tat(c->rl_e, 0);
        c->rl_tat[1] = rl_entry_tat(c->rl_e, 1);
    } else {
        c->rl_tat[0] = &c->rl_own[0];
        c->rl_tat[1] = &c->rl_own[1];
    }
    return true;
}

/* The PROXY header goes in front of the bytes already read from the client. */
static bool add_proxy_header(conn *c)
{
    uint8_t hdr[PP_V2_MAX];
    struct sockaddr_storage me = c->pp_dst.ss_family ? c->pp_dst : c->orig;   /* a header's own view first */
    socklen_t ml = sizeof me;
    /* a name to connect to (sni, proxy and socks listeners with an upstream) has no address: the
     * one the client connected to, titer's own, as on reverse listeners */
    if (!me.ss_family && getsockname(c->cfd, (struct sockaddr *)&me, &ml) != 0)
        memset(&me, 0, sizeof me);
    struct sockaddr_storage cl = unmapped(&c->peer), og = unmapped(&me);
    size_t hl = pp_build(c->rule->proxy_protocol, &cl, &og, hdr, sizeof hdr);
    uint8_t *nb = hl ? malloc(hl + c->blen) : NULL;
    if (!nb)
        return false;
    memcpy(nb, hdr, hl);
    memcpy(nb + hl, c->buf, c->blen);
    free(c->buf);
    c->buf = nb;
    c->blen += (uint32_t)hl;
    c->up_overhead = (uint32_t)hl;
    return true;
}

static void connect_next(worker *w, conn *c, const char *result);
static void px_reply(worker *w, conn *c, const char *status, const char *extra, const char *result);
enum { LIMIT_RESET, LIMIT_SENT, LIMIT_WAITING };   /* limit_refuse */
static int limit_refuse(worker *w, int fd, const struct sockaddr_storage *peer, int lmode, bool all,
                        const uint8_t *buf, size_t len);

/* titer's name in Via: proxy_name, or a random one that stays the same across reloads */
static const char *self_name(void)
{
    return g_cfg && g_cfg->proxy_name[0] ? g_cfg->proxy_name : g_self_rand;
}

/* The request head b[0..hl) has passed this titer before (its Via names it), or more proxies
 * than HTTP_VIA_MAX bytes of Via hold: refused with 508. Otherwise its Via entries are kept in
 * c->via_in. True when the connection was closed. */
static bool via_loop(worker *w, conn *c, const uint8_t *b, size_t hl)
{
    char v[HTTP_VIA_MAX];
    bool seen = http_via_has(b, hl, self_name()), longv = !seen && http_via_collect(b, hl, v) < 0;
    if (!seen && !longv) {
        free(c->via_in);
        if (!(c->via_in = v[0] ? xstrdup(v) : NULL) && v[0]) {   /* never passed on with entries missing */
            px_reply(w, c, "503 Service Unavailable", "", "error");
            return true;
        }
        return false;
    }
    if (seen)
        log_warn("refusing a request that has passed this titer before (Via: %s): it would loop", self_name());
    else
        log_warn("refusing a request whose Via is longer than %d bytes: too many proxies, or a loop", HTTP_VIA_MAX);
    atomic_fetch_add(&st_refused_loop, 1);
    px_reply(w, c, "508 Loop Detected", "", "loop");
    return true;
}

/* 'header', and every absolute-form request of the HTTP proxy (with no policy of its own: the
 * empty one): the request head in c->buf rewritten, and of the bytes after it only those of this
 * request's body kept (one request per connection), the response head rewritten with Connection:
 * close. Without it a server that keeps its connection open would get the client's next requests
 * (other hosts, logins, cookies) unrewritten. False when the connection was closed. */
static const hdr_policy hdr_none;

static bool hdr_setup(worker *w, conn *c)
{
    const hdr_policy *pol = c->rule && c->rule->hdr ? c->rule->hdr : &hdr_none;
    http_req hr;
    size_t ol;
    uint8_t *nb = NULL;
    ssize_t k = -1;
    bool parsed = http_host_parse(c->buf, c->blen, c->cfg->hello_max, &hr) == HTTP_HOST_OK;
    if (parsed && !c->px_plain && via_loop(w, c, c->buf, hr.head_len))
        return false;
    bool elite = c->cfg->listeners[c->listener].elite;
    if (parsed && (nb = malloc(hr.head_len + HDR_GROW + (c->blen - hr.head_len))) &&
        hdr_request(c->buf, hr.head_len, pol, c->px_plain ? NULL : self_name(), elite, nb, hr.head_len + HDR_GROW,
                    &ol, &c->hb, &c->upg) == HDR_OK)
        k = hdr_body_feed(&c->hb, c->buf + hr.head_len, c->blen - hr.head_len);
    c->head_req = parsed && c->blen >= 5 && !memcmp(c->buf, "HEAD ", 5);
    size_t extra = k < 0 ? 0 : c->blen - hr.head_len - (size_t)k;
    if (k >= 0 && c->upg && extra) {           /* kept for the new protocol, if the server switches */
        if (!(c->hold = malloc(extra)))
            k = -1;
        else
            memcpy(c->hold, c->buf + hr.head_len + k, c->hold_len = (uint32_t)extra);
    }
    if (k < 0) {
        free(nb);
        log_info("refusing an HTTP request whose end is not clear (Content-Length, Transfer-Encoding)");
        px_reply(w, c, "400 Bad Request", "", "bad-request");
        return false;
    }
    memcpy(nb + ol, c->buf + hr.head_len, (size_t)k);
    if (extra && !c->upg)
        log_debug("dropping %zu bytes after the request: one request per connection", c->blen - hr.head_len - (size_t)k);
    explicit_bzero(c->buf, c->blen);            /* removed fields may have been cookies */
    free(c->buf);
    c->buf = nb;
    c->blen = (uint32_t)(ol + (size_t)k);
    c->hp = pol;
    return true;
}

/* ---- the classifier ------------------------------------------------------ */
/* The classifier's protocol: a request "GET /cc HTTP/1.0" with
 * the host name in Host:, and an answer whose first line (after an HTTP head, if there is one)
 * holds tab-separated fields, the second being the source address. 0.0.0.0, ::, no answer in
 * time or any failure: no particular address (the default route). */
static uint64_t host_hash(const char *h)
{
    uint64_t x = 1469598103934665603ULL;
    for (; *h; h++)
        x = (x ^ (uint8_t)*h) * 1099511628211ULL;
    return x ^ (x >> 29);
}

static void classify_done(worker *w, conn *c, const struct sockaddr_storage *addr, bool cache)
{
    if (c->ufd >= 0)
        close_fd(w, &c->ufd, false);
    free(c->via_buf);
    c->via_buf = NULL;
    if (addr) {
        c->cbind = *addr;
        c->has_cbind = true;
    }
    if (cache && g_ccache && c->cfg->classifier_ttl_ms) {
        pthread_mutex_lock(&g_ccache_lock);
        ccache_ent *e = &g_ccache[host_hash(c->host) % CCACHE];
        str_copy(e->host, c->host);
        e->exp = w->now_ms + c->cfg->classifier_ttl_ms;
        e->none = !addr;
        if (addr)
            e->addr = *addr;
        pthread_mutex_unlock(&g_ccache_lock);
    }
    connect_next(w, c, NULL);
}

static void classify_read(worker *w, conn *c)
{
    for (;;) {
        if (c->via_len == 512) {
            log_info("classifier: answer for %s longer than 512 bytes; using the default route", c->host);
            classify_done(w, c, NULL, false);
            return;
        }
        ssize_t n = recv(c->ufd, c->via_buf + c->via_len, 512 - c->via_len, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN)
                return;
            log_info("classifier: %s; using the default route for %s", strerror(errno), c->host);
            classify_done(w, c, NULL, false);
            return;
        }
        c->via_len += (uint16_t)n;
        struct sockaddr_storage a;
        bool has;
        int rc = classify_answer(c->via_buf, c->via_len, n == 0, &a, &has);
        if (rc > 0) {
            classify_done(w, c, has ? &a : NULL, true);
            return;
        }
        if (rc < 0) {                       /* only at the end of the connection */
            log_info("classifier: no answer for %s; using the default route", c->host);
            classify_done(w, c, NULL, false);
            return;
        }
    }
}

static void classify_start(worker *w, conn *c)
{
    if (!g_cfg->classifier[0]) {                /* refused at start: kept for safety */
        connect_next(w, c, NULL);
        return;
    }
    if (g_ccache) {
        pthread_mutex_lock(&g_ccache_lock);
        ccache_ent *e = &g_ccache[host_hash(c->host) % CCACHE];
        bool hit = e->exp > w->now_ms && !strcmp(e->host, c->host), none = e->none;
        struct sockaddr_storage a = e->addr;
        pthread_mutex_unlock(&g_ccache_lock);
        if (hit) {
            classify_done(w, c, none ? NULL : &a, false);
            return;
        }
    }
    struct sockaddr_un su = { .sun_family = AF_UNIX };
    if (strlen(g_cfg->classifier) >= sizeof su.sun_path) {   /* refused by the parser: kept for safety */
        connect_next(w, c, NULL);
        return;
    }
    str_copy(su.sun_path, g_cfg->classifier);
    char req[TITER_HOST_MAX + 64];
    int rl = snprintf(req, sizeof req, "GET /cc HTTP/1.0\r\nHost: %s\r\nConnection: Close\r\n\r\n", c->host);
    c->ufd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (c->ufd < 0 || connect(c->ufd, (struct sockaddr *)&su, sizeof su) != 0 ||
        send(c->ufd, req, (size_t)rl, MSG_NOSIGNAL | MSG_DONTWAIT) != rl || !(c->via_buf = malloc(512))) {
        log_info("classifier %s: %s; using the default route for %s", g_cfg->classifier, strerror(errno), c->host);
        classify_done(w, c, NULL, false);
        return;
    }
    c->via_len = 0;
    c->state = CS_CLASSIFY;
    if (ep_set(w, c, SIDE_CLIENT, 0) != 0 || ep_add(w, c, SIDE_UPSTREAM, EVQ_IN) != 0 ||
        !timer_set(w, c, w->now_ms + c->cfg->classifier_timeout_ms)) {
        conn_free(w, c, "error", true, false);
        return;
    }
}

/* ---- explicit proxy: names of targets ---------------------------------------- */

static void answer_owned(worker *w, conn *c, uint8_t *m, size_t n, const char *result);
static char *page_answer(const conn *c, bool error, const char *result, const uint8_t *b, size_t len, size_t *n);
static void fail_alert(worker *w, conn *c, const char *result);

/* The answer of a CONNECT (proxy and socks listeners) that was decided and connected before it: success (true),
 * and the tunnel's first bytes are read next, or the connection is gone (false). */
static bool early_open(worker *w, conn *c)
{
    static const char ok[] = "HTTP/1.1 200 Connection established\r\n\r\n";
    uint8_t m[10];
    const void *a = ok;
    size_t n = sizeof ok - 1;
    if (FEAT_socks && c->early == EK_SOCKS5) {
        sk_reply(m, SK_OK);
        a = m;
        n = 10;
    } else if (FEAT_socks && c->early == EK_SOCKS4) {
        sk4_reply(m, SK4_GRANTED);
        a = m;
        n = 8;
    }
    c->early = EK_NONE;
    if (send(c->cfd, a, n, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)n) {
        conn_free(w, c, "client-error", true, true);
        return false;
    }
    if (ep_set(w, c, SIDE_CLIENT, EVQ_IN | EVQ_RDHUP) != 0) {   /* muted while it was resolved or connected */
        conn_free(w, c, "error", true, true);
        return false;
    }
    to_hello(w, c);
    return true;
}

/* A CONNECT refused (denied) or failed (result) before its answer: 403 or the status of the failure with a page
 * and Proxy-Status (proxy listener), or the SOCKS reply code, then the close. */
static void early_answer(worker *w, conn *c, bool denied, const char *result)
{
    dp_failure fl;
    dp_failure_of(result, c->cerr, c->via_loop, &fl);
    if (c->early == EK_HTTP || !FEAT_socks) {
        size_t n;
        char *a = page_answer(c, !denied, result, NULL, 0, &n);
        c->early = EK_NONE;
        if (!a) {
            conn_free(w, c, result, true, false);
            return;
        }
        atomic_fetch_add(denied ? &st_deny_ans[DA_PAGE] : &st_err_ans[EA_PAGE], 1);
        answer_owned(w, c, (uint8_t *)a, n, result);
        return;
    }
    uint8_t m[10];
    size_t n = 10;
    if (c->early == EK_SOCKS4) {
        sk4_reply(m, SK4_REJECTED);             /* SOCKS 4 has one code for every refusal */
        n = 8;
    } else {
        sk_reply(m, denied ? 2 : fl.socks5);    /* 2: connection not allowed by ruleset */
    }
    c->early = EK_NONE;
    atomic_fetch_add(denied ? &st_deny_ans[DA_REPLY] : &st_err_ans[EA_REPLY], 1);
    answer_close(w, c, m, n, result);
}

/* A connection that fails before it was relayed. A CONNECT not answered yet gets the answer of its failure
 * (early_answer). An HTTP request gets the
 * error page with its status (502, 504; 508 when the 'via' proxy found a loop) and Proxy-Status: whether to the
 * proxy (absolute-form, or the first request inside a CONNECT tunnel: nothing was sent into it yet) or to any
 * other listener but socks (a socks tunnel's client asked for a TCP stream, not for a proxy's HTTP answers). A
 * ClientHello gets a fatal alert (dp_failure_of).
 * Everything else is closed with a reset. */
static void fail_before_relay(worker *w, conn *c, const char *result)
{
    if (c->early) {
        early_answer(w, c, false, result);
        return;
    }
    if (c->proto == P_HTTP && g_cfg->listeners[c->listener].mode != LM_SOCKS) {
        size_t n;
        const uint8_t *b = c->buf ? c->buf + c->up_overhead : NULL;
        char *a = page_answer(c, true, result, b, b ? c->blen - c->up_overhead : 0, &n);
        if (!a) {
            conn_free(w, c, result, true, false);
            return;
        }
        atomic_fetch_add(&st_err_ans[EA_PAGE], 1);
        answer_owned(w, c, (uint8_t *)a, n, result);
    } else if (c->proto == P_TLS && c->hello_tls && !c->boff) {
        fail_alert(w, c, result);
    } else {
        conn_free(w, c, result, true, false);
    }
}

/* socket(2) or pipe2(2) of a connection failed with err: a line at once, then one a second at most, which counts
 * the failures since the line before (descriptors that ran out fail every connection a client opens) */
enum fd_err { FE_SOCKET, FE_PIPE };
static void fd_err(worker *w, enum fd_err k, int err)
{
    static const char *const call[] = { "socket", "pipe2" };
    if (w->fd_err_at[k] && w->now_ms - w->fd_err_at[k] < 1000) {
        w->fd_err_n[k]++;
        w->fd_err_e[k] = err;
        return;
    }
    if (w->fd_err_n[k])
        log_error("%s: %s (at most one such line a second; %u more since the last one)", call[k], strerror(err),
                  (unsigned)w->fd_err_n[k]);
    else
        log_error("%s: %s (at most one such line a second)", call[k], strerror(err));
    w->fd_err_at[k] = w->now_ms ? w->now_ms : 1;
    w->fd_err_n[k] = 0;
}

/* the failures counted after the last line, once a second has passed without one more: written by the worker's
 * tick (at least once a second), so that the last count of a burst is not held until the next failure */
static void fd_err_flush(worker *w)
{
    static const char *const call[] = { "socket", "pipe2" };
    for (int k = 0; k < 2; k++)
        if (w->fd_err_n[k] && w->now_ms - w->fd_err_at[k] >= 1000) {
            log_error("%s failed %u more times since the last line (%s)", call[k], (unsigned)w->fd_err_n[k],
                      strerror(w->fd_err_e[k]));
            w->fd_err_at[k] = w->now_ms ? w->now_ms : 1;
            w->fd_err_n[k] = 0;
        }
}

/* What a lookup is for: the target the client named (explicit proxy, sni listener), the
 * upstream of the current attempt, or the rule's 'via' proxy. */

static void connect_failed(worker *w, conn *c, const char *result);
static const char *attempt(worker *w, conn *c);

/* A lookup that failed (or took too long): the target and the proxy are needed, an upstream
 * can be replaced by the next one of its list. */
static void resolve_failed(worker *w, conn *c, uint8_t what, const char *result)
{
    if (what == RF_UPSTREAM)
        connect_failed(w, c, result);
    else if (what == RF_DECIDE)
        decide_held(w, c, false, result);       /* no address: 'dst' rules do not match */
    else if (what == RF_CHECK)
        decide_checked(w, c, false, result);    /* counts as a mismatch */
    else
        fail_before_relay(w, c, result);
}

static void resolve_name(worker *w, conn *c, const char *host, uint16_t port, uint8_t what)
{
    res_job *j = calloc(1, sizeof *j);
    if (!j) {
        conn_free(w, c, "error", true, false);
        return;
    }
    j->owner = c;
    j->done = &w->resq;
    snprintf(j->host, sizeof j->host, "%s", host);
    j->port = port;
    if (what == RF_CHECK) {
        j->match = true;
        sockaddr_to16(&c->orig, j->want);
    }
    if (!resolve_submit(j)) {
        free(j);
        log_info("cannot resolve %s now: the resolver is busy", host);
        resolve_failed(w, c, what, "resolve-failed");
        return;
    }
    c->res = j;
    c->res_for = what;
    c->state = CS_RESOLVE;
    /* an upstream's lookup counts towards its attempt's connect_timeout, which the attempt sets again */
    if (ep_set(w, c, SIDE_CLIENT, 0) != 0 || !timer_set(w, c, w->now_ms + c->cfg->connect_timeout_ms))
        conn_free(w, c, "error", true, false);
}

/* The lookup of the connection's state CS_RESOLVE took too long: it ends without the connection. */
static void resolve_timeout(worker *w, conn *c)
{
    res_job *j = c->res;
    uint8_t what = c->res_for;
    log_info("cannot resolve %s within connect_timeout", j ? j->host : "-");
    if (j)
        resolve_cancel(j);
    c->res = NULL;
    resolve_failed(w, c, what, "resolve-timeout");
}

static void resolved(worker *w, conn *c, res_job *j)
{
    c->res = NULL;
    if (j->err) {
        log_info("cannot resolve %s: %s", j->host, gai_strerror(j->err));
        free(j);
        resolve_failed(w, c, c->res_for, "resolve-failed");
        return;
    }
    if (c->res_for == RF_CHECK) {               /* the destination stays the address asked for */
        bool found = j->found;
        free(j);
        decide_checked(w, c, found, NULL);
        return;
    }
    c->resolved = true;
    if (c->res_for == RF_VIA) {
        c->via_addr = unmapped(&j->addr[0]);
        free(j);
        connect_next(w, c, NULL);
        return;
    }
    free(c->px_alt);
    c->px_alt = NULL;
    c->px_nalt = 0;
    if (j->n > 1 && (c->px_alt = malloc((size_t)(j->n - 1) * sizeof *c->px_alt))) {
        for (int i = 1; i < j->n; i++)          /* stored last first: taken from the end in order */
            c->px_alt[j->n - 1 - i] = j->addr[i];
        c->px_nalt = (uint8_t)(j->n - 1);
    }
    if (c->res_for == RF_TARGET || c->res_for == RF_DECIDE) {
        c->orig = j->addr[0];
        free(j);
        if (c->res_for == RF_DECIDE)
            decide_held(w, c, true, NULL);
        else
            start_connect(w, c);
        return;
    }
    c->dst = unmapped(&j->addr[0]);
    free(j);
    c->attempts++;
    const char *res = attempt(w, c);
    if (res)
        connect_failed(w, c, res);
}

static void start_connect(worker *w, conn *c)
{
    const listener_cfg *lc = &g_cfg->listeners[c->listener];
    const rule_t *r = c->rule;
    /* the destination is a name: the one the client asked a proxy for, or the one it sent to an sni listener */
    bool named = lc->mode == LM_SNI || (FEAT_explicit && (lc->mode == LM_PROXY || lc->mode == LM_SOCKS));
    if (lc->mode == LM_SNI && !(r && r->n_upstreams) && !c->host[0]) {
        log_info("no host name in a connection on sni listener '%s': nothing to connect to", lc->name);
        conn_free(w, c, "no-destination", true, false);
        return;
    }
    if (lc->mode == LM_SNI)
        c->px_port = port_of(&lc->addr);        /* the port the client connected to */
    if (named) {
        /* a name goes to a 'via' proxy as it is (the proxy resolves it: no lookup of titer's own
         * leaks it or fails for names only the proxy knows); c->dst then stays empty */
        if (!(r && r->n_upstreams) && !c->orig.ss_family && !(FEAT_via && r && r->via_kind && c->host[0])) {
            /* continues here when the name is resolved */
            resolve_name(w, c, lc->mode == LM_SNI ? c->host : c->px_target, c->px_port, RF_TARGET);
            return;
        }
    } else if (!find_orig(c)) {
        log_warn("no original destination for connection on '%s' (is the traffic redirected?): %s",
                 lc->name, strerror(errno));
        atomic_fetch_add(&st_refused_loop, 1);
        conn_free(w, c, "no-destination", true, false);
        return;
    }
    if (!(r && r->n_upstreams)) {
        if (lc->mode == LM_REVERSE) {
            log_info("no upstream for a connection on reverse listener '%s' (host %s)", lc->name,
                     c->host[0] ? c->host : "-");
            conn_free(w, c, "no-upstream", true, false);
            return;
        }
        if (named) {
            c->dst = c->orig;
        } else if (!original_dst(c)) {          /* the socket's own view, also after a PROXY header */
            conn_free(w, c, "no-destination", true, false);
            return;
        }
        c->dst = unmapped(&c->dst);
    } else if (r->rt) {
        c->seq = atomic_fetch_add(&r->rt->lb_seq, 1);
    }
    if (FEAT_headers && ((r && r->hdr && c->proto == P_HTTP) || c->px_plain) && !hdr_setup(w, c))
        return;
    /* a CONNECT before its answer: the PROXY header goes in front of the tunnel's first bytes, once they are read */
    if (!rl_setup(c) || (FEAT_proxyproto && r && r->proxy_protocol && !c->early && !add_proxy_header(c))) {
        conn_free(w, c, "error", true, false);
        return;
    }
    if (FEAT_classifier && r && r->bind_classifier && c->host[0])
        classify_start(w, c);
    else
        connect_next(w, c, NULL);
}

/* A transparent listener that got a request meant for a proxy (CONNECT, an absolute-form URL, a
 * SOCKS5 greeting): a client set up to use titer as its proxy, pointed at the wrong listener. */
static bool asks_a_proxy(const conn *c)
{
    if (g_cfg->listeners[c->listener].mode != LM_TRANSPARENT || !c->buf)
        return false;
    const char *b = (const char *)c->buf + c->boff;
    size_t n = c->blen - c->boff;
    if (n >= 2 && b[0] == 5 && b[1] >= 1)
        return true;
    if (n >= 8 && !memcmp(b, "CONNECT ", 8))
        return true;
    const char *sp = memchr(b, ' ', n < 16 ? n : 16);
    return sp && (size_t)(b + n - sp) > 8 && (!memcmp(sp + 1, "http://", 7) || !memcmp(sp + 1, "https://", 8));
}

/* Where an attempt connects to: the rule's proxy, or the destination itself. */
static const struct sockaddr_storage *hop_of(const conn *c)
{
    const rule_t *r = c->rule;
    if (!(r && r->via_kind))
        return &c->dst;
    return r->via_proxy->is_ip ? &r->via_proxy->addr : &c->via_addr;
}

/* Starts one connection attempt to c->dst (through the rule's proxy, if any). Returns NULL
 * when it is under way, or the access-log result of its failure. */
static const char *attempt(worker *w, conn *c)
{
    char a[64];
    const struct sockaddr_storage *hop = hop_of(c);
    /* through a proxy too: a destination that is titer itself would come back through it */
    const char *own = loops_back(hop);
    const struct sockaddr_storage *self = own ? hop : NULL;
    if (!own && hop != &c->dst && c->dst.ss_family && (own = loops_back(&c->dst)))
        self = &c->dst;
    if (is_unspecified(hop) || is_unspecified(&c->dst)) {      /* through a proxy too: no destination anywhere */
        log_info("refusing a connection to %s%s%s: the unspecified address is no destination (a DNS blocklist's "
                 "answer?), connecting to it would reach this machine", c->host[0] ? c->host : "",
                 c->host[0] ? " at " : "", (sockaddr_format(is_unspecified(hop) ? hop : &c->dst, a, sizeof a), a));
        return "no-destination";
    }
    if (self) {
        sockaddr_format(self, a, sizeof a);
        bool lst = !strcmp(own, "listener");
        log_warn("refusing a connection to %s: that is titer itself, it would loop%s%s%s%s", a,
                 lst ? "" : " (its ", lst ? "" : own, lst ? "" : ", not reached through a listener)",
                 !lst ? "" : asks_a_proxy(c) ? " (the client sent a proxy request to a transparent listener: a client set up to "
                 "use titer as its proxy needs a 'listen ... proxy' or 'listen ... socks' listener)"
                 : c->resolved ? " (a name resolved to titer's own address: the DNS server in /etc/resolv.conf "
                 "probably answers with titer's address, as one that sends clients to titer does; titer's lookups "
                 "need a server that gives the real addresses)" : "");
        atomic_fetch_add(&st_refused_loop, 1);
        return "loop";
    }
#ifdef __OpenBSD__
    /* the pf anchor leaves the addresses of this machine to the rules after it (the interfaces of titer's rdomain
     * when the anchor was loaded); an address of an interface made later reaches titer: never relayed to the
     * machine's own service from the machine's address */
    enum listen_mode md = g_cfg->listeners[c->listener].mode;
    if ((md == LM_TRANSPARENT || md == LM_TPROXY) && hop == &c->dst && this_machine(&c->dst)) {
        sockaddr_format(&c->dst, a, sizeof a);
        log_warn("refusing a connection to %s: an address of this machine (one the pf anchor did not know when it "
                 "was loaded: titer system apply again, or rcctl reload titer, leaves it to pf.conf)", a);
        atomic_fetch_add(&st_refused_loop, 1);
        return "loop";
    }
#endif
    int fam = hop->ss_family;
    c->ufd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (c->ufd < 0) {
        fd_err(w, FE_SOCKET, errno);
        return "error";
    }
    int one = 1;
    setsockopt(c->ufd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
#ifdef __linux__
#ifndef IP_LOCAL_PORT_RANGE
#define IP_LOCAL_PORT_RANGE 51
#endif
    if (w->port_range)
        setsockopt(c->ufd, IPPROTO_IP, IP_LOCAL_PORT_RANGE, &w->port_range, sizeof w->port_range);
#endif
    const char *why = prepare_upstream(c, fam, hop);
    if (why) {
        c->cerr = errno;
        sockaddr_format(hop, a, sizeof a);
        log_warn("connection to %s: %s: %s", a, why, strerror(errno));
        return "connect-failed";
    }
    socklen_t dl = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    int cr = connect(c->ufd, (const struct sockaddr *)hop, dl);
#ifdef __linux__
    if (cr != 0 && errno == EADDRNOTAVAIL && w->port_range) {     /* this worker's share is used up: all ports */
        uint32_t none = 0;
        setsockopt(c->ufd, IPPROTO_IP, IP_LOCAL_PORT_RANGE, &none, sizeof none);
        cr = connect(c->ufd, (const struct sockaddr *)hop, dl);
    }
#endif
    if (cr != 0 && errno != EINPROGRESS) {
        c->cerr = errno;
        sockaddr_format(hop, a, sizeof a);
        log_info("connect to %s failed: %s", a, strerror(errno));
        return "connect-failed";
    }
    c->state = CS_CONNECT;
    if (ep_set(w, c, SIDE_CLIENT, 0) != 0 || ep_add(w, c, SIDE_UPSTREAM, EVQ_OUT) != 0 ||
        !timer_set(w, c, w->now_ms + c->cfg->connect_timeout_ms))
        return "error";
    return NULL;
}

/* The attempt in progress failed with `result`: forget it, and try the next upstream of
 * the list, if there is one; otherwise close the connection with that result. Nothing of
 * the client's data has been sent yet, so another upstream can still take it. */
static void connect_failed(worker *w, conn *c, const char *result)
{
    if (c->be) {
        /* a failure through a proxy says nothing about titer's own path to the upstream */
        bool counts = strcmp(result, "loop") && strcmp(result, "error") && !c->rule->via_kind;
        if (counts && lb_report_fail(c->be, w->now_ms)) {
            char a[64];
            sockaddr_format(&c->be->addr, a, sizeof a);
            log_warn("upstream %s is down: %s", a, result);
        }
        atomic_fetch_sub(&c->be->active, 1);
        c->be = NULL;
    }
    close_fd(w, &c->ufd, true);
    free(c->via_buf);
    c->via_buf = NULL;
    c->via_step = VS_NONE;
    if (strcmp(result, "error"))
        connect_next(w, c, result);
    else
        conn_free(w, c, result, true, false);
}

/* Choose the destination of the next attempt and start it. result: why the previous
 * attempt failed (NULL before the first). */
static void connect_next(worker *w, conn *c, const char *result)
{
    const rule_t *r = c->rule;
    if (FEAT_via && r && r->via_kind && !r->via_proxy->is_ip && !c->via_addr.ss_family) {
        resolve_name(w, c, r->via_proxy->host, r->via_proxy->port, RF_VIA);   /* continues here */
        return;
    }
    /* the name's next address: the target's for a direct rule, the upstream's when the upstream tried is a name;
     * never the target's for a rule with an upstream or a 'via' proxy, which decided no such address */
    if (c->px_nalt && !(r && r->n_upstreams ? c->upi >= 0 && !r->upstreams[c->upi].is_ip : !(r && r->via_kind))) {
        free(c->px_alt);
        c->px_alt = NULL;
        c->px_nalt = 0;
    }
    if (c->attempts && c->px_nalt) {
        c->dst = unmapped(&c->px_alt[--c->px_nalt]);
    } else if (r && r->n_upstreams) {
        backend *be[RULE_MAX_LIST] = { 0 };
        if (FEAT_balance && r->n_upstreams > 1)
            for (int i = 0; i < r->n_upstreams; i++)
                if (r->upstreams[i].is_ip)        /* with via: open connections only, see lb_choose */
                    be[i] = lb_backend(&r->upstreams[i].addr);
        uint8_t cl[16];
        sockaddr_to16(&c->peer, cl);
        int i = FEAT_balance ? lb_choose(r, be, c->tried, cl, c->seq, w->now_ms) : (c->tried & 1 ? -1 : 0);
        if (i < 0) {
            fail_before_relay(w, c, result ? result : "connect-failed");
            return;
        }
        c->tried |= 1u << i;
        c->upi = (int8_t)i;
        c->be = be[i];
        if (c->be)
            atomic_fetch_add(&c->be->active, 1);
        if (!r->upstreams[i].is_ip) {
            memset(&c->dst, 0, sizeof c->dst);
            if (!(FEAT_via && r->via_kind)) {   /* with a proxy, the proxy resolves it */
                resolve_name(w, c, r->upstreams[i].host, r->upstreams[i].port, RF_UPSTREAM);
                return;
            }
        } else {
            c->dst = unmapped(&r->upstreams[i].addr);
        }
    } else if (c->attempts) {
        fail_before_relay(w, c, result);
        return;
    }
    c->attempts++;
    const char *res = attempt(w, c);
    if (res)
        connect_failed(w, c, res);
}

/* ---- via: SOCKS5 and HTTP CONNECT -------------------------------------- */
static void begin_relay(worker *w, conn *c);

static const char *socks5_reason(int code)
{
    static const char *const t[] = { "malformed reply", "general failure", "not allowed by the proxy's rules",
        "network unreachable", "host unreachable", "connection refused", "TTL expired", "command not supported",
        "address type not supported" };
    return code >= 0 && code <= 8 ? t[code] : "unknown error";
}

/* Where the proxy is asked to connect: the client's host name when titer would connect
 * to the original destination (the proxy resolves it), else the upstream's address. */
static chain_target via_target(const conn *c)
{
    chain_target t = { .host = !c->rule->n_upstreams && c->host[0] ? c->host : NULL, .ip = &c->dst,
                       .port = c->dst.ss_family ? port_of(&c->dst) : c->px_port };   /* empty: a name not resolved */
    if (c->upi >= 0 && !c->rule->upstreams[c->upi].is_ip) {        /* an upstream's name: the proxy resolves it */
        t.host = c->rule->upstreams[c->upi].host;
        t.port = c->rule->upstreams[c->upi].port;
    }
    return t;
}

static void via_fail(worker *w, conn *c, const char *why)
{
    char a[64], d[64];
    chain_target t = via_target(c);
    sockaddr_format(hop_of(c), a, sizeof a);
    sockaddr_format(&c->dst, d, sizeof d);
    if (t.host)
        log_info("proxy %s, connection to %s port %u: %s", a, t.host, t.port, why);
    else
        log_info("proxy %s, connection to %s: %s", a, d, why);
    connect_failed(w, c, "via-failed");
}

static bool via_send(conn *c, const uint8_t *req, size_t n)
{
    return n && send(c->ufd, req, n, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t)n;   /* a fresh socket takes it */
}

static void via_start(worker *w, conn *c)
{
    uint8_t req[CHAIN_REQ_MAX];
    bool socks = c->rule->via_kind == VIA_SOCKS5;
    chain_target t = via_target(c);
    size_t n = socks ? chain_socks5_greeting(req) : chain_http_request(&t, c->via_in, self_name(), req, sizeof req);
    c->via_buf = malloc(socks ? 4 + 1 + 255 + 2 : CHAIN_HTTP_HEAD);
    c->via_len = 0;
    c->via_step = socks ? VS_SOCKS_METHOD : VS_HTTP_REPLY;
    c->via_loop = false;
    if (!c->via_buf) {
        connect_failed(w, c, "error");
        return;
    }
    if (!via_send(c, req, n)) {
        via_fail(w, c, "cannot send the request");
        return;
    }
    c->state = CS_VIA;
    if (ep_set(w, c, SIDE_UPSTREAM, EVQ_IN) != 0 || !timer_set(w, c, w->now_ms + c->cfg->connect_timeout_ms))
        connect_failed(w, c, "error");
}

/* Reads the proxy's replies, never past their end: what follows belongs to the client. */
static void via_read(worker *w, conn *c)
{
    for (;;) {
        size_t want;
        if (c->via_step == VS_SOCKS_METHOD) {
            want = 2;
        } else if (c->via_step == VS_SOCKS_REPLY) {
            int l = chain_socks5_reply_len(c->via_buf, c->via_len);
            if (l < 0) {
                via_fail(w, c, socks5_reason(0));
                return;
            }
            want = l ? (size_t)l : 5;
        } else {
            want = CHAIN_HTTP_HEAD;
        }
        if (c->via_len < want) {
            int flags = MSG_DONTWAIT | (c->via_step == VS_HTTP_REPLY ? MSG_PEEK : 0);
            ssize_t n = recv(c->ufd, c->via_buf + c->via_len, want - c->via_len, flags);
            if (n < 0 && errno == EAGAIN)
                return;
            if (n <= 0) {
                via_fail(w, c, n == 0 ? "the proxy closed the connection" : strerror(errno));
                return;
            }
            if (c->via_step == VS_HTTP_REPLY) {
                /* the head may end inside what was peeked: take only up to its end */
                size_t from = c->via_len > 3 ? c->via_len - 3 : 0;
                size_t e = chain_http_head_end(c->via_buf + from, c->via_len + (size_t)n - from);
                size_t take = e ? from + e - c->via_len : (size_t)n;
                if (recv(c->ufd, c->via_buf + c->via_len, take, MSG_DONTWAIT) != (ssize_t)take) {
                    via_fail(w, c, "read error");
                    return;
                }
                c->via_len += (uint16_t)take;
                if (!e) {
                    if (c->via_len == CHAIN_HTTP_HEAD) {
                        via_fail(w, c, "reply head too long");
                        return;
                    }
                    continue;
                }
                int status;
                if (chain_http_reply(c->via_buf, c->via_len, &status) != CHAIN_OK) {
                    char why[48];
                    snprintf(why, sizeof why, status ? "status %d" : "malformed reply", status);
                    c->via_loop = status == 508;
                    via_fail(w, c, why);
                    return;
                }
                begin_relay(w, c);
                return;
            }
            c->via_len += (uint16_t)n;
            continue;
        }
        if (c->via_step == VS_SOCKS_METHOD) {
            if (chain_socks5_method(c->via_buf, c->via_len) != CHAIN_OK) {
                via_fail(w, c, "no acceptable authentication method");
                return;
            }
            uint8_t req[CHAIN_REQ_MAX];
            chain_target t = via_target(c);
            if (!via_send(c, req, chain_socks5_request(&t, req, sizeof req))) {
                via_fail(w, c, "cannot send the request");
                return;
            }
            c->via_step = VS_SOCKS_REPLY;
            c->via_len = 0;
            continue;
        }
        /* a complete SOCKS5 reply */
        int code;
        if (chain_socks5_reply(c->via_buf, c->via_len, &code) != CHAIN_OK) {
            via_fail(w, c, socks5_reason(code));
            return;
        }
        begin_relay(w, c);
        return;
    }
}

/* ---- the router's own hosts (src/inthost.h): answered before any rule, never relayed -------------------------- */
static char *kind_answer(const conn *c, int kind, const char *status, const char *rule_in, const char *result,
                         const char *detail, const char *extra_in, const uint8_t *b, size_t len, size_t *n);
static void consume(conn *c, size_t n);
static atomic_uint_fast64_t st_ipages[PG_N][2], st_ipage_fail[DPF_N];

static void name_alert(worker *w, conn *c)
{
    static const uint8_t alert[] = { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 112 };     /* fatal unrecognized_name */
    answer_close(w, c, alert, sizeof alert, "internal-page");
}

/* The pages host k is served over TLS to c: a host of pages_host alone, where titer can make a certificate for it
 * (else plain HTTP only). */
static bool internal_https(const conn *c, unsigned k)
{
    (void)c, (void)k;
    return false;
}

/* The answer of the internal host k to the request head req[0..len) (the host was checked), malloc'd, its length in
 * *n, the access-log result in *res; NULL: out of memory. */
static char *internal_bytes(const conn *c, unsigned k, const uint8_t *req, size_t len, bool tls, size_t *n,
                            const char **res)
{
    sbuf out;
    sbuf_init(&out, 1u << 20);
    *res = "internal-page";
    int pg = PG_NOTFOUND;
    bool pages = FEAT_pages && (k & IH_PAGES);
    if (pages) {
        char client[CLIENTADDR_LEN], when[32];
        clientaddr_text(&c->peer, false, client, sizeof client);
        struct tm tm;
        time_t now = time(NULL);
        if (!gmtime_r(&now, &tm) || !strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm))
            when[0] = '\0';
        pages_ctx x = { .deny = live_deny_page(c->cfg), .auth = live_auth_page(c->cfg), .client = client, .time = when,
                        .tls = tls };
        pg = pages_answer(&x, req, len, &out);
    }
    if (!out.len && !out.failed)
        pages_head(&out, "404 Not Found", "text/plain; charset=utf-8", 0, NULL, NULL);
    if (out.failed) {
        sbuf_free(&out);
        return NULL;
    }
    atomic_fetch_add(&st_ipages[pg][tls], 1);
    log_debug("%s: %s %s", c->host, tls ? "https" : "http", PAGES_NAME[pg]);
    *n = out.len;
    return out.p;
}

/* A ClientHello for an internal host (k), or any ClientHello inside a tunnel to one: a TLS session of titer's own for
 * the pages host where internal_https allows it (dpage_begin), else the fatal alert unrecognized_name (112): the
 * browser that tried HTTPS first takes plain HTTP. */
static void internal_tls(worker *w, conn *c, unsigned k, const tls_hello *th)
{
    (void)k;                                    /* the free titer has no session of its own for it */
    if (th && th->sni_valid)
        snprintf(c->host, sizeof c->host, "%s", th->sni);
    atomic_fetch_add(&st_ipage_fail[DPF_UNABLE], 1);
    name_alert(w, c);
}

static const char MISDIRECTED[] = "HTTP/1.1 421 Misdirected Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
                                  "Content-Length: 20\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n"
                                  "Connection: close\r\n\r\nMisdirected Request\n";

/* A plain HTTP request for an internal host (k), or any request inside a tunnel to one: the host's answer; a request
 * in a tunnel that names another host, or none, gets 421 (nothing in such a tunnel is ever relayed). */
static void internal_http(worker *w, conn *c, unsigned k)
{
    if (intunnel(c) && k != intunnel(c)) {
        atomic_fetch_add(&st_ipages[PG_MISDIRECTED][0], 1);
        answer_close(w, c, MISDIRECTED, sizeof MISDIRECTED - 1, "internal-page");
        return;
    }
    if (k & IH_PAGES)
        snprintf(c->host, sizeof c->host, "%s", c->cfg->pages_host);
    size_t n;
    const char *res;
    char *a = internal_bytes(c, k, c->buf, c->blen, false, &n, &res);
    if (!a) {
        conn_free(w, c, "error", false, false);
        return;
    }
    answer_owned(w, c, (uint8_t *)a, n, res);
}

/* A CONNECT or SOCKS request (early: EK_*) whose target is an internal host, head: the bytes of its request in
 * c->buf. Port 80 (and 443 where internal_https allows it) is answered with success and the tunnel is terminal
 * (internal_http, internal_tls); port 443 otherwise and every other port are refused before any success (502 with
 * Proxy-Status and 403, SOCKS reply 2), so that a browser trying HTTPS first falls back to plain HTTP at once. True
 * when it was such a request (answered). */
static bool internal_connect(worker *w, conn *c, size_t head, int early)
{
    unsigned k = c->px_named ? inthost_kind(c->cfg, c->px_target) : 0;
    if (!k)
        return false;
    snprintf(c->host, sizeof c->host, "%s", c->px_target);
    c->early = (uint8_t)early;
    if (c->px_port == 80 || (c->px_port == 443 && internal_https(c, k))) {
        consume(c, head);
        c->in_pages = (k & IH_PAGES) != 0;
        early_open(w, c);
        return true;
    }
    atomic_fetch_add(&st_ipage_fail[DPF_UNABLE], 1);
    if (early == EK_HTTP || !FEAT_socks) {
        bool tls = c->px_port == 443;
        size_t n;
        char *a = kind_answer(c, tls ? DP_ERROR : DP_DENY, tls ? "502 Bad Gateway" : "403 Forbidden", NULL,
                              "internal-page", tls ? "This name is the router's own and is served over plain HTTP."
                              : "This name is the router's own and is served on port 80 only.",
                              tls ? "Proxy-Status: titer; error=destination_unavailable\r\n" : "", c->buf, head, &n);
        c->early = EK_NONE;
        if (!a) {
            conn_free(w, c, "internal-page", true, false);
            return true;
        }
        answer_owned(w, c, (uint8_t *)a, n, "internal-page");
        return true;
    }
    uint8_t m[10];
    size_t n = 10;
    if (early == EK_SOCKS4) {
        sk4_reply(m, SK4_REJECTED);
        n = 8;
    } else {
        sk_reply(m, 2);                         /* connection not allowed by ruleset */
    }
    c->early = EK_NONE;
    answer_close(w, c, m, n, "internal-page");
    return true;
}

/* A TLS connection relayed as it is was decided by its first ClientHello, and the server may read a second one (after
 * a HelloRetryRequest, RFC 8446 4.1.4): both directions are looked at before they are sent on until the server's
 * ServerHello, and a hello that asks for something else ends the connection (pump). What was read behind the first
 * hello counts too. False: the connection is gone. */
static void again_refused(const conn *c)
{
    log_info("refusing a TLS connection for %s: a later ClientHello differs from the first or cannot be read",
             c->host[0] ? c->host : "-");
}

static bool again_begin(worker *w, conn *c)
{
    if (c->proto != P_TLS || !c->hello_tls || !c->buf)
        return true;
    if (!(c->again = calloc(1, sizeof *c->again))) {
        log_error("relay: out of memory");
        conn_free(w, c, "error", true, true);
        return false;
    }
    if (tls_again_feed(c->again, TLS_AGAIN_CLIENT, c->buf + c->up_overhead, c->blen - c->up_overhead) == TLS_AGAIN_GO)
        return true;
    again_refused(c);
    conn_free(w, c, "bad-hello", true, true);
    return false;
}

static void begin_relay(worker *w, conn *c)
{
    free(c->via_buf);
    c->via_buf = NULL;
    c->via_step = VS_NONE;
    if (c->early) {
        /* a CONNECT: its upstream is connected, so it gets success now; the upstream waits (EVQ_ET: its end
         * is not reported again and again) while the tunnel's first bytes are read and decided again */
        c->preconn = true;
        if (ep_set(w, c, SIDE_UPSTREAM, EVQ_ET) != 0) {
            conn_free(w, c, "error", true, true);
            return;
        }
        early_open(w, c);
        return;
    }
    if (hold_get(w, &c->h_cu) != 0 || hold_get(w, &c->h_uc) != 0) {
        fd_err(w, FE_PIPE, errno);
        conn_free(w, c, "error", true, true);
        return;
    }
    if (!again_begin(w, c))
        return;
    c->state = CS_RELAY;
    c->last_ms = w->now_ms;
    /* a connection without its timer would never time out, nor be found by titerctl or a drain */
    if (!timer_set(w, c, w->now_ms + c->cfg->idle_timeout_ms)) {
        conn_free(w, c, "error", true, true);
        return;
    }
    relay(w, c);
}

static void connected(worker *w, conn *c)
{
    int err = 0;
    socklen_t l = sizeof err;
    if (getsockopt(c->ufd, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err) {
        char a[64];
        c->cerr = err ? err : errno;
        sockaddr_format(hop_of(c), a, sizeof a);
        log_info("connect to %s failed: %s", a, strerror(err ? err : errno));
        connect_failed(w, c, "connect-failed");
        return;
    }
    config_keepalive(c->ufd, hop_of(c)->ss_family, c->cfg);
    if (c->be && !c->rule->via_kind && lb_report_ok(c->be, false)) {
        char a[64];
        sockaddr_format(&c->be->addr, a, sizeof a);
        log_info("upstream %s is up", a);
    }
    if (FEAT_via && c->rule && c->rule->via_kind)
        via_start(w, c);
    else
        begin_relay(w, c);
}

/* ---- relaying ----------------------------------------------------------- */
/* A rate limit on one direction: how much pump() may read now. */
typedef struct {
    atomic_uint_fast64_t *tat;    /* NULL: no limit */
    uint64_t rate, now_us;
    bool     blocked;             /* out: reading stopped because of the limit */
    tls_again **again;            /* the connection's (conn.again), and the direction in it: pump only */
    int      dir;
    bool    *ready;               /* the source's (conn.ready) */
} rl_gate;

/* Move data src -> pipe -> dst. Returns -1 on a fatal error. */
/* pump's failures: on which side the failed call was (errno tells why) */
#define PUMP_SRC (-1)
#define PUMP_DST (-2)
#define PUMP_HELLO (-5)                 /* the client's bytes hold a ClientHello that must not go on (conn.again) */

/* whether conn.again looks at the bytes of this direction (a server that does not answer in TLS: no longer at its) */
static bool again_looks(const rl_gate *g)
{
    return *g->again && !(g->dir == TLS_AGAIN_SERVER && (*g->again)->lost);
}

/* the bytes of a direction about to be sent on, while conn.again looks at them; false: they must not be */
static bool again_look(rl_gate *g, const uint8_t *p, size_t n)
{
    int rc = tls_again_feed(*g->again, g->dir, p, n);
    if (rc == TLS_AGAIN_DONE) {
        tls_again_free(*g->again);
        *g->again = NULL;
    }
    return rc != TLS_AGAIN_BAD;
}

/* The access-log result of a failed relay call on the client's or the upstream's side: a reset,
 * or a write to a side that is gone (EPIPE), is that side's reset; anything else is logged. */
static const char *side_failed(bool client)
{
    if (errno == ECONNRESET || errno == EPIPE)
        return client ? "client-reset" : "upstream-reset";
    if (errno == ETIMEDOUT)                     /* keepalive probes or a send unanswered: the peer is gone */
        return client ? "client-gone" : "upstream-gone";
    log_info("relay: %s side: %s", client ? "client" : "upstream", strerror(errno));
    return "error";
}

#ifdef RELAY_PIPE
/* Bytes of src into the empty pipe: spliced, or read here where splice(2) says there are none and recv(2) knows better.
 * splice stops for good at a byte of TCP urgent data (EAGAIN, or 0 as at the end of stream once that has arrived),
 * while epoll reports the socket readable for the bytes behind it. recv steps over the urgent byte, which is not
 * relayed (as where a buffer takes the pipe's place). It is asked at an end of stream, and when nothing was spliced
 * although the socket was reported readable (*ready); not on every EAGAIN, the usual end of a pass. As splice: the
 * count, 0 at the end of stream, -1 with errno. */
static ssize_t fill(int src, int pipe_w, size_t want, bool *ready)
{
    ssize_t n = splice(src, NULL, pipe_w, NULL, want, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
    bool ask = n == 0 || (n < 0 && errno == EAGAIN && *ready);
    *ready = false;
    if (!ask)
        return n;
    uint8_t b[4096];                            /* PIPE_BUF: an empty pipe takes it whole */
    n = recv(src, b, want < sizeof b ? want : sizeof b, MSG_DONTWAIT);
    return n > 0 ? write(pipe_w, b, (size_t)n) : n;
}

static int pump(worker *w, int src, rhold *h, uint32_t *pend, int dst, bool *eof, uint64_t *count, bool *moved,
                rl_gate *g)
{
    (void)w;
    int *pfd = h->fd;
    for (;;) {
        if (*pend) {
            ssize_t n = splice(pfd[0], NULL, dst, NULL, *pend, SPLICE_F_MOVE | SPLICE_F_NONBLOCK);
            if (n < 0)
                return errno == EAGAIN ? 0 : PUMP_DST;
            *pend -= (uint32_t)n;
            *count += (uint64_t)n;
            *moved = true;
            if (*pend)
                return 0;                       /* dst is full */
        }
        if (*eof)
            return 0;
        size_t want = PIPE_CHUNK;
        if (FEAT_ratelimit && g->tat) {
            uint64_t a = rl_allowed(g->tat, g->rate, g->now_us);
            if (a < rl_chunk(g->rate)) {
                g->blocked = true;              /* wait until a chunk's worth is allowed */
                return 0;
            }
            if (a < want)
                want = (size_t)a;
        }
        if (again_looks(g)) {                   /* looked at while they still wait in the socket */
            uint32_t *ahead = &(*g->again)->ahead[g->dir];
            if (!*ahead) {
                uint8_t b[4096];
                ssize_t k = recv(src, b, want < sizeof b ? want : sizeof b, MSG_PEEK | MSG_DONTWAIT);
                if (k == 0) {
                    *eof = true;
                    return 0;
                }
                if (k < 0)
                    return errno == EAGAIN ? 0 : PUMP_SRC;
                if (!again_look(g, b, (size_t)k))
                    return PUMP_HELLO;
                if (again_looks(g))
                    *ahead = (uint32_t)k;
            }
            if (again_looks(g) && *ahead < want)
                want = *ahead;                  /* no more than was looked at */
        }
        ssize_t n = fill(src, pfd[1], want, g->ready);
        if (n == 0) {
            *eof = true;
            return 0;
        }
        if (n < 0)
            return errno == EAGAIN ? 0 : PUMP_SRC;
        if (again_looks(g))
            (*g->again)->ahead[g->dir] -= (uint32_t)n;
        if (FEAT_ratelimit && g->tat)
            rl_consume(g->tat, g->rate, (uint64_t)n, g->now_us);
        *pend += (uint32_t)n;
        *moved = true;
    }
}
#else
#ifdef RELAY_SPLICE
/* The splice of a direction has ended (its source became readable): its last bytes counted. A
 * socket error of either side ends the relay; else the direction goes on through the buffer, whose
 * first read sees the end of stream that ended the splice. OpenBSD puts the error that ended a splice on its
 * other socket as well (somove(9)), so an error on both says nothing of which side failed: the side whose
 * connection is gone (getpeername(2): ENOTCONN, a reset received) is the one; a server's reset while the
 * client's bytes were spliced towards it showed as the client's before. */
static bool gone(int fd)
{
    struct sockaddr_storage ss;
    socklen_t l = sizeof ss;
    return getpeername(fd, (struct sockaddr *)&ss, &l) != 0 && errno == ENOTCONN;
}

static int splice_ended(int src, rhold *h, int dst, uint64_t *count, bool *moved)
{
    if (splice_count(src, h, count))
        *moved = true;
    free(h->b);
    h->b = NULL;
    int es = 0, ed = 0;
    socklen_t l = sizeof es;
    if (getsockopt(src, SOL_SOCKET, SO_ERROR, &es, &l) != 0)
        es = 0;
    l = sizeof ed;
    if (getsockopt(dst, SOL_SOCKET, SO_ERROR, &ed, &l) != 0)
        ed = 0;
    if (es && ed && gone(dst) && !gone(src)) {
        errno = ed;
        return PUMP_DST;
    }
    if (es) {
        errno = es;
        return PUMP_SRC;
    }
    if (ed) {
        errno = ed;
        return PUMP_DST;
    }
    return 0;
}
#endif

static int pump(worker *w, int src, rhold *h, uint32_t *pend, int dst, bool *eof, uint64_t *count, bool *moved,
                rl_gate *g)
{
#ifdef RELAY_SPLICE
    /* a splice that has just ended is not made again in this call: its source is read through the buffer,
     * so that the end of stream that ended it is seen (spliced again, it would end at once and the
     * connection would stay open until idle_timeout) */
    bool ended = false;
    if (h->b && h->b->spliced) {
        /* pump runs on any event of the connection: the splice has ended only once its source is
         * readable (setsockopt(2)) */
        struct pollfd pf = { .fd = src, .events = POLLIN };
        if (poll(&pf, 1, 0) <= 0)
            return 0;
#ifdef __FreeBSD__
        /* FreeBSD's poll(2) reports the source readable as soon as its peer's end of stream has arrived, while the
         * splice still moves the bytes received before it (the splice ends by itself only once they are all
         * moved); a read then would take bytes between those the kernel is still moving and reorder the stream
         *. The splice is ended here: setsockopt returns once the kernel's transfer in progress is
         * done (ENOTCONN: it had ended already), and the source's byte count stays readable after it. */
        struct splice un = { .sp_fd = -1 };
        (void)setsockopt(src, SOL_SOCKET, SO_SPLICE, &un, sizeof un);
#endif
        int rc = splice_ended(src, h, dst, count, moved);
        if (rc)
            return rc;
        ended = true;
    }
#endif
    for (;;) {
        if (*pend) {
            ssize_t n = send(dst, h->b->d + h->b->off, *pend, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0)
                return errno == EAGAIN ? 0 : PUMP_DST;
            *pend -= (uint32_t)n;
            h->b->off += (uint32_t)n;
            *count += (uint64_t)n;
            *moved = true;
            if (*pend)
                return 0;                       /* dst is full */
            hold_put(w, h, 0);
        }
        if (*eof)
            return 0;
        size_t want = PIPE_CHUNK;
        if (FEAT_ratelimit && g->tat) {
            uint64_t a = rl_allowed(g->tat, g->rate, g->now_us);
            if (a < rl_chunk(g->rate)) {
                g->blocked = true;              /* wait until a chunk's worth is allowed */
                return 0;
            }
            if (a < want)
                want = (size_t)a;
        }
#ifdef RELAY_SPLICE
        else if (!h->b && !ended && !again_looks(g)) {
            /* no limit: the kernel moves the bytes from now on, with what the source holds already; its
             * source is readable again only when the splice ends (the end of stream, an error) */
            struct splice sp = { .sp_fd = dst };
            if (!(h->b = calloc(1, sizeof *h->b))) {
                errno = ENOMEM;
                return PUMP_SRC;
            }
            h->b->spliced = true;
            if (setsockopt(src, SOL_SOCKET, SO_SPLICE, &sp, sizeof sp) == 0)
                return 0;
            free(h->b);
            h->b = NULL;
            if (errno != EPROTONOSUPPORT && errno != EOPNOTSUPP && errno != EINVAL && errno != ENOTCONN)
                return PUMP_SRC;
            /* a pair of sockets that cannot be spliced: through the buffer. ENOTCONN: a side no longer connected,
             * such as a source whose peer closed after titer ended its sending side, while its receive buffer
             * still holds bytes (FreeBSD refuses that splice): the reads below give those bytes,
             * the end of stream or the error, and a write to a side that is gone fails as that side's */
        }
#endif
        uint8_t *buf = hold_buf(w, h);
        if (!buf) {
            errno = ENOMEM;
            return PUMP_SRC;
        }
        ssize_t n = recv(src, buf, want, MSG_DONTWAIT);
        if (n <= 0) {
            hold_put(w, h, 0);
            if (n == 0) {
                *eof = true;
                return 0;
            }
            return errno == EAGAIN ? 0 : PUMP_SRC;
        }
        if (again_looks(g) && !again_look(g, buf, (size_t)n)) {
            hold_put(w, h, 0);
            return PUMP_HELLO;
        }
        if (FEAT_ratelimit && g->tat)
            rl_consume(g->tat, g->rate, (uint64_t)n, g->now_us);
        *pend += (uint32_t)n;
        *moved = true;
    }
}
#endif

/* c->buf (the hello, or a piece of a request body) to the upstream. These helpers of relay()
 * may close the connection: the caller looks at c->dead. */
static void send_buf(worker *w, conn *c, bool *moved)
{
    while (c->buf && c->boff < c->blen) {
        ssize_t n = send(c->ufd, c->buf + c->boff, c->blen - c->boff, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN)
                break;
            conn_free(w, c, side_failed(false), true, true);
            return;
        }
        c->boff += (uint32_t)n;
        if (c->up_overhead) {                   /* PROXY header bytes are not counted as client data */
            uint32_t k = (uint32_t)n < c->up_overhead ? (uint32_t)n : c->up_overhead;
            c->up_overhead -= k;
            n -= k;
        }
        c->up += (uint64_t)n;
        *moved = true;
    }
    if (c->buf && c->boff == c->blen) {
        free(c->buf);
        c->buf = NULL;
    }
}

#define HDR_CHUNK 16384

/* 'header': the request body read into c->buf and passed on, up to its end; what comes after
 * it (a pipelined request) is read and dropped. */
static void hdr_up(worker *w, conn *c, bool *moved, rl_gate *g)
{
    while (!c->buf && !c->eof_c) {
        size_t want = HDR_CHUNK;
        if (FEAT_ratelimit && g->tat) {
            uint64_t a = rl_allowed(g->tat, g->rate, g->now_us);
            if (a < rl_chunk(g->rate)) {
                g->blocked = true;
                return;
            }
            if (a < want)
                want = (size_t)a;
        }
        uint8_t *b = malloc(want);
        if (!b) {
            conn_free(w, c, "error", true, true);
            return;
        }
        ssize_t n = recv(c->cfd, b, want, MSG_DONTWAIT);
        if (n <= 0) {
            free(b);
            if (n == 0)
                c->eof_c = true;
            else if (errno != EAGAIN)
                conn_free(w, c, side_failed(true), true, true);
            return;
        }
        if (FEAT_ratelimit && g->tat)
            rl_consume(g->tat, g->rate, (uint64_t)n, g->now_us);
        *moved = true;
        ssize_t k = hdr_body_feed(&c->hb, b, (size_t)n);
        if (k < 0) {
            free(b);
            log_info("malformed chunked request body");
            conn_free(w, c, "bad-request", true, true);
            return;
        }
        if (k < n)
            log_debug("dropping %zd bytes after the request: one request per connection", n - k);
        if (!k) {
            free(b);
            continue;
        }
        c->buf = b;
        c->blen = (uint32_t)k;
        c->boff = 0;
        send_buf(w, c, moved);
        if (c->dead)
            return;
    }
}

/* 'header': response heads read, rewritten and sent until the final one (interim 1xx heads
 * come first); its body's first bytes go with it, the rest is spliced. */
/* Whether rh holds the end of a head (a blank line), or is full so that the parser refuses it: a head is
 * parsed once, not again for every read of a server that sends it a byte at a time. Only the bytes read since
 * the last look are searched (three before them, for an end split across reads). */
static bool rh_head_complete(conn *c)
{
    if (c->rhlen >= PX_RESP_MAX(c))
        return true;
    size_t from = c->rhscan > 3 ? c->rhscan - 3 : 0;
    if (from < c->rhlen && (memmem(c->rh + from, c->rhlen - from, "\r\n\r\n", 4) ||
                            memmem(c->rh + from, c->rhlen - from, "\n\n", 2)))
        return true;
    c->rhscan = c->rhlen;
    return false;
}

static void hdr_down(worker *w, conn *c, bool *moved, rl_gate *g)
{
    for (;;) {
        while (c->ro && c->rooff < c->rolen) {
            ssize_t n = send(c->cfd, c->ro + c->rooff, c->rolen - c->rooff, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (n < 0) {
                if (errno != EAGAIN)
                    conn_free(w, c, side_failed(true), true, true);
                return;
            }
            c->rooff += (uint32_t)n;
            c->down += (uint64_t)n;
            *moved = true;
        }
        free(c->ro);
        c->ro = NULL;
        if (c->rh_done && c->rframed && !c->resp_done) {
            /* one request per connection: the response's body up to its end, then the connection ends
             * (a client that keeps it open in spite of Connection: close waits for nothing) */
            free(c->rh);
            c->rh = NULL;
            size_t want = HDR_CHUNK;
            if (FEAT_ratelimit && g->tat) {
                uint64_t a = rl_allowed(g->tat, g->rate, g->now_us);
                if (a < rl_chunk(g->rate)) {
                    g->blocked = true;
                    return;
                }
                if (a < want)
                    want = (size_t)a;
            }
            uint8_t *b = malloc(want);
            if (!b) {
                conn_free(w, c, "error", true, true);
                return;
            }
            ssize_t n = recv(c->ufd, b, want, MSG_DONTWAIT);
            if (n <= 0) {
                free(b);
                if (n == 0) {
                    c->eof_u = true;            /* closed before the end it announced */
                    c->rframed = false;
                } else if (errno != EAGAIN) {
                    conn_free(w, c, side_failed(false), true, true);
                }
                return;
            }
            if (FEAT_ratelimit && g->tat)
                rl_consume(g->tat, g->rate, (uint64_t)n, g->now_us);
            *moved = true;
            ssize_t k = hdr_body_feed(&c->rb, b, (size_t)n);
            if (k < 0) {
                free(b);
                log_info("malformed chunked response body");
                conn_free(w, c, "bad-response", true, true);
                return;
            }
            if (k < n)
                log_debug("dropping %zd bytes after the response: one request per connection", n - k);
            c->resp_done = c->rb.done;
            c->ro = b;
            c->rolen = (uint32_t)k;
            c->rooff = 0;
            continue;
        }
        if (c->rh_done) {
            free(c->rh);
            c->rh = NULL;
            return;
        }
        int rc = HDR_MORE;
        size_t used = 0, ol = 0;
        uint8_t kind = HR_INTERIM;
        if (c->rhlen && rh_head_complete(c)) {
            if (!(c->ro = malloc(c->rhlen + HDR_GROW))) {
                conn_free(w, c, "error", true, true);
                return;
            }
            rc = hdr_response(c->rh, c->rhlen, PX_RESP_MAX(c), c->hp, c->upg, c->ro, c->rhlen + HDR_GROW, &used,
                              &ol, &kind);
            if (rc == HDR_MORE)                 /* a blank line the parser does not end a head at: not again */
                c->rhscan = c->rhlen;
        }
        if (rc == HDR_OK) {
            /* the response's end, where one request per connection lets it end the connection */
            if (kind == HR_FINAL)
                c->rframed = hdr_response_body(c->rh, used, c->head_req, &c->rb);
            c->rhlen -= (uint32_t)used;
            memmove(c->rh, c->rh + used, c->rhlen);
            c->rhscan = 0;
            c->rolen = (uint32_t)ol;
            c->rooff = 0;
            if (kind != HR_INTERIM) {           /* the body's first bytes after the head: ol + rhlen fits */
                size_t keep = c->rhlen;
                if (c->rframed) {
                    ssize_t k = hdr_body_feed(&c->rb, c->rh, c->rhlen);
                    if (k < 0) {
                        log_info("malformed chunked response body");
                        conn_free(w, c, "bad-response", true, true);
                        return;
                    }
                    keep = (size_t)k;
                    c->resp_done = c->rb.done;
                }
                memcpy(c->ro + ol, c->rh, keep);
                c->rolen += (uint32_t)keep;
                c->rhlen = 0;
                c->rh_done = true;
                c->switched = kind == HR_SWITCHED;
                if (!c->switched && c->hold) {
                    log_debug("dropping %u bytes after the request: not upgraded", c->hold_len);
                    free(c->hold);
                    c->hold = NULL;
                }
            }
            continue;
        }
        free(c->ro);
        c->ro = NULL;
        if (rc != HDR_MORE) {
            log_info("the upstream's answer is not a valid HTTP response head");
            conn_free(w, c, "bad-response", true, true);
            return;
        }
        if (!c->rh) {
            if (!(c->rh = malloc(c->cfg->hello_max))) {
                conn_free(w, c, "error", true, true);
                return;
            }
            c->rhcap = c->cfg->hello_max;
        }
        if (c->rhlen == c->rhcap) {             /* a head longer than the buffer: grown, up to PX_RESP_HEAD_MAX */
            uint32_t cap = c->rhcap * 2 < PX_RESP_HEAD_MAX ? c->rhcap * 2 : PX_RESP_HEAD_MAX;
            uint8_t *nb = cap > c->rhcap ? realloc(c->rh, cap) : NULL;
            if (!nb) {
                conn_free(w, c, "error", true, true);
                return;
            }
            c->rh = nb;
            c->rhcap = cap;
        }
        ssize_t n = recv(c->ufd, c->rh + c->rhlen, c->rhcap - c->rhlen, MSG_DONTWAIT);
        if (n == 0) {
            c->eof_u = true;
            c->rh_done = true;
            if (c->hold) {                      /* closed without answering the upgrade request */
                log_debug("dropping %u bytes after the request: no answer", c->hold_len);
                free(c->hold);
                c->hold = NULL;
            }
            if (c->rhlen)                       /* closed within a head */
                conn_free(w, c, "bad-response", true, true);
            return;
        }
        if (n < 0) {
            if (errno != EAGAIN)
                conn_free(w, c, side_failed(false), true, true);
            return;
        }
        c->rhlen += (uint32_t)n;
        *moved = true;
    }
}

static void relay_once(worker *w, conn *c);

/* the relay of a connection's ready sides, its bytes counted in the totals at once */
static void relay(worker *w, conn *c)
{
    relay_once(w, c);
    if (c->dead)
        return;                                 /* (a connection that ended was counted by conn_free) */
    bytes_flush(w, c);
    /* bytes sent now may wait in a kernel queue for a peer that is gone: keepalive checks it (ka_check) */
    if (c->state == CS_RELAY && c->cfg->keepalive_cnt && !c->ka_s && c->last_ms == w->now_ms) {
        c->ka_s = ka_sec(w->now_ms);
        c->ka_bits = 0;
        if (!timer_set(w, c, relay_deadline(c)))
            conn_free(w, c, "error", true, true);
    }
}

/* keepalive with data waiting (kernel's send queue not empty) on a side (TCP_INFO of its socket): the TCP
 * keepalive probes are not sent then, and the kernel's retransmissions or window probes go on for many minutes.
 * The side is gone when nothing was acknowledged for the keepalive's total (IDLE + COUNT * INTERVAL) while data
 * is in flight unacknowledged or a window probe is unanswered, at two checks one INTERVAL apart with no
 * acknowledgement in between. A receiver that keeps its window closed (a client that stopped reading) but
 * answers the window probes is alive: its probe count goes back to 0 at each answer, and only idle_timeout ends
 * it. TCP_USER_TIMEOUT is not used for this: since Linux 5.11 it also ends that receiver.
 * Returns: 0 nothing waiting, 1 waiting, 2 unanswered for the total, 3 gone. */
#ifdef __OpenBSD__
/* whether bytes wait in the socket's send queue: the space kqueue(2) reports for EVFILT_WRITE (sbspace) below
 * the queue's size (SO_SNDBUF, its high-water mark); not writable at all is a full queue */
static bool ka_waiting(int fd)
{
    int size, kq;
    socklen_t sl = sizeof size;
    if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, &sl) != 0 || (kq = kqueue()) < 0)
        return false;
    struct kevent ch, ev;
    struct timespec zero = { 0, 0 };
    EV_SET(&ch, fd, EVFILT_WRITE, EV_ADD, 0, 0, NULL);
    int n = kevent(kq, &ch, 1, &ev, 1, &zero);
    close(kq);
    return n == 0 || (n == 1 && !(ev.flags & EV_ERROR) && ev.data < size);
}
#endif

static int ka_side(const conn *c, int side, uint64_t now)
{
#if defined(__OpenBSD__)
    /* OpenBSD: TCP_KEEPIDLE and the rest are not per socket, and its struct tcp_info gives an unprivileged
     * process no count of unacknowledged bytes or probes. What it gives: the time since the last segment was
     * received (tcpi_last_data_recv, t_rcvtime: any segment, an acknowledgement or the answer to a window probe)
     * and since data was last sent (tcpi_last_data_sent, t_sndtime: a retransmission and a window probe too).
     * With bytes waiting (ka_waiting), data sent after the last segment received is unanswered. The kernel's
     * own persist timer gives up only after its whole backoff (many minutes). Both times are in microseconds in
     * 32 bits: they wrap after 71 minutes, so a total that long is left to the kernel. */
    int fd = side == SIDE_CLIENT ? c->cfd : c->ufd;
    struct tcp_info ti;
    socklen_t l = sizeof ti;
    memset(&ti, 0, sizeof ti);
    if (fd < 0 || getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &l) != 0 || !ka_waiting(fd))
        return 0;
    const config *k = c->cfg;
    uint64_t total = ((uint64_t)k->keepalive_idle_s + (uint64_t)k->keepalive_intvl_s * k->keepalive_cnt) * 1000u;
    uint64_t heard = ti.tcpi_last_data_recv / 1000u, sent = ti.tcpi_last_data_sent / 1000u;
    if (total >= UINT32_MAX / 1000u || sent >= heard || heard < total)
        return 1;
    /* unanswered at the last check too, and nothing received since that check's second */
    uint64_t heard_at = now > heard ? now - heard : 0;
    if ((c->ka_bits & (1u << side)) && ka_sec(heard_at) < c->ka_s)
        return 3;
    return 2;
#elif !defined(__linux__)
    /* FreeBSD: the per-socket keepalive goes on while data waits (tcp_timer_keep looks only at the time since
     * the last segment received), so the kernel ends the side within the same total */
    (void)c, (void)side, (void)now;
    return 0;
#else
    int fd = side == SIDE_CLIENT ? c->cfd : c->ufd;
    /* tcpi_notsent_bytes is read at the kernel's fixed offset (Linux 3.15: after four 64-bit counters, segs_out
     * and segs_in), not through the C library's struct tcp_info, whose length differs between C libraries (older
     * ones end before it, newer ones carry it and more fields) */
    enum { KA_NOTSENT_OFF = 144 };
    union { struct tcp_info b; unsigned char raw[256]; } t;
    _Static_assert(offsetof(struct tcp_info, tcpi_total_retrans) + sizeof(uint32_t) <= KA_NOTSENT_OFF,
                   "the fields read from struct tcp_info lie before tcpi_notsent_bytes");
    socklen_t l = sizeof t;
    memset(&t, 0, sizeof t);
    uint32_t notsent = 0;
    if (fd < 0 || getsockopt(fd, IPPROTO_TCP, TCP_INFO, &t, &l) != 0 || l < KA_NOTSENT_OFF + sizeof notsent)
        return 0;                               /* not TCP: nothing to acknowledge */
    memcpy(&notsent, t.raw + KA_NOTSENT_OFF, sizeof notsent);
    if (!t.b.tcpi_unacked && !notsent)
        return 0;                               /* nothing queued */
    const struct tcp_info ti = t.b;
    const config *k = c->cfg;
    uint64_t total = ((uint64_t)k->keepalive_idle_s + (uint64_t)k->keepalive_intvl_s * k->keepalive_cnt) * 1000u;
    if ((!ti.tcpi_unacked && !ti.tcpi_probes) || ti.tcpi_last_ack_recv < total)
        return 1;
    /* unanswered at the last check too, and nothing acknowledged since that check's second (an answer to a
     * window probe that was out at that check sets the probe count back to 0 and the last acknowledgement
     * after it) */
    uint64_t ack_at = now > ti.tcpi_last_ack_recv ? now - ti.tcpi_last_ack_recv : 0;
    if ((c->ka_bits & (1u << side)) && ka_sec(ack_at) < c->ka_s)
        return 3;
    return 2;
#endif
}

/* A relayed connection's keepalive check (its ka_due reached): ends it as client-gone or upstream-gone, or
 * re-arms the check while data waits on a side. */
static void ka_check(worker *w, conn *c)
{
    int cs = ka_side(c, SIDE_CLIENT, w->now_ms), us = ka_side(c, SIDE_UPSTREAM, w->now_ms);
    if (cs == 3 || us == 3) {
        conn_free(w, c, cs == 3 ? "client-gone" : "upstream-gone", true, true);
        return;
    }
    c->ka_bits = (cs == 2 ? 1u << SIDE_CLIENT : 0u) | (us == 2 ? 1u << SIDE_UPSTREAM : 0u);
    c->ka_s = cs || us || c->pend_cu || c->pend_uc ? ka_sec(w->now_ms) : 0;
    if (!timer_set(w, c, relay_deadline(c)))
        conn_free(w, c, "error", true, true);
}

static void relay_once(worker *w, conn *c)
{
    bool moved = false;
    int rc;
    /* buffered hello bytes go first */
    send_buf(w, c, &moved);
    if (c->dead)
        return;
    bool hd = FEAT_headers && c->hp;
    if (hd && c->switched && c->hold && !c->buf) {  /* what the client sent after the upgrade request */
        c->buf = c->hold;
        c->blen = c->hold_len;
        c->boff = 0;
        c->hold = NULL;
        send_buf(w, c, &moved);
        if (c->dead)
            return;
    }
    uint64_t now_us = c->rl_rate ? mono_us() : 0;
    rl_gate gu = { c->rl_tat[0], c->rl_rate, now_us, false, &c->again, TLS_AGAIN_CLIENT, &c->ready[0] },
            gd = { c->rl_tat[1], c->rl_rate, now_us, false, &c->again, TLS_AGAIN_SERVER, &c->ready[1] };
    if (hd && !c->switched) {
        if (!c->buf && !(c->upg && !c->rh_done))   /* an upgrade request waits for its answer */
            hdr_up(w, c, &moved, &gu);
        if (c->dead)
            return;
    } else if (!c->buf && !c->hold && !(hd && c->upg && !c->rh_done) &&
               (rc = pump(w, c->cfd, &c->h_cu, &c->pend_cu, c->ufd, &c->eof_c, &c->up, &moved, &gu)) < 0) {
        if (rc == PUMP_HELLO)
            again_refused(c);
        conn_free(w, c, rc == PUMP_HELLO ? "bad-hello" : side_failed(rc == PUMP_SRC), true, true);
        return;
    }
    if (hd && (!c->rh_done || c->ro || (c->rframed && !c->resp_done))) {   /* the response head, before anything is spliced */
        hdr_down(w, c, &moved, &gd);
        if (c->dead)
            return;
    }
    if (hd && c->resp_done && !c->ro) {         /* the whole response went to the client */
        conn_free(w, c, "ok", false, false);
        return;
    }
    if ((!hd || (c->rh_done && !c->ro && !c->rframed)) &&
        (rc = pump(w, c->ufd, &c->h_uc, &c->pend_uc, c->cfd, &c->eof_u, &c->down, &moved, &gd)) < 0) {
        conn_free(w, c, side_failed(rc == PUMP_DST), true, true);
        return;
    }
    c->rl_block[0] = gu.blocked;
    c->rl_block[1] = gd.blocked;
    /* half-close: forward EOF once everything before it has been delivered */
    if (c->eof_c && !c->buf && !c->hold && !c->pend_cu && !c->shut_u) {
        shutdown(c->ufd, SHUT_WR);
        c->shut_u = true;
    }
    if (c->eof_u && !c->pend_uc && !c->ro && !c->shut_c) {
        shutdown(c->cfd, SHUT_WR);
        c->shut_c = true;
#if defined(RELAY_SPLICE) && defined(FIONWRITE)
        if (c->h_cu.b && c->h_cu.b->spliced) {  /* what the splice moved so far, and whether the server owes an ack */
            int q = 0;
            splice_count(c->cfd, &c->h_cu, &c->up);
            c->fin_left = ioctl(c->ufd, FIONWRITE, &q) == 0 && q > 0;
        }
#endif
    }
    if (c->shut_u && c->shut_c) {
        conn_free(w, c, "ok", false, false);
        return;
    }
    if (moved)
        c->last_ms = w->now_ms;
    /* interest: read a side only while its pipe is empty; write a side while data waits for it */
    uint32_t evc = 0, evu = 0;
    if (!c->eof_c && !c->buf && !c->pend_cu && !c->rl_block[0] && !(hd && c->upg && !c->rh_done)) evc |= EVQ_IN;
    if (c->pend_uc || c->ro) evc |= EVQ_OUT;
    if (!c->eof_u && !c->pend_uc && !c->ro && !c->rl_block[1]) evu |= EVQ_IN;
    if (c->pend_cu || c->buf || (c->hold && c->switched)) evu |= EVQ_OUT;
    /* nothing wanted from a side: its hang-up (always reported) only once, not on every wait */
    if (!evc)
        evc = EVQ_ET;
    if (!evu)
        evu = EVQ_ET;
    if (ep_set(w, c, SIDE_CLIENT, evc) != 0 || ep_set(w, c, SIDE_UPSTREAM, evu) != 0) {
        conn_free(w, c, "error", true, true);
        return;
    }
    if (FEAT_ratelimit && c->rl_rate) {
        /* a waiting direction reads again once a chunk is allowed; the timer is the earlier of
         * that and the idle deadline (always in the future, so expire() makes progress) */
        uint64_t wake = 0, chunk = rl_chunk(c->rl_rate);
        for (int d = 0; d < 2; d++)
            if (c->rl_block[d]) {
                uint64_t t = w->now_ms + rl_wait_us(c->rl_tat[d], c->rl_rate, chunk, now_us) / 1000 + 1;
                if (!wake || t < wake)
                    wake = t;
            }
        c->wake_ms = wake;
        if (!timer_set(w, c, relay_deadline(c)))
            conn_free(w, c, "error", true, true);
    }
}

/* ---- hello -------------------------------------------------------------- */
static void hello_read(worker *w, conn *c, bool timed_out)
{
    if (!timed_out) {
        ssize_t n = recv(c->cfd, c->buf + c->blen, c->cfg->hello_max - c->blen, MSG_DONTWAIT);
        if (n == 0) {
            /* the client half-closed: decide with what it sent (possibly nothing) and pass the
             * end of stream on after the buffered bytes */
            c->eof_c = true;
            timed_out = true;
        }
        else if (n < 0) {
            if (errno == EAGAIN)
                return;
            conn_free(w, c, side_failed(true), true, false);
            return;
        } else {
            c->blen += (uint32_t)n;
        }
    }
    hello_parse(w, c, timed_out);
}

/* ---- explicit proxy: the request ------------------------------------------------ */
/* LINGER: after a last answer, what the client still sends is read and dropped until it closes,
 * at most LINGER_MAX bytes and LINGER_MS. Closing a socket with unread input sends a reset, and a
 * client that gets the reset before it read the answer (a request body still on its way) loses
 * the answer. */
static void linger_read(worker *w, conn *c)
{
    uint8_t junk[16384];
    for (;;) {
        ssize_t n = recv(c->cfd, junk, sizeof junk, MSG_DONTWAIT);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0 || (c->blen += (uint32_t)n) > LINGER_MAX) {
            conn_free(w, c, c->linger_result, false, false);
            return;
        }
    }
}

/* LINGER with an answer not sent whole yet (c->ro from c->rooff): more of it. True once it is all
 * sent and the sending side shut; false while some waits (EVQ_OUT) or after the connection was freed. */
static bool linger_send(worker *w, conn *c)
{
    while (c->rooff < c->rolen) {
        ssize_t k = send(c->cfd, c->ro + c->rooff, c->rolen - c->rooff, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0 && errno == EAGAIN)
            return false;
        if (k <= 0) {
            conn_free(w, c, c->linger_result, false, false);
            return false;
        }
        c->rooff += (uint32_t)k;
    }
    free(c->ro);
    c->ro = NULL;
    c->rolen = c->rooff = 0;
    shutdown(c->cfd, SHUT_WR);
    if (c->eof_c || ep_set(w, c, SIDE_CLIENT, EVQ_IN) != 0 || !timer_set(w, c, w->now_ms + LINGER_MS)) {
        conn_free(w, c, c->linger_result, false, false);   /* the client sent all it will: nothing to wait for */
        return false;
    }
    return true;
}

/* LINGER while an answer is still being sent: what the client sends meanwhile is read and dropped (else its
 * unread input keeps EVQ_IN ready and the worker spins), at most LINGER_MAX bytes; after its end of stream
 * only EVQ_OUT is waited for. False: the connection was freed. */
static bool linger_drop(worker *w, conn *c)
{
    uint8_t junk[16384];
    while (!c->eof_c) {
        ssize_t n = recv(c->cfd, junk, sizeof junk, MSG_DONTWAIT);
        if (n < 0 && errno == EAGAIN)
            return true;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || (c->blen += (uint32_t)n) > LINGER_MAX) {
            conn_free(w, c, c->linger_result, false, false);
            return false;
        }
        if (n == 0) {
            c->eof_c = true;
            if (ep_set(w, c, SIDE_CLIENT, EVQ_OUT) != 0) {
                conn_free(w, c, c->linger_result, false, false);
                return false;
            }
        }
    }
    return true;
}

static void linger_event(worker *w, conn *c)
{
    if (c->ro && (!linger_drop(w, c) || !linger_send(w, c)))
        return;
    linger_read(w, c);
}

/* Sends a last answer (a refusal) and closes the connection without a reset (LINGER). */
static void answer_close(worker *w, conn *c, const void *m, size_t n, const char *result)
{
    ssize_t k = send(c->cfd, m, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    (void)k;
    shutdown(c->cfd, SHUT_WR);
    close_fd(w, &c->ufd, true);                    /* a failed or unused upstream connection is not needed */
    c->state = CS_LINGER;
    c->linger_result = result;
    if (c->buf)                                 /* the request is not needed any more, and may hold a login */
        explicit_bzero(c->buf, c->blen);
    c->blen = 0;                                /* from now on: the bytes dropped */
    if (ep_set(w, c, SIDE_CLIENT, EVQ_IN) != 0 || !timer_set(w, c, w->now_ms + LINGER_MS)) {
        conn_free(w, c, result, false, false);
        return;
    }
    linger_read(w, c);
}

/* Like answer_close for an answer that becomes c->ro (malloc'd, n bytes, maybe more than one send takes):
 * the rest is sent as the client takes it, within ANSWER_MS, then the connection lingers. */
static void answer_owned(worker *w, conn *c, uint8_t *m, size_t n, const char *result)
{
    free(c->ro);
    c->ro = m;
    c->rolen = (uint32_t)n;
    c->rooff = 0;
    close_fd(w, &c->ufd, true);
    c->state = CS_LINGER;
    c->linger_result = result;
    if (c->buf)
        explicit_bzero(c->buf, c->blen);
    c->blen = 0;
    if (ep_set(w, c, SIDE_CLIENT, c->eof_c ? EVQ_OUT : EVQ_IN | EVQ_OUT) != 0 ||
        !timer_set(w, c, w->now_ms + ANSWER_MS)) {
        conn_free(w, c, result, false, false);
        return;
    }
    if (linger_send(w, c))
        linger_read(w, c);
}

/* The page of a kind (src/denypage.h: DP_DENY, DP_ERROR, DP_AUTH, DP_LIMIT) to the request head b[0..len) (NULL: a
 * CONNECT, by its own head), with the status line status (NULL: the kind's), the rule rule_in (NULL: the
 * connection's), result as {{reason}}, the sentence
 * detail and the head fields extra (with their CRLF; "" none): malloc'd, its length in *n; NULL: out of memory.
 * {{rule}} is empty before a decision. */
static char *kind_answer(const conn *c, int kind, const char *status, const char *rule_in, const char *result,
                         const char *detail, const char *extra_in, const uint8_t *b, size_t len, size_t *n)
{
    char rule[16] = "", client[CLIENTADDR_LEN], when[32], id[24];
    uint32_t pos = c->rule ? rules_position(c->rs, c->rule) : 0;
    if (rule_in)
        snprintf(rule, sizeof rule, "%s", rule_in);
    else if (pos)
        snprintf(rule, sizeof rule, "%u", pos);
    else if (c->rs)
        snprintf(rule, sizeof rule, "default");
    clientaddr_text(&c->peer, false, client, sizeof client);
    struct tm tm;
    time_t now = time(NULL);
    if (!gmtime_r(&now, &tm) || !strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm))
        when[0] = '\0';
    snprintf(id, sizeof id, "%llu", (unsigned long long)c->id);
    const char *host = c->host[0] ? c->host : c->px_target[0] ? c->px_target : "-";
    dp_facts f = { host, rule, client, when, id, status, result, detail };
    const denypage *p = kind == DP_ERROR ? live_error_page(c->cfg) : kind == DP_AUTH ? live_auth_page(c->cfg) :
                        kind == DP_LIMIT ? live_limit_page(c->cfg) : live_deny_page(c->cfg);
    bool html = b ? dp_wants_html(b, len) : c->px_html, head = b && dp_head_only(b, len);
    return dp_answer_kind(p, kind, &f, extra_in, html, head, n);
}

/* The answer to the request head b[0..len) (NULL: a CONNECT, by its own head) of a denied connection (403) or
 * of one that failed with result (error; src/denypage.h): malloc'd, its length in *n; NULL: out of memory. A
 * proxy's or socks listener's answer carries Proxy-Status. */
static char *page_answer(const conn *c, bool error, const char *result, const uint8_t *b, size_t len, size_t *n)
{
    dp_failure fl;
    dp_failure_of(result, c->cerr, c->via_loop, &fl);
    char extra[DP_EXTRA_MAX + 1] = "";
    int mode = g_cfg->listeners[c->listener].mode;
    if (mode == LM_PROXY || mode == LM_SOCKS)    /* RFC 9209: what the proxy itself answers, and why */
        dp_proxy_status(extra, sizeof extra, self_name(), error ? fl.error : "http_request_denied", NULL);
    return kind_answer(c, error ? DP_ERROR : DP_DENY, error ? fl.status : "403 Forbidden", NULL, result,
                       error ? fl.detail : "The connection is not allowed by the network policy.", extra, b, len, n);
}

static char *deny_answer(const conn *c, const uint8_t *b, size_t len, size_t *n)
{
    return page_answer(c, false, "denied", b, len, n);
}

/* A denied plain HTTP request: the 403 page (deny_page, else the built-in one) for a client that
 * accepts text/html, else a line of text. */
static void answer_page(worker *w, conn *c)
{
    size_t n;
    char *a = deny_answer(c, c->buf, c->blen, &n);
    if (!a) {
        conn_free(w, c, "denied", false, false);
        return;
    }
    atomic_fetch_add(&st_deny_ans[DA_PAGE], 1);
    answer_owned(w, c, (uint8_t *)a, n, "denied");
}

/* Removes the first n bytes of c->buf; the bytes left behind the rest are wiped (they may be a
 * login). */
static void consume(conn *c, size_t n)
{
    c->blen -= (uint32_t)n;
    memmove(c->buf, c->buf + n, c->blen);
    explicit_bzero(c->buf + c->blen, n);
}

/* Where the client asked to go (host and port), then on to the first bytes inside the tunnel or
 * the request, which the rules decide on; the first used bytes of c->buf are taken away. */
static void px_target_set(conn *c, const char *target, uint16_t port, bool tunnel)
{
    memcpy(c->px_target, target, sizeof c->px_target);
    c->px_port = port;
    c->px_connect = tunnel;
    socklen_t al;
    c->px_named = !parse_ip(target, &c->orig, &al);
    if (!c->px_named) {                         /* an address: no name to resolve */
        if (c->orig.ss_family == AF_INET)
            ((struct sockaddr_in *)&c->orig)->sin_port = htons(port);
        else
            ((struct sockaddr_in6 *)&c->orig)->sin6_port = htons(port);
    }
}

static void to_hello(worker *w, conn *c)
{
    c->state = CS_HELLO;                        /* the tunnel's or the request's first bytes decide */
    if (!timer_set(w, c, w->now_ms + c->cfg->hello_timeout_ms)) {
        conn_free(w, c, "error", true, true);
        return;
    }
    if (c->blen)
        hello_parse(w, c, false);
}

/* Reads more of a request into c->buf; false when the connection was closed. */
static bool px_recv(worker *w, conn *c)
{
    ssize_t n = recv(c->cfd, c->buf + c->blen, c->cfg->hello_max - c->blen, MSG_DONTWAIT);
    if (n == 0) {
        conn_free(w, c, "client-closed", false, false);
        return false;
    }
    if (n < 0) {
        if (errno != EAGAIN) {
            conn_free(w, c, side_failed(true), true, false);
            return false;
        }
        return true;
    }
    c->blen += (uint32_t)n;
    return true;
}
/* A proxy listener's own refusal of a request (407, 400, 408, 431, 403 for a login's feature, 503, 508): the page of
 * its kind for a request that accepts text/html, else a line of text, after the head fields extra */
static void px_reply(worker *w, conn *c, const char *status, const char *extra, const char *result)
{
    static const struct {
        const char *code, *detail;
        int kind;
    } T[] = {
        { "407", "This proxy needs a user name and password (Proxy-Authorization: Basic).", DP_AUTH },
        { "403", "This login may not use this kind of request.", DP_DENY },
        { "400", "The request could not be read.", DP_ERROR },
        { "408", "The request did not arrive within the time allowed.", DP_ERROR },
        { "431", "The request head is longer than this proxy reads.", DP_ERROR },
        { "503", "The proxy could not take the request now.", DP_ERROR },
        { "508", "The request has passed this proxy before: it would loop.", DP_ERROR },
    };
    const char *detail = "The proxy refused the request.";
    int kind = DP_ERROR;
    for (size_t i = 0; i < sizeof T / sizeof T[0]; i++)
        if (!strncmp(status, T[i].code, 3)) {
            detail = T[i].detail;
            kind = T[i].kind;
        }
    size_t n;
    char *a = kind_answer(c, kind, status, NULL, result, detail, extra, c->buf, c->blen, &n);
    if (a) {
        answer_owned(w, c, (uint8_t *)a, n, result);
        return;
    }
    char r[256];                                /* out of memory: the head alone */
    int k = snprintf(r, sizeof r, "HTTP/1.1 %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", status, extra);
    answer_close(w, c, r, (size_t)k, result);
}

static void px_read(worker *w, conn *c, bool timed_out)
{
    if (!timed_out && !px_recv(w, c))
        return;
    px_req q;
    int rc = px_parse(c->buf, c->blen, c->cfg->hello_max, &q);
    if (rc == PX_MORE && !timed_out)
        return;
    if (rc != PX_OK) {
        px_reply(w, c, rc == PX_MORE ? "408 Request Timeout" : rc == PX_TOO_BIG ? "431 Request Header Fields Too Large"
                       : "400 Bad Request", "", rc == PX_MORE && !c->blen ? "idle-timeout" : "bad-request");
        return;
    }
    bool logins = live_logins(c->cfg);
    const px_users *us = logins ? login_users(w) : NULL;
    bool login_ok = !logins || (us && q.has_auth && px_users_check(us, q.user, q.pass));
    unsigned feat = 0;
    if (login_ok && logins) {                   /* only a login that succeeded is ever recorded */
        memcpy(c->user, q.user, sizeof c->user);
        c->upass = px_pass_fp(q.pass);
        c->ufeat = q.connect ? PXF_CONNECT : PXF_HTTP;
        feat = px_users_mask(us, c->user);
    }
    live_users_drop(us);
    explicit_bzero(q.pass, sizeof q.pass);
    if (!login_ok) {
        memcpy(c->px_target, q.target, sizeof c->px_target);    /* the host of the page; the connection ends */
        px_reply(w, c, "407 Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"titer\"\r\n",
                 "auth-required");
        return;
    }
    if (logins && !(feat & c->ufeat)) {
        px_reply(w, c, "403 Forbidden", "", "user-feature");     /* proxy_user_features: not for this login */
        return;
    }
    if (via_loop(w, c, c->buf, q.r.head_len))
        return;
    px_target_set(c, q.target, q.port, q.connect);
    size_t rest = c->blen - q.r.head_len;
    if (q.connect && internal_connect(w, c, q.r.head_len, EK_HTTP))
        return;
    if (q.connect) {
        /* decided on the host asked for, and connected, before the answer: a refusal gets 403, a failure
         * 502/504, the rest 200 (early_open) and its first bytes decide again */
        c->px_html = dp_wants_html(c->buf, q.r.head_len);
        consume(c, q.r.head_len);
        c->early = EK_HTTP;
        decide(w, c, NULL, NULL);
        return;
    } else {                                    /* GET http://host/path: passed on as GET /path */
        uint8_t *nb = malloc(c->cfg->hello_max);
        size_t hl = nb ? px_rewrite(c->buf, &q, self_name(), c->cfg->listeners[c->listener].elite, nb, c->cfg->hello_max) : 0;
        if (!hl || hl + rest > c->cfg->hello_max) {
            free(nb);
            px_reply(w, c, "431 Request Header Fields Too Large", "", "bad-request");
            return;
        }
        memcpy(nb + hl, c->buf + q.r.head_len, rest);
        explicit_bzero(c->buf, c->blen);        /* the head held the login */
        free(c->buf);
        c->buf = nb;
        c->blen = (uint32_t)(hl + rest);
        c->px_plain = true;
    }
    to_hello(w, c);
}

/* ---- SOCKS5 UDP ASSOCIATE ---------------------------------------------------------- */
/* An association lives as long as its TCP connection (state UDP). The client's datagrams come
 * to one UDP socket (c->ufd), bound to the address the client reached titer on, and are taken
 * only from the client's own address. Every destination has a socket of its own, connected
 * to it: the kernel then passes back only that destination's datagrams, and the rule's bind,
 * dev and mark apply per destination as for TCP. The rules decide per destination (proto udp;
 * the host is the name the client sent, if any), with the rule set current at the time. */
#define UDP_DESTS 16                    /* per association; the least recently used is replaced */
#define UDP_BATCH 64                    /* datagrams per socket and wake-up: no association starves others */
#define UDP_MAX   65535

typedef struct udp_dest {
    _Alignas(8) conn *c;                /* the association; NULL: the slot is free */
    int      fd;                        /* connected to dst; -1 while the name is resolved, or refused */
    bool     refused;                   /* denied, not supported, or failed: datagrams dropped */
    uint16_t port;
    char     name[TITER_HOST_MAX + 1];  /* the name the client sent; "" for an address */
    struct sockaddr_storage dst;
    uint64_t last_ms;
    res_job *res;
    uint8_t *pend;                      /* the first datagram, kept while the name is resolved */
    uint32_t pend_len;
} udp_dest;
_Static_assert(_Alignof(udp_dest) >= 8 && _Alignof(conn) >= 8 && _Alignof(lsock) >= 8 && _Alignof(limit_wait) >= 8,
               "epoll tags need 3 free low bits");

typedef struct udp_assoc {
    struct sockaddr_storage client;     /* where the client's datagrams come from; port 0 until known */
    udp_dest d[UDP_DESTS];
} udp_assoc;

static void udp_dest_close(worker *w, udp_dest *d)
{
    if (d->res) {
        resolve_cancel(d->res);
        d->res = NULL;
    }
    if (d->fd >= 0) {
        evq_del(w->ep, d->fd);                              /* as close_fd */
        close(d->fd);
    }
    free(d->pend);
    memset(d, 0, sizeof *d);
    d->fd = -1;
}

static void udp_close_all(worker *w, conn *c)
{
    for (int i = 0; i < UDP_DESTS; i++)
        if (c->udp->d[i].c)
            udp_dest_close(w, &c->udp->d[i]);
}

/* The rule for datagrams to d, or NULL with *ok false when they are refused (and why). */
static const rule_t *udp_decide(worker *w, conn *c, udp_dest *d, bool *ok, const char **why)
{
    conn_facts f;
    base_facts(w, c, &f);
    f.host = d->name[0] ? d->name : NULL;
    rules_refresh(w);
    if (c->rs != w->rs) {               /* the connection holds the set its last decision used */
        rules_release(c->rs);
        c->rs = rules_retain(w->rs);
    }
    if (d->dst.ss_family)
        facts_set_dst(&f, &d->dst);
    else
        f.dst_state = d->name[0] ? DST_UNKNOWN : DST_ABSENT;
    bool need_dst;
    const rule_t *r = c->rs ? rules_match_dst(c->rs, &f, &need_dst) : NULL;
    if (c->rs && need_dst) {            /* a 'dst' rule: the name is looked up, udp_open decides */
        *ok = true;
        *why = NULL;
        return NULL;
    }
    *ok = r ? r->verdict == V_ALLOW : c->cfg->default_verdict == V_ALLOW;
    *why = *ok ? NULL : "denied";
    if (*ok && r && (r->n_upstreams || r->via_kind || r->proxy_protocol || r->ratelimit || r->bind_classifier)) {
        *ok = false;                    /* never around the rule: e.g. not directly instead of via */
        *why = "the rule's actions do not apply to UDP (upstream, via, proxy_protocol, ratelimit, bind classifier)";
    }
    return r;
}

static uint16_t port_of(const struct sockaddr_storage *ss);

/* Opens d's socket to d->dst, deciding again (the rules may have changed while a name was
 * resolved). False: refused. */
static bool udp_open(worker *w, conn *c, udp_dest *d)
{
    bool ok;
    const char *why;
    const rule_t *r = udp_decide(w, c, d, &ok, &why);
    char a[64];
    sockaddr_format(&d->dst, a, sizeof a);
    if (ok && is_unspecified(&d->dst)) {       /* as for TCP: it would reach this machine */
        ok = false;
        why = "no destination (0.0.0.0 or ::)";
    }
    const char *own = ok ? config_own_socket(g_cfg, &d->dst, true) : NULL;
    if (own) {                          /* as for TCP: titer's own dns or quic listener */
        ok = false;
        why = "that is titer itself (its listener), it would loop";
        atomic_fetch_add(&st_refused_loop, 1);
    }
    if (ok) {
        int fam = d->dst.ss_family;
        socklen_t l = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        d->fd = socket(fam, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        why = d->fd < 0 ? "socket" : egress_apply(d->fd, r, fam, &d->dst);
        if (!why && (connect(d->fd, (struct sockaddr *)&d->dst, l) != 0 || evq_add(w->ep, d->fd, EVQ_IN, (uint64_t)(uintptr_t)d | SIDE_UDP) != 0))
            why = strerror(errno);
        ok = !why;
        if (!ok && d->fd >= 0) {
            close(d->fd);
            d->fd = -1;
        }
    }
    if (!ok || (r && r->log))
        log_info("socks udp '%s': %s%s%s -> %s: %s", g_cfg->listeners[c->listener].name, d->name, d->name[0] ? " " : "",
                 a, ok ? "allowed" : "refused", ok ? (r ? "rule" : "default") : why);
    d->refused = !ok;
    if (!ok && !strcmp(why, "denied"))
        atomic_fetch_add(&st_denied, 1);
    return ok;
}

static void udp_send(conn *c, udp_dest *d, const uint8_t *data, size_t len)
{
    if (d->refused)
        return;
    if (d->fd < 0) {                    /* the name is being resolved: the first datagram waits */
        if (!d->pend && (d->pend = malloc(len ? len : 1))) {
            memcpy(d->pend, data, len);
            d->pend_len = (uint32_t)len;
        }
        return;
    }
    if (send(d->fd, data, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len)
        c->up += len;
}

/* The destination of a client datagram: found, or made in a free (or the oldest) slot.
 * NULL: no destination can be made now. */
static udp_dest *udp_find(worker *w, conn *c, const sk_req *q)
{
    udp_assoc *u = c->udp;
    struct sockaddr_storage a = { 0 };
    socklen_t al;
    uint8_t a16[16] = { 0 }, d16[16];
    if (q->is_ip) {
        if (!parse_ip(q->target, &a, &al))
            return NULL;
        a = unmapped(&a);
        if (a.ss_family == AF_INET)
            ((struct sockaddr_in *)&a)->sin_port = htons(q->port);
        else
            ((struct sockaddr_in6 *)&a)->sin6_port = htons(q->port);
        sockaddr_to16(&a, a16);
    }
    udp_dest *slot = NULL, *old = NULL;
    for (int i = 0; i < UDP_DESTS; i++) {
        udp_dest *d = &u->d[i];
        if (!d->c) {
            slot = slot ? slot : d;
            continue;
        }
        if (d->port == q->port && (q->is_ip ? !d->name[0] && (sockaddr_to16(&d->dst, d16), !memcmp(d16, a16, 16))
                                            : !strcmp(d->name, q->target)))
            return d;
        if (!old || d->last_ms < old->last_ms)
            old = d;
    }
    if (!slot) {
        udp_dest_close(w, old);
        slot = old;
    }
    udp_dest *d = slot;
    d->c = c;
    d->fd = -1;
    d->port = q->port;
    d->last_ms = w->now_ms;
    if (q->is_ip) {
        d->dst = a;
        udp_open(w, c, d);
        return d;
    }
    memcpy(d->name, q->target, strlen(q->target) + 1);
    memset(&d->dst, 0, sizeof d->dst);  /* not known until the name is resolved */
    if (inthost_kind(c->cfg, d->name)) {
        /* the router's own names (src/inthost.h): never resolved, never relayed; the datagrams are dropped */
        log_debug("socks udp '%s': %s -> refused: internal-page", g_cfg->listeners[c->listener].name, d->name);
        atomic_fetch_add(&st_ipage_fail[DPF_UNABLE], 1);
        d->refused = true;
        return d;
    }
    bool ok;
    const char *why;
    udp_decide(w, c, d, &ok, &why);     /* a denied name is not looked up */
    res_job *j = ok ? calloc(1, sizeof *j) : NULL;
    if (j) {
        j->owner = d;
        j->udp = true;
        j->done = &w->resq;
        memcpy(j->host, d->name, sizeof j->host);
        j->port = d->port;
        if (resolve_submit(j)) {
            d->res = j;
            return d;
        }
        free(j);
        why = "the resolver is busy";
    }
    log_info("socks udp '%s': %s -> refused: %s", g_cfg->listeners[c->listener].name, d->name, why ? why : "out of memory");
    if (why && !strcmp(why, "denied"))
        atomic_fetch_add(&st_denied, 1);
    d->refused = true;
    return d;
}

static void udp_resolved(worker *w, udp_dest *d, res_job *j)
{
    conn *c = d->c;
    d->res = NULL;
    if (j->err || j->n < 1) {
        log_info("socks udp: cannot resolve %s: %s", d->name, j->err ? gai_strerror(j->err) : "no address");
        d->refused = true;
    } else {
        d->dst = unmapped(&j->addr[0]);
        if (udp_open(w, c, d) && d->pend) {
            udp_send(c, d, d->pend, d->pend_len);
            bytes_flush(w, c);
        }
    }
    free(j);
    free(d->pend);
    d->pend = NULL;
}

/* A datagram from the client's own address; the first one fixes the port, unless the request
 * named it. */
static bool udp_from_client(conn *c, const struct sockaddr_storage *from)
{
    uint8_t a[16], b[16];
    sockaddr_to16(from, a);
    sockaddr_to16(&c->peer, b);
    if (memcmp(a, b, 16))
        return false;
    struct sockaddr_storage *cl = &c->udp->client;
    if (port_of(cl) == 0) {
        *cl = *from;
        return true;
    }
    return port_of(cl) == port_of(from);
}

static void udp_client_read(worker *w, conn *c)
{
    uint8_t b[UDP_MAX + 1];
    for (int i = 0; i < UDP_BATCH && !c->dead; i++) {
        struct sockaddr_storage from;
        socklen_t fl = sizeof from;
        ssize_t n = recvfrom(c->ufd, b, sizeof b, MSG_DONTWAIT | MSG_TRUNC, (struct sockaddr *)&from, &fl);
        if (n < 0) {
            if (errno == EAGAIN)
                return;
            continue;                   /* an ICMP error of an earlier datagram */
        }
        sk_req q;
        int h;
        if ((size_t)n > UDP_MAX || !udp_from_client(c, &from) || (h = sk_udp_header(b, (size_t)n, &q)) < 0)
            continue;                   /* truncated, from someone else, or not a SOCKS5 datagram */
        c->last_ms = w->now_ms;
        udp_dest *d = udp_find(w, c, &q);
        if (d) {
            d->last_ms = w->now_ms;
            udp_send(c, d, b + h, (size_t)n - (size_t)h);
            bytes_flush(w, c);
        }
    }
}

static void udp_dest_read(worker *w, udp_dest *d)
{
    conn *c = d->c;
    if (!c || c->dead || d->fd < 0)     /* closed earlier in this batch */
        return;
    uint8_t b[22 + UDP_MAX + 1];
    const struct sockaddr_storage *cl = &c->udp->client;
    socklen_t cll = cl->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    for (int i = 0; i < UDP_BATCH; i++) {
        ssize_t n = recv(d->fd, b + 22, UDP_MAX + 1, MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) {
            if (errno == EAGAIN)
                return;
            continue;                   /* ICMP: the destination refused an earlier datagram */
        }
        if ((size_t)n > UDP_MAX)
            continue;
        uint8_t hd[22];
        size_t h = sk_udp_prefix(hd, &d->dst);
        memcpy(b + 22 - h, hd, h);
        if (sendto(c->ufd, b + 22 - h, h + (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL, (const struct sockaddr *)cl, cll) > 0) {
            c->down += (uint64_t)n;
            bytes_flush(w, c);
        }
        d->last_ms = c->last_ms = w->now_ms;
    }
}

/* The TCP connection of an association: its end ends the association. Bytes on it after the
 * request are not SOCKS5. */
static void udp_control_read(worker *w, conn *c)
{
    uint8_t junk[512];
    ssize_t n = recv(c->cfd, junk, sizeof junk, MSG_DONTWAIT);
    if (n == 0)
        conn_free(w, c, "ok", false, false);
    else if (n > 0)
        conn_free(w, c, "bad-request", true, false);
    else if (errno != EAGAIN)
        conn_free(w, c, side_failed(true), true, false);
}

/* UDP ASSOCIATE: the client's socket, bound to the address of the TCP connection's own end,
 * and the reply with its address. */
static void udp_start(worker *w, conn *c, const sk_req *q)
{
    struct sockaddr_storage local, bnd;
    socklen_t ll = sizeof local, bl = sizeof bnd;
    uint8_t m[22];
    if (getsockname(c->cfd, (struct sockaddr *)&local, &ll) != 0 || !(c->udp = calloc(1, sizeof *c->udp)))
        goto fail;
    for (int i = 0; i < UDP_DESTS; i++)
        c->udp->d[i].fd = -1;
    /* an IPv4 client of a dual-stack listener: an IPv4 socket on the address it came to, unmapped. FreeBSD binds
     * no IPv4-mapped address on an IPv6 socket (net.inet6.ip6.v6only) and sends to no AF_INET address from one */
    local = unmapped(&local);
    ll = local.ss_family == AF_INET ? (socklen_t)sizeof(struct sockaddr_in) : (socklen_t)sizeof(struct sockaddr_in6);
    if (local.ss_family == AF_INET)
        ((struct sockaddr_in *)&local)->sin_port = 0;
    else
        ((struct sockaddr_in6 *)&local)->sin6_port = 0;
    c->ufd = socket(local.ss_family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (c->ufd < 0 || bind(c->ufd, (struct sockaddr *)&local, ll) != 0 ||
        getsockname(c->ufd, (struct sockaddr *)&bnd, &bl) != 0)
        goto fail;
    c->udp->client = c->peer;           /* the client's address, with the port it named (or 0) */
    if (c->peer.ss_family == AF_INET)
        ((struct sockaddr_in *)&c->udp->client)->sin_port = htons(q->port);
    else
        ((struct sockaddr_in6 *)&c->udp->client)->sin6_port = htons(q->port);
    bnd = unmapped(&bnd);
    size_t rl = sk_reply_addr(m, SK_OK, &bnd);
    if (send(c->cfd, m, rl, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)rl) {
        conn_free(w, c, "client-error", true, false);
        return;
    }
    c->state = CS_UDP;
    c->proto = P_UDP;
    c->dst = bnd;                       /* the access log's destination: the relay's own address */
    c->last_ms = w->now_ms;
    if (ep_add(w, c, SIDE_UPSTREAM, EVQ_IN) != 0 || !timer_set(w, c, w->now_ms + c->cfg->idle_timeout_ms))
        conn_free(w, c, "error", true, false);
    return;
fail:
    sk_reply(m, SK_FAIL);
    answer_close(w, c, m, 10, "error");
}

/* ---- SOCKS5 server --------------------------------------------------------------- */
/* The client's messages in turn (greeting, login, request), also several in one read. CONNECT
 * is decided and connected before its answer, like the HTTP proxy's CONNECT: a refusal gets reply 2
 * (SOCKS 4: 91), a failure its code (dp_failure_of), the rest success; the first bytes inside the
 * tunnel then decide again (rules, connect_mismatch). */
static void sk_read(worker *w, conn *c, bool timed_out)
{
    if (!timed_out && !px_recv(w, c))
        return;
    for (;;) {
        int n;
        uint8_t m[10];
        if (c->sk_step == 0 && c->blen && c->buf[0] == 4) {
            /* SOCKS 4 and 4a: one message, CONNECT only. It has no password, so a listener with logins
             * refuses it (once it is complete, so that the client reads the reply). */
            sk_req q;
            n = sk4_request(c->buf, c->blen, &q);
            if (n < 0 || (n > 0 && live_logins(c->cfg))) {
                sk4_reply(m, SK4_REJECTED);
                answer_close(w, c, m, 8, n < 0 ? "bad-request" : "auth-required");
                return;
            }
            if (n > 0) {                        /* answered as a proxy's CONNECT is (px_read) */
                c->sk_ver = q.is_ip ? SKV_4 : SKV_4A;
                atomic_fetch_add(&st_socks[c->sk_ver - 1], 1);
                px_target_set(c, q.target, q.port, true);
                if (internal_connect(w, c, (size_t)n, EK_SOCKS4))
                    return;
                consume(c, (size_t)n);
                c->early = EK_SOCKS4;
                decide(w, c, NULL, NULL);
                return;
            }
        } else if (c->sk_step == 0) {
            n = sk_greeting(c->buf, c->blen, live_logins(c->cfg), &m[1]);
            if (n > 0) {
                m[0] = 5;
                if (m[1] == 0xff) {                 /* no method in common */
                    answer_close(w, c, m, 2, live_logins(c->cfg) ? "auth-required" : "bad-request");
                    return;
                }
                if (send(c->cfd, m, 2, MSG_NOSIGNAL | MSG_DONTWAIT) != 2) {
                    conn_free(w, c, "client-error", true, false);
                    return;
                }
                c->sk_step = live_logins(c->cfg) ? 1 : 2;
            }
        } else if (c->sk_step == 1) {
            char user[PX_USER_MAX], pass[PX_PASS_MAX];
            n = sk_login(c->buf, c->blen, user, pass);
            if (n > 0) {
                const px_users *us = login_users(w);
                bool ok = us && px_users_check(us, user, pass);
                live_users_drop(us);
                if (ok) {
                    memcpy(c->user, user, sizeof c->user);
                    c->upass = px_pass_fp(pass);
                }
                explicit_bzero(pass, sizeof pass);
                explicit_bzero(user, sizeof user);
                m[0] = 1;
                m[1] = ok ? 0 : 1;
                if (!ok) {
                    answer_close(w, c, m, 2, "auth-required");
                    return;
                }
                if (send(c->cfd, m, 2, MSG_NOSIGNAL | MSG_DONTWAIT) != 2) {
                    conn_free(w, c, "client-error", true, false);
                    return;
                }
                c->sk_step = 2;
            }
        } else {
            sk_req q;
            n = sk_request(c->buf, c->blen, &q);
            if (n > 0) {
                c->sk_ver = SKV_5;
                atomic_fetch_add(&st_socks[SKV_5 - 1], 1);
            }
            if (n > 0 && live_logins(c->cfg)) {
                c->ufeat = q.cmd == 3 ? PXF_UDP : PXF_SOCKS;
                const px_users *us = login_users(w);
                unsigned feat = us ? px_users_mask(us, c->user) : 0;
                live_users_drop(us);
                if (!(feat & c->ufeat)) {
                    sk_reply(m, 2);             /* connection not allowed by ruleset: proxy_user_features */
                    answer_close(w, c, m, 10, "user-feature");
                    return;
                }
            }
            if (n > 0 && q.cmd == 3) {          /* UDP ASSOCIATE */
                consume(c, (size_t)n);
                udp_start(w, c, &q);
                return;
            }
            if (n < 0) {
                sk_reply(m, q.reply);
                answer_close(w, c, m, 10, "bad-request");
                return;
            }
            if (n > 0) {                        /* answered as a proxy's CONNECT is (px_read) */
                px_target_set(c, q.target, q.port, true);
                if (internal_connect(w, c, (size_t)n, EK_SOCKS5))
                    return;
                consume(c, (size_t)n);
                c->early = EK_SOCKS5;
                decide(w, c, NULL, NULL);
                return;
            }
        }
        if (n < 0) {                            /* not SOCKS5 */
            conn_free(w, c, "bad-request", true, false);
            return;
        }
        if (n == 0) {
            if (timed_out || c->blen == c->cfg->hello_max)
                conn_free(w, c, timed_out && !c->blen && c->sk_step == 0 ? "idle-timeout" : "bad-request", true, false);
            return;
        }
        consume(c, (size_t)n);
    }
}

static void hello_parse(worker *w, conn *c, bool timed_out)
{
    bool done = timed_out || c->blen == c->cfg->hello_max;
    if (FEAT_proxyproto && g_cfg->listeners[c->listener].proxy_protocol && !c->pp_done) {
        pp_info pi;
        int n = pp_parse(c->buf, c->blen, &pi);
        if (n == 0 && !done)
            return;
        if (n <= 0) {
            log_info("connection on '%s' without a valid PROXY header", g_cfg->listeners[c->listener].name);
            conn_free(w, c, "bad-proxy-header", true, false);
            return;
        }
        c->pp_done = true;
        if (!pi.local) {                        /* the sender's view of client and destination */
            c->peer = pi.src;
            /* where the client connected to on the sender (a balancer's address): the original
             * destination on transparent and tproxy listeners only. sni and reverse listeners
             * choose the destination themselves (the name, the upstream): connecting to the
             * header's address would ignore the name and, with a balancer's own address, loop. */
            int m = g_cfg->listeners[c->listener].mode;
            if (m == LM_SNI || m == LM_REVERSE)
                c->pp_dst = pi.dst;
            else
                c->orig = pi.dst;
        }
        memmove(c->buf, c->buf + n, c->blen - (uint32_t)n);
        c->blen -= (uint32_t)n;
        /* the per-client limit counts the real client named in the header */
        sockaddr_to16(&c->peer, c->limit_addr);
        if (!climit_acquire(g_climit, c->limit_addr, &c->limit_held)) {
            atomic_fetch_add(&st_refused_limit, 1);
            bool sent = limit_refuse(w, c->cfd, &c->peer, g_cfg->listeners[c->listener].mode, false, c->buf,
                                     c->blen) == LIMIT_SENT;
            conn_free(w, c, "limit", !sent, false);
            return;
        }
        if (!c->blen && !done)
            return;
        /* "done" stays as it was: removing the header only shortened the buffer */
    }
    tls_hello th;
    http_req hr;
    /* 0x15 and 0x14: an alert or change_cipher_spec record that some TLS stacks skip before
     * the ClientHello (refused by tls_hello_parse) */
    if (c->blen && (c->buf[0] == 0x16 || c->buf[0] == 0x15 || c->buf[0] == 0x14)) {
        int rc = tls_hello_parse(c->buf, c->blen, &th);
        if (rc == TLS_HELLO_MORE && !done)
            return;
        if (rc != TLS_HELLO_NOT_TLS || c->buf[0] == 0x16)
            c->proto = P_TLS;
        if (rc == TLS_HELLO_OK) {
            unsigned ik = th.sni_valid ? inthost_kind(c->cfg, th.sni) : 0;
            if (ik || intunnel(c)) {
                internal_tls(w, c, ik, &th);
                return;
            }
            decide(w, c, &th, NULL);
            return;
        }
        if (rc != TLS_HELLO_NOT_TLS && !(rc == TLS_HELLO_MORE && c->eof_c)) {
            /* a TLS handshake titer cannot read (too large, malformed, unfinished within
             * hello_timeout) may still be read by the server: deciding it without its name would
             * let a crafted hello pass rules on names, ALPN or JA4. One cut short by the client's
             * end of stream cannot be completed for the server either: it is passed on. */
            log_info("refusing a TLS ClientHello titer cannot read: %s", tls_hello_strerror(rc));
            conn_free(w, c, "bad-hello", false, false);
            return;
        }
        log_debug("TLS hello not usable: %s", tls_hello_strerror(rc));
    } else if (c->blen && c->buf[0] >= 'A' && c->buf[0] <= 'Z') {
        int rc = http_host_parse(c->buf, c->blen, c->cfg->hello_max, &hr);
        if (rc == HTTP_HOST_MORE && !done)
            return;
        if (rc == HTTP_HOST_OK || rc == HTTP_HOST_MALFORMED) {
            c->proto = P_HTTP;
            /* a target naming one host and a Host naming another: the rules would see the
             * target, a backend routing by Host the other name */
            if (rc == HTTP_HOST_MALFORMED || hr.host_differs) {
                /* do not guess the host of an ambiguous request */
                log_info("refusing malformed HTTP request (possible request smuggling)");
                conn_free(w, c, "malformed-http", false, false);
                return;
            }
            unsigned ik = hr.host_valid ? inthost_kind(c->cfg, hr.host) : 0;
            if (ik || intunnel(c)) {
                internal_http(w, c, ik);
                return;
            }
            decide(w, c, NULL, &hr);
            return;
        }
        if (rc == HTTP_HOST_MORE && c->eof_c) {
            /* An incomplete request followed by FIN cannot be completed at the server. */
            decide(w, c, NULL, NULL);
            return;
        }
        if (rc == HTTP_HOST_MORE || rc == HTTP_HOST_TOO_BIG) {
            c->proto = P_HTTP;
            log_info("refusing an HTTP request head titer cannot read: %s",
                     rc == HTTP_HOST_TOO_BIG ? "longer than hello_max" : "unfinished within hello_timeout");
            conn_free(w, c, "bad-hello", false, false);
            return;
        }
    }
    int like = http_request_like(c->buf, c->blen);
    if (like == HTTP_LIKE_MAYBE && !done)
        return;
    if (like == HTTP_LIKE_YES || (like == HTTP_LIKE_MAYBE && !c->eof_c)) {
        c->proto = P_HTTP;
        log_info("refusing an unreadable HTTP request line");
        conn_free(w, c, like == HTTP_LIKE_YES ? "malformed-http" : "bad-hello", false, false);
        return;
    }
    /* neither TLS nor HTTP, or nothing within hello_timeout (server-first protocols):
     * decide without a hostname */
    decide(w, c, NULL, NULL);
}

/* ---- accepting ---------------------------------------------------------- */
static void listener_watch(worker *w, lsock *l)
{
    evq_add(w->ep, l->fd, EVQ_IN | (l->shared ? EVQ_EXCLUSIVE : 0), (uint64_t)(uintptr_t)l | SIDE_LISTENER);
}

/* accept failed for want of descriptors or memory, with a client still waiting: the listener is level-triggered,
 * so it would wake this worker again at once, for ever. It leaves the epoll set for ACCEPT_PAUSE_MS instead;
 * the clients wait in the kernel's backlog meanwhile, and connections that end free what the next try needs. */
static void accept_pause(worker *w, lsock *l, int err)
{
    evq_del(w->ep, l->fd);
    l->paused = true;
    if (!w->resume_at)
        w->resume_at = w->now_ms + ACCEPT_PAUSE_MS;
    if (!w->accept_warn_at || w->now_ms - w->accept_warn_at >= 1000) {
        w->accept_warn_at = w->now_ms;
        log_warn("accept: %s; new connections wait (at most one such line a second)", strerror(err));
    }
}

static void accept_resume(worker *w)
{
    if (!w->resume_at || w->now_ms < w->resume_at)
        return;
    w->resume_at = 0;
    for (uint32_t j = 0; j < w->n_ls; j++)
        if (w->ls[j].paused) {
            w->ls[j].paused = false;
            if (w->ls[j].fd >= 0 && !w->draining)
                listener_watch(w, &w->ls[j]);
        }
}

/* The answer to a client of a proxy listener over max_connections (all) or max_connections_per_client: the page of
 * limit_page (503 or 429, with Retry-After) when the request read (buf, len bytes) is a whole head that takes HTML,
 * else its line of text; written at once, then what came meanwhile is read away so that the close is no reset. True
 * when the answer was sent. */
static bool limit_answer(worker *w, int fd, const struct sockaddr_storage *peer, bool all, const uint8_t *buf,
                         size_t len)
{
    char client[CLIENTADDR_LEN], when[32];
    clientaddr_text(peer, false, client, sizeof client);
    struct tm tm;
    time_t now = time(NULL);
    if (!gmtime_r(&now, &tm) || !strftime(when, sizeof when, "%Y-%m-%dT%H:%M:%SZ", &tm))
        when[0] = '\0';
    dp_facts f = { "", "", client, when, "", all ? "503 Service Unavailable" : "429 Too Many Requests", "limit",
                   all ? "The proxy has as many connections open as it takes." :
                         "This client has as many connections open at the same time as one client may have." };
    /* a whole head read decides HTML; a part of one says nothing */
    bool whole = len >= 4 && memmem(buf, len, "\r\n\r\n", 4);
    size_t n;
    char *a = dp_answer_kind(live_limit_page(w->cfg), DP_LIMIT, &f, "Retry-After: 1\r\n", whole && dp_wants_html(buf, len),
                             whole && dp_head_only(buf, len), &n);
    if (!a)
        return false;
    ssize_t k = send(fd, a, n, MSG_NOSIGNAL | MSG_DONTWAIT);
    free(a);
    if (k <= 0)
        return false;
    shutdown(fd, SHUT_WR);
    uint8_t got[4096];
    while (recv(fd, got, sizeof got, MSG_DONTWAIT) > 0)    /* what came meanwhile: a close, not a reset */
        ;
    return true;
}

/* A client over a connection limit, on fd: LIMIT_RESET for the reset (other listeners than proxy ones: nothing is
 * read from them, no answer could be in their protocol), LIMIT_SENT when the answer was sent (fd to be closed),
 * LIMIT_WAITING when fd was kept for its request (limit_wait_read, limit_wait_expire close it). What the client sent
 * already is buf of len bytes, or read here when buf is NULL. */
static int limit_refuse(worker *w, int fd, const struct sockaddr_storage *peer, int lmode, bool all,
                        const uint8_t *buf, size_t len)
{
    if (lmode != LM_PROXY)
        return LIMIT_RESET;
    if (buf)
        return limit_answer(w, fd, peer, all, buf, len) ? LIMIT_SENT : LIMIT_RESET;
    uint8_t got[4096];
    ssize_t k = recv(fd, got, sizeof got, MSG_DONTWAIT);
    len = k > 0 ? (size_t)k : 0;
    bool whole = len >= 4 && memmem(got, len, "\r\n\r\n", 4);
    if (!whole && len < sizeof got && (k > 0 || (k < 0 && errno == EAGAIN)) && w->n_park < LIMIT_PARK)
        for (uint32_t i = 0; i < LIMIT_PARK; i++) {
            limit_wait *p = &w->park[i];
            if (p->until)
                continue;
            if (evq_add(w->ep, fd, EVQ_IN, (uint64_t)(uintptr_t)p | SIDE_LIMIT) != 0)
                break;
            p->fd = fd;
            p->all = all;
            p->peer = *peer;
            memcpy(p->buf, got, len);
            p->len = (uint32_t)len;
            p->until = w->now_ms + LIMIT_WAIT_MS;
            w->n_park++;
            return LIMIT_WAITING;
        }
    return limit_answer(w, fd, peer, all, got, len) ? LIMIT_SENT : LIMIT_RESET;
}

/* The end of a client waited for: the answer with what it sent (the reset when it could not be sent), the place
 * freed. */
static void limit_wait_end(worker *w, limit_wait *p)
{
    if (!limit_answer(w, p->fd, &p->peer, p->all, p->buf, p->len)) {
        struct linger lg = { 1, 0 };
        setsockopt(p->fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
    }
    close(p->fd);
    p->fd = -1;
    p->until = 0;
    w->n_park--;
}

/* More of a waited client's request: answered once its head is whole, its buffer full, or it ended. */
static void limit_wait_read(worker *w, limit_wait *p)
{
    if (!p->until)                              /* ended earlier in this batch */
        return;
    ssize_t k = recv(p->fd, p->buf + p->len, sizeof p->buf - p->len, MSG_DONTWAIT);
    if (k < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (k > 0)
        p->len += (uint32_t)k;
    if (k <= 0 || p->len == sizeof p->buf || memmem(p->buf, p->len, "\r\n\r\n", 4))
        limit_wait_end(w, p);
}

/* Waited clients whose time is up get the answer with what they sent (the line of text); all of them when end. */
static void limit_wait_expire(worker *w, bool end)
{
    for (uint32_t i = 0; i < LIMIT_PARK && w->n_park; i++)
        if (w->park[i].until && (end || w->park[i].until <= w->now_ms))
            limit_wait_end(w, &w->park[i]);
}

static void accept_all(worker *w, lsock *l)
{
    live_refresh(w);
    for (int i = 0; i < 64; i++) {
        struct sockaddr_storage peer;
        socklen_t pl = sizeof peer;
        int fd = accept4(l->fd, (struct sockaddr *)&peer, &pl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (accept_exhausted(errno))
                accept_pause(w, l, errno);
            else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED)
                log_warn("accept: %s", strerror(errno));
            return;
        }
        atomic_fetch_add(&st_accepted, 1);
        if (FEAT_account && FEAT_dns && dns_serving())
            account_tcp_seen(&peer);            /* the handshake proved the address: a UDP query of it may name its
                                                 * connections (dns_source_proven) */
        uint64_t active = atomic_fetch_add(&st_active, 1) + 1;
        uint8_t a[16];
        sockaddr_to16(&peer, a);
        bool over = active > w->cfg->max_connections;
        /* behind a PROXY-protocol sender the real client is known only after the header */
        bool defer = g_cfg->listeners[l->index].proxy_protocol;
        bool counted = false;
        if (over || (!defer && !climit_acquire(g_climit, a, &counted))) {
            atomic_fetch_sub(&st_active, 1);
            atomic_fetch_add(&st_refused_limit, 1);
            int r = limit_refuse(w, fd, &peer, g_cfg->listeners[l->index].mode, over, NULL, 0);
            if (r == LIMIT_WAITING)
                continue;
            if (r == LIMIT_RESET) {
                struct linger lg = { 1, 0 };
                setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            }
            close(fd);
            continue;
        }
        conn *c = calloc(1, sizeof *c);
        uint8_t *buf = malloc(w->cfg->hello_max);
        if (!c || !buf) {
            free(c);
            free(buf);
            if (counted)
                climit_release(g_climit, a);
            atomic_fetch_sub(&st_active, 1);
            close(fd);
            log_error("out of memory accepting a connection");
            continue;
        }
        c->id = proxy_next_id();
        c->cfd = fd;
        config_keepalive(fd, peer.ss_family, w->cfg);    /* the configuration of now: a reload takes new ones */
        c->ufd = -1;
        c->upi = -1;
        hold_init(&c->h_cu);
        hold_init(&c->h_uc);
        theap_node_init(&c->tn);
        c->buf = buf;
        c->cfg = live_retain(w->cfg);
        c->peer = unmapped(&peer);           /* IPv4 clients of a dual-stack listener as plain IPv4 */
        memcpy(c->limit_addr, a, 16);
        c->limit_held = counted;
        c->listener = l->index;
        c->w = w;
        if (FEAT_httpproxy && g_cfg->listeners[l->index].mode == LM_PROXY)
            c->state = CS_PXREQ;
        else if (FEAT_socks && g_cfg->listeners[l->index].mode == LM_SOCKS)
            c->state = CS_SOCKS;
        c->start_ms = c->last_ms = w->now_ms;
        w->n_conns++;
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        if (ep_add(w, c, SIDE_CLIENT, EVQ_IN | EVQ_RDHUP) != 0 ||
            !timer_set(w, c, w->now_ms + w->cfg->hello_timeout_ms)) {
            conn_free(w, c, "error", true, false);
            continue;
        }
    }
}

/* ---- timers ------------------------------------------------------------- */
/* An idle connection whose spliced directions moved bytes since the last look is not idle: its last
 * activity becomes now. */
static bool spliced_moved(worker *w, conn *c)
{
#ifdef RELAY_SPLICE
    if (c->state == CS_RELAY && splice_settle(c)) {
        c->last_ms = w->now_ms;
        return true;
    }
#else
    (void)w;
    (void)c;
#endif
    return false;
}

/* Every ACCOUNT_FLUSH_MS while the worker has connections: what the kernel moved on its spliced connections since
 * the last look (getsockopt SO_SPLICE, OpenBSD and FreeBSD) into their counts and the worker's totals, so that the
 * metrics, the connection listing and the panel's rates follow a spliced transfer while it lasts, not when the
 * connection is idle or ends. A connection not spliced costs no system call. */
static void splice_pass(worker *w)
{
#ifdef RELAY_SPLICE
    if (!w->n_conns || w->now_ms < w->splice_at)
        return;
    w->splice_at = w->now_ms + ACCOUNT_FLUSH_MS;
    for (uint32_t i = 0; i < w->timers.n; i++) {
        conn *c = conn_of(w->timers.a[i]);
        if (!spliced_moved(w, c))
            continue;
        bytes_flush(w, c);
        /* bytes the kernel moved may wait in a kernel queue for a peer that is gone, as relay's do: keepalive
         * checks it (ka_check). The deadline only comes nearer, so the connection's timer moves up the heap, among
         * the ones this loop has passed, and none is skipped */
        if (c->cfg->keepalive_cnt && !c->ka_s) {
            c->ka_s = ka_sec(w->now_ms);
            c->ka_bits = 0;
            if (ka_due(c) < c->tn.key)
                theap_set(&w->timers, &c->tn, ka_due(c));
        }
    }
#else
    (void)w;
#endif
}

static void expire(worker *w)
{
    theap_node *t;
    while ((t = theap_top(&w->timers)) && t->key <= w->now_ms) {
        conn *c = conn_of(t);
        if (c->state == CS_HELLO) {
            theap_del(&w->timers, &c->tn);
            hello_read(w, c, true);
        } else if (FEAT_httpproxy && c->state == CS_PXREQ) {
            theap_del(&w->timers, &c->tn);
            px_read(w, c, true);
        } else if (FEAT_socks && c->state == CS_SOCKS) {
            theap_del(&w->timers, &c->tn);
            sk_read(w, c, true);
        } else if (c->state == CS_LINGER) {
            conn_free(w, c, c->linger_result, false, false);
        } else if (c->state == CS_RESOLVE) {
            resolve_timeout(w, c);
        } else if (c->state == CS_CONNECT) {
            char a[64];
            sockaddr_format(hop_of(c), a, sizeof a);
            log_info("connect to %s timed out", a);
            connect_failed(w, c, "connect-timeout");
        } else if (c->state == CS_VIA) {
            via_fail(w, c, "no answer within connect_timeout");
        } else if (c->state == CS_CLASSIFY) {
            log_info("classifier: no answer for %s within classifier_timeout; using the default route", c->host);
            ep_set(w, c, SIDE_UPSTREAM, 0);
            classify_done(w, c, NULL, false);
        } else if (c->wake_ms && c->wake_ms <= w->now_ms) {
            c->wake_ms = 0;                     /* a rate-limited direction may read again */
            relay(w, c);
        } else if (c->last_ms + c->cfg->idle_timeout_ms <= w->now_ms && !spliced_moved(w, c)) {
            conn_free(w, c, "idle-timeout", true, true);
        } else if (c->state == CS_RELAY && c->ka_s && ka_due(c) <= w->now_ms) {
            ka_check(w, c);                     /* ends it, or re-arms the timer */
        } else {
            if (!timer_set(w, c, relay_deadline(c)))    /* activity since: re-arm */
                conn_free(w, c, "error", true, true);
        }
    }
}

/* ---- titerctl requests and draining ---------------------------------------- */

static void conn_line(worker *w, const conn *c, sbuf *b, bool web)
{
    static const char *const st[] = { "hello", "classify", "connect", "via", "relay", "request", "resolve", "socks",
                                      "closing", "udp" };
    _Static_assert(sizeof st / sizeof st[0] == CS_COUNT, "a name for every state");
    char cl[CLIENTADDR_LEN], ds[64];
    clientaddr_text(&c->peer, true, cl, sizeof cl);
    sockaddr_format(&c->dst, ds, sizeof ds);
    const char *lname = g_cfg->listeners[c->listener].name;
    sbuf_printf(b, "%llu %s %s %s %s %s up=%llu down=%llu age=%llus", (unsigned long long)c->id,
                lname[0] ? lname : "-", cl, c->state == CS_HELLO ? "-" : ds, c->host[0] ? c->host : "-", st[c->state],
                (unsigned long long)c->up, (unsigned long long)c->down,
                (unsigned long long)((w->now_ms - c->start_ms) / 1000));
    (void)web;
    sbuf_add(b, "\n", 1);
}

static void serve_req(worker *w)
{
    ctl_req *r = atomic_exchange(&w->req, NULL);
    if (!r)
        return;
    sbuf mine;
    sbuf_init(&mine, (size_t)64 << 20);
    bool found = false;
    uint32_t revoked = 0;
    if (r->op == CTL_REVOKE) {
        /* the logins whose user is gone or lost the feature its connection uses; collected first, as
         * conn_free changes the timers */
        conn **gone = malloc((w->timers.n ? w->timers.n : 1) * sizeof *gone);
        uint32_t ng = 0;
        if (!gone)
            log_error("proxy_users: out of memory: the open connections of this worker were not checked against "
                      "the new logins (the next change checks them)");
        for (uint32_t i = 0; gone && i < w->timers.n; i++) {
            conn *c = conn_of(w->timers.a[i]);
            /* the user gone, its password changed (a login with the old one must not go on), or the
             * feature its connection uses taken away */
            if (c->user[0] && live_logins(c->cfg) && (!px_users_same_pass(r->users, c->user, c->upass) ||
                                                      (c->ufeat && !(px_users_mask(r->users, c->user) & c->ufeat))))
                gone[ng++] = c;
        }
        for (uint32_t i = 0; i < ng; i++)
            conn_free(w, gone[i], "user-revoked", true, true);
        revoked = ng;
        free(gone);
    }
    for (uint32_t i = 0; (r->op == CTL_CONNS || r->op == CTL_KILL) && i < w->timers.n; i++) {     /* every open connection has a timer */
        conn *c = conn_of(w->timers.a[i]);
        if (r->op == CTL_CONNS) {
            if (spliced_moved(w, c))            /* what the kernel moved until now: in the line */
                bytes_flush(w, c);
            conn_line(w, c, &mine, r->web);
        } else if (c->id == r->id) {
            conn_free(w, c, "killed", true, true);
            found = true;
            break;
        }
    }
    pthread_mutex_lock(&g_ctl_lock);
    if (r->op == CTL_CONNS) {
        if (mine.failed)
            r->out->failed = true;
        else if (mine.len)
            sbuf_add(r->out, mine.p, mine.len);
    }
    r->found = r->found || found;
    r->revoked += revoked;
    r->done++;
    pthread_cond_broadcast(&g_ctl_cond);
    pthread_mutex_unlock(&g_ctl_lock);
    sbuf_free(&mine);
}

/* Hand r to every worker and wait for all answers (a worker that exited answers nothing).
 * False when the workers are gone (titer is stopping). */
static bool ctl_all(ctl_req *r)
{
    pthread_mutex_lock(&g_ctl_one);
    if (!g_w) {
        pthread_mutex_unlock(&g_ctl_one);
        return false;
    }
    r->done = 0;
    for (uint32_t i = 0; i < g_nw; i++) {
        atomic_store(&g_w[i].req, r);
        evq_wake(g_w[i].wake);
    }
    uint32_t gone = 0;
    pthread_mutex_lock(&g_ctl_lock);
    while (r->done + gone < g_nw) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 100000000;
        if (ts.tv_nsec >= 1000000000) {
            ts.tv_sec++;
            ts.tv_nsec -= 1000000000;
        }
        pthread_cond_timedwait(&g_ctl_cond, &g_ctl_lock, &ts);
        for (uint32_t i = 0; i < g_nw; i++) {           /* exited without taking it: take it back */
            ctl_req *exp = r;                           /* (a worker that took it answers before exiting) */
            if (atomic_load(&g_w[i].exited) && atomic_compare_exchange_strong(&g_w[i].req, &exp, NULL))
                gone++;
        }
    }
    pthread_mutex_unlock(&g_ctl_lock);
    pthread_mutex_unlock(&g_ctl_one);
    return true;
}

bool proxy_conns(sbuf *out, bool web)
{
    ctl_req r = { .op = CTL_CONNS, .out = out, .web = web };
    return ctl_all(&r) && !out->failed;
}

bool proxy_kill(uint64_t id)
{
    ctl_req r = { .op = CTL_KILL, .id = id };
    return ctl_all(&r) && r.found;
}

uint32_t proxy_revoke_users(const px_users *users)
{
    ctl_req r = { .op = CTL_REVOKE, .users = users };
    return ctl_all(&r) ? r.revoked : 0;
}

static atomic_uint_fast64_t g_id_ceiling;   /* the old process of an upgrade: the new one's first id (0: none) */
static atomic_int_fast64_t g_started;        /* when the service started (seconds since the epoch), 0: not yet read */

uint64_t proxy_next_id(void)
{
    uint64_t id = atomic_fetch_add(&g_next_id, 1) + 1, ceil = atomic_load(&g_id_ceiling);
    if (ceil && id == ceil)
        log_warn("connection ids from %llu on are also those of the new titer of the binary upgrade",
                 (unsigned long long)id);
    return id;
}

uint64_t proxy_ids_handover(void)
{
    uint64_t first = atomic_load(&g_next_id) + 1 + PROXY_ID_GAP;
    atomic_store(&g_id_ceiling, first);
    return first;
}

void proxy_ids_handover_failed(void) { atomic_store(&g_id_ceiling, 0); }

void proxy_ids_continue(uint64_t first, int64_t started)
{
    if (first)
        atomic_store(&g_next_id, first - 1);
    if (started > 0)
        atomic_store(&g_started, started);
}

int64_t proxy_started(void)
{
    int_fast64_t v = atomic_load(&g_started), now;
    if (!v && !atomic_compare_exchange_strong(&g_started, &v, now = (int_fast64_t)time(NULL)))
        return v;                               /* set by another thread meanwhile */
    return v ? v : now;
}

void proxy_drain(uint64_t timeout_ms)
{
    const config *lc = live_acquire();          /* the bound of a SIGTERM during the drain (proxy_term) */
    atomic_store(&g_drain_cap, lc ? lc->drain_timeout_ms : 0);
    live_release(lc);
    atomic_store(&g_drain_deadline, timeout_ms ? mono_ms() + timeout_ms : 0);
    if (atomic_exchange(&g_draining, true))
        return;
    sysd_notify("STOPPING=1");
    log_info("draining: no new connections; titer exits when the open ones have ended%s",
             timeout_ms ? " or at the deadline" : "");
    dns_drain(atomic_load(&g_drain_deadline));
    quic_drain(atomic_load(&g_drain_deadline));
    pthread_mutex_lock(&g_ctl_one);
    for (uint32_t i = 0; g_w && i < g_nw; i++) {
        evq_wake(g_w[i].wake);
    }
    pthread_mutex_unlock(&g_ctl_one);
}

/* Draining: close the listeners once; true when this worker is done. */
static bool drained(worker *w)
{
    if (!w->draining) {
        pthread_mutex_lock(&g_ls_lock);
        for (uint32_t j = 0; j < w->n_ls; j++) {
            evq_del(w->ep, w->ls[j].fd);                        /* a shared socket stays open */
            close(w->ls[j].fd);
            w->ls[j].fd = -1;
        }
        pthread_mutex_unlock(&g_ls_lock);
        w->draining = true;
    }
    uint64_t dl = atomic_load(&g_drain_deadline);
    if (dl && w->now_ms >= dl) {
        uint32_t cut = 0;
        for (; theap_top(&w->timers); cut++)
            conn_free(w, conn_of(theap_top(&w->timers)), "drained", true, true);
        atomic_fetch_add(&g_drain_cut, cut);    /* logged once by the main thread when the workers have ended */
    }
    return w->n_conns == 0;
}

/* ---- worker ------------------------------------------------------------- */
static void *worker_main(void *arg)
{
    worker *w = arg;
    evq_event ev[EV_BATCH];
    thread_signals();                           /* signals go to the main thread */
    tick(w);
    while (!atomic_load(&g_stop)) {
        int timeout = 1000;
        if (theap_top(&w->timers)) {
            uint64_t d = theap_top(&w->timers)->key;
            timeout = d <= w->now_ms ? 0 : d - w->now_ms < 1000 ? (int)(d - w->now_ms) : 1000;
        }
        if (w->resume_at && (int64_t)(w->resume_at - w->now_ms) < timeout)
            timeout = w->resume_at <= w->now_ms ? 0 : (int)(w->resume_at - w->now_ms);
        if (w->acc_n && (int64_t)(w->acc_at - w->now_ms) < timeout)
            timeout = w->acc_at <= w->now_ms ? 0 : (int)(w->acc_at - w->now_ms);
#ifdef RELAY_SPLICE
        if (w->n_conns && (int64_t)(w->splice_at - w->now_ms) < timeout)
            timeout = w->splice_at <= w->now_ms ? 0 : (int)(w->splice_at - w->now_ms);
#endif
        for (uint32_t j = 0; j < LIMIT_PARK && w->n_park; j++)
            if (w->park[j].until && (int64_t)(w->park[j].until - w->now_ms) < timeout)
                timeout = w->park[j].until <= w->now_ms ? 0 : (int)(w->park[j].until - w->now_ms);
        int n = evq_wait(w->ep, ev, EV_BATCH, timeout);
        tick(w);
        for (int i = 0; i < n; i++) {
            uint64_t t = EVQ_TAG(ev[i]);
            int side = (int)(t & TAG_BITS);
            if (side == SIDE_WAKE) {
                evq_wake_drain(w->wake_r);
                serve_req(w);
                for (res_job *j = resolve_take(&w->resq), *nx; j; j = nx) {
                    nx = j->next;
                    if (j->owner && j->udp)
                        udp_resolved(w, j->owner, j);
                    else if (j->owner)
                        resolved(w, j->owner, j);
                    else
                        free(j);                /* its connection is gone */
                }
                continue;
            }
            if (side == SIDE_LISTENER) {
                accept_all(w, (lsock *)(uintptr_t)(t & ~TAG_BITS));
                continue;
            }
            if (side == SIDE_UDP) {
                if (FEAT_socks)
                    udp_dest_read(w, (struct udp_dest *)(uintptr_t)(t & ~TAG_BITS));
                continue;
            }
            if (side == SIDE_LIMIT) {
                limit_wait_read(w, (limit_wait *)(uintptr_t)(t & ~TAG_BITS));
                continue;
            }
            conn *c = (conn *)(uintptr_t)(t & ~TAG_BITS);
            uint32_t e = ev[i].events;
            if (c->dead)                        /* closed earlier in this batch */
                continue;
            switch (c->state) {
            case CS_HELLO:
                if (side == SIDE_CLIENT)        /* an upstream connected for a CONNECT waits (EVQ_ET) */
                    hello_read(w, c, false);
                break;
            case CS_CLASSIFY:
                if (FEAT_classifier && side == SIDE_UPSTREAM)
                    classify_read(w, c);
                else if (e & (EVQ_HUP | EVQ_ERR))
                    conn_free(w, c, "client-closed", false, true);
                break;
            case CS_CONNECT:
            case CS_VIA:
                if (side == SIDE_UPSTREAM)
                    (!FEAT_via || c->state == CS_CONNECT) ? connected(w, c) : via_read(w, c);
                else if (e & (EVQ_HUP | EVQ_ERR))
                    conn_free(w, c, "client-closed", false, true);
                break;
            case CS_RELAY:
                /* a reset on a side that is not read now would otherwise go unseen (a side being read
                 * gives its last bytes first, then the error) */
                if ((e & EVQ_ERR) && !(c->ev[side] & EVQ_IN)) {
                    bool cl = side == SIDE_CLIENT;
                    int err = 0;
                    socklen_t el = sizeof err;
                    if (getsockopt(cl ? c->cfd : c->ufd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err) {
                        /* a server whose answer was all delivered, ended, and nothing waits for it
                         * has only ended (it resets a client that still talks); a client's reset
                         * ends the exchange early */
                        bool done = !cl && c->shut_c && !c->buf && !c->hold && !c->pend_cu;
#ifdef RELAY_SPLICE
                        done = done && !splice_waits(c);
#endif
                        errno = err;
                        conn_free(w, c, done ? "ok" : side_failed(cl), !done, !done);
                        break;
                    }
                }
                if (e & EVQ_IN)
                    c->ready[side] = true;
                relay(w, c);
                break;
            case CS_PXREQ:
                if (FEAT_httpproxy)
                    px_read(w, c, false);
                break;
            case CS_SOCKS:
                if (FEAT_socks)
                    sk_read(w, c, false);
                break;
            case CS_LINGER:
                if (side == SIDE_CLIENT)
                    linger_event(w, c);
                break;
            case CS_UDP:
                if (FEAT_socks && side == SIDE_UPSTREAM)
                    udp_client_read(w, c);
                else if (FEAT_socks)
                    udp_control_read(w, c);
                break;
            case CS_RESOLVE:
                /* the end of an upstream connected for a CONNECT: decided() connects again */
                if ((e & (EVQ_HUP | EVQ_ERR)) && !(side == SIDE_UPSTREAM && c->preconn))
                    conn_free(w, c, "client-closed", false, true);
                break;
            }
        }
        expire(w);
        if (w->n_park)
            limit_wait_expire(w, false);
        splice_pass(w);
        acct_pass(w);
        accept_resume(w);
        serve_req(w);                           /* also when the wake-up came in an earlier batch */
        bool done = atomic_load(&g_draining) && drained(w);
        reap(w);
        if (done)
            break;
    }
    limit_wait_expire(w, true);                 /* clients waited for get their answer now */
    for (uint32_t i = 0; i < w->acc_n; i++)     /* the list goes: a connection freed later names no place in it */
        if (w->acc[i])
            w->acc[i]->aidx = 0;
    free(w->acc);
    w->acc = NULL;
    w->acc_n = w->acc_cap = 0;
    atomic_store(&w->exited, true);
    evq_wake(g_main_wake);
    return NULL;
}

/* ---- setup -------------------------------------------------------------- */
static const config *g_check_cfg;      /* for proxy_check_rules on reloads */

bool proxy_check_supported(const config *c, char *err, size_t errlen)
{
    g_check_cfg = c;
    ruleset *rs = rules_acquire();
    bool ok = proxy_check_rules(rs, err, errlen);
    rules_release(rs);
    return ok;
}

#ifdef __OpenBSD__
/* OpenBSD: a mark is the routing table of the connection (SO_RTABLE): the pledge must have kept "wroute" (else the
 * kernel ends titer at the call) and the table must exist (else every connect fails); a table is probed on a socket
 * of its own, as the kernel answers EINVAL for one that does not exist (route -T, rdomain(4)) */
bool proxy_rtable_ok(uint32_t t, char *err, size_t errlen)
{
    if (!seccomp_route_ok())
        return snprintf(err, errlen, "'mark' needs the pledge promise \"wroute\", which titer keeps only when the rules "
                        "it starts with use a mark"), false;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return true;                            /* not known here: the connect reports it */
    int v = (int)t, r = setsockopt(fd, SOL_SOCKET, SO_RTABLE, &v, sizeof v), e = errno;
    close(fd);
    if (r != 0 && e == EINVAL)
        return snprintf(err, errlen, "mark %u: on OpenBSD mark is the routing table of the connection, and this system "
                        "has no table %u (route -T %u)", t, t, t), false;
    return true;
}
#endif

bool proxy_check_rules(const ruleset *rs, char *err, size_t errlen)
{
    bool ok = true;
    if (rs) {
        for (size_t i = 0; i < rules_count(rs) && ok; i++) {
            const rule_t *r = rules_get(rs, i);
#ifdef __linux__
            if (r->has_mark && !priv_has_cap(CAP_NET_ADMIN)) {
                snprintf(err, errlen, "%s: 'mark' needs CAP_NET_ADMIN, which titer does not have (with 'user', "
                         "titer keeps it only when the rules it starts with use a mark)", rules_origin(rs, r));
                ok = false;
            }
#elif defined(__OpenBSD__)
            if (r->has_mark) {
                char why[200];
                if (!proxy_rtable_ok(r->mark, why, sizeof why)) {
                    snprintf(err, errlen, "%s: %s", rules_origin(rs, r), why);
                    ok = false;
                }
            }
            if (ok && r->dev[0] && !seccomp_route_dev_ok()) {
                snprintf(err, errlen, "%s: 'dev' needs the pledge promises \"route\" and \"wroute\", which titer keeps "
                         "only when the rules it starts with use a dev", rules_origin(rs, r));
                ok = false;
            }
#endif   /* elsewhere the rules refuse a mark (rules.c) */
            if (ok && r->bind_classifier && g_check_cfg && !g_check_cfg->classifier[0]) {
                snprintf(err, errlen, "%s: 'bind classifier' needs a classifier (the 'classifier' directive)",
                         rules_origin(rs, r));
                ok = false;
            }
        }
    }
    return ok;
}

static int open_listener(const listener_cfg *l, char *err, size_t errlen)
{
    char a[64];
    sockaddr_format(&l->addr, a, sizeof a);
    int fd = socket(l->addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(err, errlen, "listen %s: socket: %s", a, strerror(errno));
        return -1;
    }
    int one = 1, zero = 0;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#if defined(__linux__) || defined(__FreeBSD__)
#ifdef __FreeBSD__
    /* FreeBSD's SO_REUSEPORT lets sockets share a port without spreading the connections; SO_REUSEPORT_LB
     * spreads them over the group as Linux's does */
#define TITER_REUSEPORT SO_REUSEPORT_LB
#else
#define TITER_REUSEPORT SO_REUSEPORT
#endif
    if (setsockopt(fd, SOL_SOCKET, TITER_REUSEPORT, &one, sizeof one) != 0) {
        snprintf(err, errlen, "listen %s: %s: %s", a, TITER_REUSEPORT == SO_REUSEPORT ? "SO_REUSEPORT" :
                 "SO_REUSEPORT_LB", strerror(errno));
        close(fd);
        return -1;
    }
#endif
    if (l->addr.ss_family == AF_INET6) {
        /* "*:PORT" means IPv4 and IPv6; an explicit [::] or IPv6 address means IPv6 only,
         * so that "0.0.0.0:P" and "[::]:P" can be configured side by side */
        const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&l->addr;
        bool any = IN6_IS_ADDR_UNSPECIFIED(&a6->sin6_addr) && l->dual_stack;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, any ? &zero : &one, sizeof one);
    }
#ifdef IP_TRANSPARENT
    if (l->mode == LM_TPROXY &&
        setsockopt(fd, l->addr.ss_family == AF_INET ? SOL_IP : SOL_IPV6,
                   l->addr.ss_family == AF_INET ? IP_TRANSPARENT : IPV6_TRANSPARENT, &one, sizeof one) != 0) {
        snprintf(err, errlen, "listen %s: tproxy needs CAP_NET_ADMIN (IP_TRANSPARENT): %s", a, strerror(errno));
        close(fd);
        return -1;
    }
#endif
    /* elsewhere (OpenBSD) a tproxy listener is an ordinary socket that a pf divert-to rule sends the
     * connections to, as a transparent one */
    if (priv_bind(fd, (const struct sockaddr *)&l->addr, l->addr_len) != 0) {
        snprintf(err, errlen, "listen %s: bind: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
    if (listen(fd, (int)l->backlog) != 0) {
        snprintf(err, errlen, "listen %s: %s", a, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static uint32_t worker_count(const config *c)
{
    if (c->workers)
        return c->workers;
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n < 1 ? 1 : n > MAX_WORKERS ? MAX_WORKERS : (uint32_t)n;
}

/* Worker i's share of listener j: a socket of its own (k = 0 handed over), every socket r with
 * r % workers == i (k >= workers), or else socket i % k, shared. */
static bool listener_add(worker *w, uint32_t i, uint32_t j, uint32_t k, const sysd_sock *h, size_t nh,
                         const config *c, char *err, size_t errlen)
{
    if (c->listeners[j].mode == LM_DNS || c->listeners[j].mode == LM_QUIC)   /* dns.c, quicrelay.c */
        return true;
    if (!k) {
        lsock *l = &w->ls[w->n_ls++];
#ifdef __linux__
        *l = (lsock){ .fd = open_listener(&c->listeners[j], err, errlen), .index = j, .own = true };
#elif defined(__FreeBSD__)
        /* a socket of its own in the port's SO_REUSEPORT_LB group, as on Linux; "*:PORT": its IPv4 one too */
        (void)i;
        *l = (lsock){ .fd = open_listener(&c->listeners[j], err, errlen), .index = j, .own = true };
        listener_cfg v4;
        if (l->fd >= 0 && listener_v4_twin(&c->listeners[j], &v4)) {
            l = &w->ls[w->n_ls++];
            *l = (lsock){ .fd = open_listener(&v4, err, errlen), .index = j, .own = true, .v4 = true };
        }
#else
        /* SO_REUSEPORT does not spread connections over the sockets of a port here: one socket, which
         * every worker waits on (the first worker opens it, the others take copies) */
        static int first[CFG_MAX_LISTENERS], first4[CFG_MAX_LISTENERS];
        int fd = i == 0 ? (first[j] = open_listener(&c->listeners[j], err, errlen)) : fcntl(first[j], F_DUPFD_CLOEXEC, 3);
        if (fd < 0 && i > 0)
            snprintf(err, errlen, "listen: a copy of a listening socket: %s", strerror(errno));
        *l = (lsock){ .fd = fd, .index = j, .own = i == 0, .shared = g_nw > 1 };
        listener_cfg v4;
        if (fd >= 0 && listener_v4_twin(&c->listeners[j], &v4)) {    /* "*:PORT": IPv4 on a socket of its own */
            l = &w->ls[w->n_ls++];
            fd = i == 0 ? (first4[j] = open_listener(&v4, err, errlen)) : fcntl(first4[j], F_DUPFD_CLOEXEC, 3);
            if (fd < 0 && i > 0)
                snprintf(err, errlen, "listen: a copy of a listening socket: %s", strerror(errno));
            *l = (lsock){ .fd = fd, .index = j, .own = i == 0, .shared = g_nw > 1, .v4 = true };
        }
#endif
        return l->fd >= 0;
    }
    for (size_t s = 0, r = 0; s < nh; s++) {
        if (h[s].listener != j)
            continue;
        if (k >= g_nw ? r % g_nw == i : r == i % k) {
            lsock *l = &w->ls[w->n_ls++];
            *l = (lsock){ .fd = fcntl(h[s].fd, F_DUPFD_CLOEXEC, 3), .index = j, .own = k >= g_nw || i < k,
                          .shared = k < g_nw };
            if (l->fd < 0) {
                snprintf(err, errlen, "listen: a socket handed over: %s", strerror(errno));
                return false;
            }
        }
        r++;
    }
    return true;
}

static void shared_apply(const config *c)
{
    lb_params lp = { .rise = c->health_rise, .fall = c->health_fall, .retry_ms = c->health_interval_ms,
                     .active_checks = c->health_check != HC_OFF };
    lb_init(&lp);
}

bool proxy_listen(const config *c, const sysd_sock *handed, size_t n_handed, char *err, size_t errlen)
{
    g_cfg = c;
    uint32_t rnd;
    if (!random_bytes(&rnd, sizeof rnd))
        rnd = (uint32_t)time(NULL) ^ ((uint32_t)getpid() << 16);
    snprintf(g_self_rand, sizeof g_self_rand, "titer-%08x", rnd);
    g_nw = worker_count(c);
    g_w = calloc(g_nw, sizeof *g_w);
    if (!g_w) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    int mw[2];
    if (evq_wake_open(mw) != 0) {
        snprintf(err, errlen, "%s: %s", EVQ_WAKE_CALL, strerror(errno));
        return false;
    }
    g_main_wake_r = mw[0];
    g_main_wake = mw[1];
    uint32_t k[CFG_MAX_LISTENERS] = { 0 };          /* sockets handed over, per listener */
    for (size_t s = 0; s < n_handed; s++)
        k[handed[s].listener]++;
    /* Each worker picks the local ports of its upstream connects from a share of the system's range, so
     * that workers connecting to the same upstream do not contend in the kernel's port search; a worker
     * whose share is used up for a destination falls back to the whole range (see connect_upstream). */
    unsigned plo = 0, phi = 0;
#ifdef __linux__
    FILE *pr = fopen("/proc/sys/net/ipv4/ip_local_port_range", "re");
    if (pr) {
        if (fscanf(pr, "%u %u", &plo, &phi) != 2)
            plo = phi = 0;
        fclose(pr);
    }
#endif
    uint32_t share = g_nw > 1 && phi > plo ? (phi - plo + 1) / g_nw : 0;
    for (uint32_t i = 0; i < g_nw; i++) {
        worker *w = &g_w[i];
        w->ep = w->wake = w->wake_r = -1;
        if (share >= 1024)                          /* else too few ports per worker: the whole range */
            w->port_range = (plo + (i + 1) * share - 1) << 16 | (plo + i * share);
        uint32_t m = 0;
        for (uint32_t j = 0; j < c->n_listeners; j++)
#ifdef __linux__
            m += k[j] >= g_nw ? (k[j] - i + g_nw - 1) / g_nw : 1;
#else
            m += k[j] >= g_nw ? (k[j] - i + g_nw - 1) / g_nw : 2;     /* (2: room for an IPv4 twin) */
#endif
        w->ls = calloc(m, sizeof *w->ls);
        if (!w->ls) {
            snprintf(err, errlen, "out of memory");
            return false;
        }
        for (uint32_t j = 0; j < c->n_listeners; j++)
            if (!listener_add(w, i, j, k[j], handed, n_handed, c, err, errlen))
                return false;
        /* here, not in proxy_run: the admin thread (started in between) may wake the workers at once */
        int wk[2] = { -1, -1 };
        w->ep = evq_open();
        if (w->ep < 0 || evq_wake_open(wk) != 0 || evq_add(w->ep, wk[0], EVQ_IN, SIDE_WAKE) != 0) {
            snprintf(err, errlen, EVQ_OPEN_CALL ": %s", strerror(errno));
            evq_wake_close(wk);
            return false;
        }
        w->wake_r = wk[0];
        w->wake = wk[1];
        pthread_mutex_init(&w->resq.mu, NULL);
        w->resq.wake = w->wake;
        for (uint32_t j = 0; j < w->n_ls; j++)
            listener_watch(w, &w->ls[j]);
    }
    for (size_t s = 0; s < n_handed; s++)
        close(handed[s].fd);                            /* the workers have their copies */
    if (!(g_climit = climit_new(c->max_connections_per_client, c->max_connections)) || (FEAT_ratelimit && !(g_rl = rl_table_new()))) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    if (FEAT_classifier && c->classifier[0] && !(g_ccache = calloc(CCACHE, sizeof *g_ccache))) {
        snprintf(err, errlen, "out of memory");
        return false;
    }
    shared_apply(c);
    return true;
}

void proxy_free(void)
{
    climit_free(g_climit);
    g_climit = NULL;
    if (FEAT_ratelimit)
        rl_table_free(g_rl);
    g_rl = NULL;
    free(g_ccache);
    g_ccache = NULL;
}

bool proxy_reconfigure(const config *c, char *err, size_t errlen)
{
    if (!g_climit)                              /* the workers have ended (titer stops): nothing to apply */
        return true;
    shared_apply(c);
    if (!climit_set(g_climit, c->max_connections_per_client, c->max_connections)) {
        snprintf(err, errlen, "max_connections_per_client: out of memory; the previous limit stays");
        return false;
    }
    return true;
}

void proxy_upgrade(void)
{
    atomic_store(&g_upgrade_req, true);
    if (g_main_wake >= 0) {
        evq_wake(g_main_wake);
    }
}

/* SIGUSR2: hand every listening socket to a new process, once each (a shared one from its first holder). */
static void upgrade_begin(const config *c)
{
    size_t max = 3 * CFG_MAX_LISTENERS, n = 0;          /* room for the dns and quic listeners' sockets */
    for (uint32_t i = 0; i < g_nw; i++)
        max += g_w[i].n_ls;
    int *fds = malloc(max * sizeof *fds);
    if (!fds) {
        log_error("upgrade: out of memory");
        return;
    }
    pthread_mutex_lock(&g_ls_lock);                 /* until the new process has its copies */
    for (uint32_t i = 0; i < g_nw; i++)
        for (uint32_t j = 0; j < g_w[i].n_ls; j++)
            if (g_w[i].ls[j].own && g_w[i].ls[j].fd >= 0)
                fds[n++] = g_w[i].ls[j].fd;
    dns_lock(true);                                 /* a drain closes them, not while they are handed over */
    quic_lock(true);
    n += dns_fds(fds + n, 2 * CFG_MAX_LISTENERS);
    n += quic_fds(fds + n, CFG_MAX_LISTENERS);
    if (atomic_load(&g_stop) || atomic_load(&g_draining))  /* a drain may have closed some already */
        log_warn("upgrade: titer is %s; no upgrade", atomic_load(&g_stop) ? "stopping" : "draining");
    else
        upgrade_start(c, fds, n);
    quic_lock(false);
    dns_lock(false);
    pthread_mutex_unlock(&g_ls_lock);
    free(fds);
}

bool proxy_term(void)
{
    if (!atomic_load(&g_draining) || atomic_exchange(&g_term_seen, true))
        return false;
    uint64_t dl = atomic_load(&g_drain_deadline), cap = atomic_load(&g_drain_cap), now = mono_ms();
    if (cap && (!dl || dl > now + cap))
        dl = now + cap;
    if (!dl)                            /* a drain without an end: SIGTERM stops as before */
        return false;
    atomic_store(&g_drain_deadline, dl);
    dns_drain(dl);
    quic_drain(dl);
    atomic_store(&g_term_note, dl > now ? dl - now : 1);
    for (uint32_t i = 0; i < g_nw; i++)         /* each worker sees the deadline at once */
        if (g_w && g_w[i].wake >= 0) {
            evq_wake(g_w[i].wake);
        }
    evq_wake(g_main_wake);
    return true;
}

void proxy_stop(void)
{
    atomic_store(&g_stop, true);
    dns_halt();
    quic_halt();
    for (uint32_t i = 0; i < g_nw; i++)
        if (g_w && g_w[i].wake >= 0) {
            evq_wake(g_w[i].wake);
        }
    evq_wake(g_main_wake);   /* the main thread logs the signal's sender */
}

void proxy_signal_from(int sig, int code, int pid, unsigned uid)
{
    atomic_store(&g_sig_code, code);
    atomic_store(&g_sig_pid, pid);
    atomic_store(&g_sig_uid, uid);
    atomic_store(&g_sig_no, sig);
}

/* the sender of a stop signal, once: when titer stops (proxy_stop), or a SIGTERM lets a drain go on (g_term_note
 * set at the same wake); a sender seen before either is left for the wake that follows */
static void signal_note(bool term_note)
{
    bool stop = atomic_load(&g_stop);
    if (!stop && !term_note)
        return;
    int sig = atomic_exchange(&g_sig_no, 0);
    if (!sig)
        return;
    int code = atomic_load(&g_sig_code);
    const char *name = sig == SIGINT ? "SIGINT" : "SIGTERM", *what = stop ? ": stopping" : "";
    /* sent by a process: kill(2), sigqueue(3), tkill(2) and the like. Linux's codes for them are 0 and below
     * (SI_USER 0, SI_QUEUE -1, SI_TKILL -6), FreeBSD's are positive (SI_USER 0x10001, SI_QUEUE 0x10002, SI_LWP for
     * thr_kill(2)): each system's names are compared */
#ifdef __linux__
    bool user = code <= 0;
#else
    bool user = code == SI_USER || code == SI_QUEUE;
#ifdef SI_LWP
    user = user || code == SI_LWP;
#endif
#endif
#ifndef __linux__
    /* OpenBSD fills no sender into the siginfo of kill(2): code SI_USER with pid and uid 0 */
    if (user && !atomic_load(&g_sig_pid))
        log_info("%s from a process (the system does not name it)%s", name, what);
    else
#endif
    if (user)
        log_info("%s from pid %d (uid %u)%s", name, atomic_load(&g_sig_pid), atomic_load(&g_sig_uid), what);
    else                                /* SI_KERNEL: a terminal's interrupt key, or the kernel itself */
        log_info("%s from the kernel (a terminal's interrupt key, or no process)%s", name, what);
}

int proxy_run(const config *c)
{
    for (uint32_t i = 0; i < g_nw; i++)
        if (pthread_create(&g_w[i].th, NULL, worker_main, &g_w[i]) != 0) {
            log_error("cannot start worker %u", i);
            proxy_stop();
            g_nw = i;
            break;
        }
    if (!health_start(c))
        log_error("cannot start the health checker; upstreams are judged by real connections only");
#if FEAT_firewall
    if (!fwlog_start())
        log_error("cannot start the reader of the forward drops; firewall_forward deny drops are not counted");
#endif
    log_info("started %u worker(s), %u listener(s)", g_nw, c->n_listeners);
    bool upgraded = upgrade_inherited();        /* upgrade_ready forgets it */
    upgrade_ready();
    /* the main thread: joins the workers as they exit, starts a binary upgrade when asked, and is
     * the watchdog: alive when every worker that still runs answers a ping (a worker stuck in a
     * loop or a lock answers nothing, and systemd restarts titer) */
    uint64_t wd = sysd_watchdog_ms(), next = wd ? mono_ms() + wd : 0;
    if (wd > 1000 && upgraded)          /* the titer before may be one that did not start the watchdog's time anew */
        next -= wd - 1000;
    for (uint32_t joined = 0; joined < g_nw;) {
        uint64_t now = mono_ms(), left = upgrade_left_ms();
        uint64_t t = next ? (next > now ? next - now : 0) : UINT64_MAX;
        if (left && left < t)
            t = left;
        struct pollfd p[2] = { { .fd = g_main_wake_r, .events = POLLIN }, { .fd = upgrade_fd(), .events = POLLIN } };
        poll(p, 2, t > INT_MAX ? (t == UINT64_MAX ? -1 : INT_MAX) : (int)t);
        evq_wake_drain(g_main_wake_r);
        const config *lc = live_acquire();             /* upgrade_timeout, drain_timeout as reloaded */
        atomic_store(&g_drain_cap, lc ? lc->drain_timeout_ms : 0);
        uint64_t note = atomic_exchange(&g_term_note, 0);
        signal_note(note != 0);
        if (note)
            log_info("SIGTERM during the drain: titer exits when the open connections have ended, at the latest "
                     "in %llu.%03llu s (a second SIGTERM, or SIGINT, stops at once)",
                     (unsigned long long)(note / 1000), (unsigned long long)(note % 1000));
        if (atomic_exchange(&g_upgrade_req, false))
            upgrade_begin(lc);
        if (upgrade_fd() >= 0)
            upgrade_check(lc);
        live_release(lc);
        while (joined < g_nw && atomic_load(&g_w[joined].exited))
            pthread_join(g_w[joined++].th, NULL);
        if (next && mono_ms() >= next && joined < g_nw) {
            ctl_req ping = { .op = CTL_PING };
            if (ctl_all(&ping))
                sysd_notify("WATCHDOG=1");
            next = mono_ms() + wd;
        }
    }
    unsigned cut = atomic_load(&g_drain_cut);
    if (cut)
        log_info("drain: the deadline has passed; %u connection(s) still open closed (access log result drained)", cut);
    signal_note(false);                 /* the workers may have ended before the main thread woke */
    upgrade_abort();
    health_stop();
#if FEAT_firewall
    fwlog_stop();
#endif
    resolve_stop();                     /* nothing is delivered to the workers from now on */
    /* the stop signals' handler (proxy_stop) reads g_w: not while it is taken apart */
    sigset_t stops, old;
    sigemptyset(&stops);
    sigaddset(&stops, SIGTERM);
    sigaddset(&stops, SIGINT);
    sigaddset(&stops, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &stops, &old);
    pthread_mutex_lock(&g_ctl_one);                     /* titerctl calls see either all of g_w or none */
    /* close everything that is still open */
    for (uint32_t i = 0; i < g_nw; i++) {
        worker *w = &g_w[i];
        while (theap_top(&w->timers))
            conn_free(w, conn_of(theap_top(&w->timers)), "shutdown", true, true);
        reap(w);
        rules_release(w->rs);
        live_release(w->cfg);
        for (uint32_t j = 0; j < w->n_ls; j++)
            if (w->ls[j].fd >= 0)
                close(w->ls[j].fd);
        free(w->ls);
        theap_free(&w->timers);
        hold_pool_free(w);
        close(w->ep);
        evq_wake_close((int[2]){ w->wake_r, w->wake });
    }
    pthread_mutex_lock(&g_tot);                 /* the workers' totals stay in the metrics */
    for (uint32_t i = 0; i < g_nw; i++) {
        atomic_fetch_add(&st_up, atomic_load(&g_w[i].m_up));
        atomic_fetch_add(&st_down, atomic_load(&g_w[i].m_down));
    }
    worker *gone = g_w;
    g_w = NULL;
    pthread_mutex_unlock(&g_tot);
    free(gone);
    evq_wake_close((int[2]){ g_main_wake_r, g_main_wake });
    g_main_wake = g_main_wake_r = -1;
    pthread_mutex_unlock(&g_ctl_one);
    pthread_sigmask(SIG_SETMASK, &old, NULL);
    log_info("stopped");
    return 0;
}

const char *proxy_self_name(void)
{
    return self_name();
}

void proxy_roles(const char *roles[PROXY_ROLES], size_t *n)
{
    static const char *const names[PROXY_ROLES] = { "transparent", "tproxy", "reverse", "proxy", "socks", "sni", "dns", "quic" };
    unsigned seen = 0;
    *n = 0;
    for (uint32_t i = 0; g_cfg && i < g_cfg->n_listeners; i++) {
        unsigned m = g_cfg->listeners[i].mode;
        if (m < PROXY_ROLES && !(seen & 1u << m)) {
            seen |= 1u << m;
            roles[(*n)++] = names[m];
        }
    }
}

void proxy_get_stats(proxy_stats *s)
{
    s->accepted = atomic_load(&st_accepted);
    s->active = atomic_load(&st_active);
    s->refused_limit = atomic_load(&st_refused_limit);
    s->refused_loop = atomic_load(&st_refused_loop);
    s->denied = atomic_load(&st_denied);
    for (int i = 0; i < DA_N; i++)
        s->deny_answer[i] = atomic_load(&st_deny_ans[i]);
    for (int i = 0; i < EA_N; i++)
        s->error_answer[i] = atomic_load(&st_err_ans[i]);
    for (int i = 0; i < PG_N; i++)
        for (int t = 0; t < 2; t++)
            s->ipages[i][t] = atomic_load(&st_ipages[i][t]);
    for (int i = 0; i < DPF_N; i++)
        s->ipage_fail[i] = atomic_load(&st_ipage_fail[i]);
    s->closed = atomic_load(&st_closed);
    for (int i = 0; i < SKV_5; i++)
        s->socks[i] = atomic_load(&st_socks[i]);
    pthread_mutex_lock(&g_tot);                 /* the workers' totals, or (after the stop) what they left */
    s->bytes_up = atomic_load(&st_up);
    s->bytes_down = atomic_load(&st_down);
    for (uint32_t i = 0; g_w && i < g_nw; i++) {
        s->bytes_up += atomic_load_explicit(&g_w[i].m_up, memory_order_relaxed);
        s->bytes_down += atomic_load_explicit(&g_w[i].m_down, memory_order_relaxed);
    }
    pthread_mutex_unlock(&g_tot);
}
