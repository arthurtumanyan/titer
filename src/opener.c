/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer-opener's records (both sides) and titer's client of it (OpenBSD): titer-opener(8) */
#include <string.h>

#include "opener.h"

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)(v >> 16)); put16(p + 2, (uint16_t)v); }
static uint16_t get16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)get16(p) << 16 | get16(p + 2); }

static bool zero(const uint8_t *p, size_t n)
{
    while (n--)
        if (*p++)
            return false;
    return true;
}

void opener_req_encode(const opener_req *q, uint8_t out[OPENER_REQ_LEN])
{
    memset(out, 0, OPENER_REQ_LEN);
    memcpy(out, "TOP1", 4);
    put16(out + 4, q->op);
    out[6] = q->fam;
    put32(out + 8, q->id);
    memcpy(out + 12, q->local, 16);
    put16(out + 28, q->lport);
    memcpy(out + 30, q->peer, 16);
    put16(out + 46, q->pport);
}

bool opener_req_decode(const uint8_t *in, size_t n, opener_req *q)
{
    if (n != OPENER_REQ_LEN || memcmp(in, "TOP1", 4) || in[7])
        return false;
    memset(q, 0, sizeof *q);
    q->op = get16(in + 4);
    q->fam = in[6];
    q->id = get32(in + 8);
    if (q->op == OPENER_HELLO)                  /* no family, no address, no port */
        return q->fam == 0 && zero(in + 12, 36);
    if (q->op != OPENER_UDP_REPLY || (q->fam != 4 && q->fam != 6))
        return false;
    if (q->fam == 4 && (!zero(in + 16, 12) || !zero(in + 34, 12)))
        return false;                           /* an IPv4 address in the first 4 bytes, the rest 0 */
    memcpy(q->local, in + 12, 16);
    q->lport = get16(in + 28);
    memcpy(q->peer, in + 30, 16);
    q->pport = get16(in + 46);
    return true;
}

void opener_rep_encode(const opener_rep *r, uint8_t out[OPENER_REP_LEN])
{
    memset(out, 0, OPENER_REP_LEN);
    memcpy(out, "TOR1", 4);
    put16(out + 4, r->op);
    put32(out + 8, r->id);
    put32(out + 12, (uint32_t)r->error);
    out[16] = r->version;
    out[17] = r->nports;
}

bool opener_rep_decode(const uint8_t *in, size_t n, opener_rep *r)
{
    if (n != OPENER_REP_LEN || memcmp(in, "TOR1", 4) || !zero(in + 6, 2) || !zero(in + 18, 2))
        return false;
    r->op = get16(in + 4);
    r->id = get32(in + 8);
    r->error = (int32_t)get32(in + 12);
    r->version = in[16];
    r->nports = in[17];
    return r->error >= 0 && r->nports <= OPENER_PORTS;
}

#if defined(__OpenBSD__) && !defined(OPENER_RECORDS_ONLY)     /* titer-opener links the records only */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "log.h"
#include "util.h"

#define OPENER_WAIT_MS 250                      /* one request's deadline */
#define OPENER_RETRY_MS 1000                    /* a connection tried again at most once a second */

static uint64_t mono_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_fd = -1;
static uint32_t g_id;
static uint64_t g_tried_ms, g_logged_ms;

static void drop(void)
{
    if (g_fd >= 0)
        close(g_fd);
    g_fd = -1;
}

static void close_fds(const struct msghdr *m)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR(m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            for (size_t i = 0; i < (c->cmsg_len - CMSG_LEN(0)) / sizeof(int); i++) {
                int fd;
                memcpy(&fd, CMSG_DATA(c) + i * sizeof(int), sizeof fd);
                close(fd);
            }
}

/* One record of exactly len bytes within the deadline, and the descriptor it carries (*fd; -1 when none). Any other
 * record, a truncated one, more than one descriptor: false, every descriptor closed. */
static bool read_record(uint8_t *buf, size_t len, int *fd, uint64_t deadline)
{
    *fd = -1;
    for (;;) {
        uint64_t now = mono_ms();
        if (now >= deadline)
            return errno = ETIMEDOUT, false;
        struct pollfd p = { g_fd, POLLIN, 0 };
        int r = poll(&p, 1, (int)(deadline - now));
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return errno = r == 0 ? ETIMEDOUT : errno, false;
        break;
    }
    uint8_t tmp[64];
    union {
        uint8_t b[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } ctl;
    struct iovec iov = { tmp, len + 1 };
    struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1, .msg_control = ctl.b, .msg_controllen = sizeof ctl.b };
    ssize_t n = recvmsg(g_fd, &m, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    if (n < 0)
        return false;
    int got = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c))
        if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS)
            got += (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
    if ((size_t)n != len || (m.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) || got > 1) {
        close_fds(&m);
        return errno = EPROTO, false;
    }
    if (got == 1)
        memcpy(fd, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof *fd);
    memcpy(buf, tmp, len);
    return true;
}

/* q sent, its reply read (the same op and id): *r and, when want, the one descriptor in *fd */
static bool transact(opener_req *q, opener_rep *r, int *fd, bool want)
{
    uint8_t b[OPENER_REQ_LEN], rb[OPENER_REP_LEN];
    q->id = ++g_id;
    opener_req_encode(q, b);
    *fd = -1;
    uint64_t deadline = mono_ms() + OPENER_WAIT_MS;
    if (send(g_fd, b, sizeof b, MSG_DONTWAIT | MSG_NOSIGNAL) != (ssize_t)sizeof b)
        return false;
    int got;
    if (!read_record(rb, sizeof rb, &got, deadline))
        return false;
    if (!opener_rep_decode(rb, sizeof rb, r) || r->op != q->op || r->id != q->id ||
        (got >= 0) != (want && r->error == 0)) {
        if (got >= 0)
            close(got);
        return errno = EPROTO, false;
    }
    *fd = got;
    return true;
}

static uint16_t g_ports[OPENER_PORTS];
static unsigned g_nports;

/* a connection and its HELLO; g_mu held */
static const char *connect_opener(void)
{
    g_tried_ms = mono_ms();
    g_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (g_fd < 0)
        return "cannot make a unix socket";
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    strlcpy(a.sun_path, OPENER_SOCK, sizeof a.sun_path);
    if (connect(g_fd, (const struct sockaddr *)&a, sizeof a) != 0) {
        drop();
        return "titer-opener is not running (" OPENER_SOCK ")";
    }
    opener_req q = { .op = OPENER_HELLO };
    opener_rep r;
    int fd;
    uint8_t pb[OPENER_PORTS_LEN];
    if (!transact(&q, &r, &fd, false) || r.error || r.version != OPENER_VERSION ||
        !read_record(pb, sizeof pb, &fd, mono_ms() + OPENER_WAIT_MS) || fd >= 0) {
        if (fd >= 0)
            close(fd);
        drop();
        return "titer-opener does not answer as expected";
    }
    g_nports = r.nports;
    for (unsigned i = 0; i < OPENER_PORTS; i++)
        g_ports[i] = i < g_nports ? get16(pb + 2 * i) : 0;
    return NULL;
}

bool opener_hello(uint16_t ports[OPENER_PORTS], unsigned *nports, char *why, size_t whylen)
{
    pthread_mutex_lock(&g_mu);
    const char *e = NULL;
    for (int i = 0; i < 8 && g_fd < 0; i++) {   /* at most 2 s: titer-opener may be starting as well */
        if ((e = connect_opener()) && i < 7)
            usleep(250 * 1000);
    }
    if (g_fd >= 0) {
        e = NULL;
        memcpy(ports, g_ports, sizeof g_ports);
        *nports = g_nports;
    }
    pthread_mutex_unlock(&g_mu);
    if (e)
        snprintf(why, whylen, "%s", e);
    return !e;
}

static void set_addr(const struct sockaddr_storage *ss, uint8_t a[16], uint16_t *port)
{
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        memcpy(a, &s4->sin_addr, 4);
        *port = ntohs(s4->sin_port);
    } else {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        memcpy(a, &s6->sin6_addr, 16);
        *port = ntohs(s6->sin6_port);
    }
}

/* the received socket is what was asked for: a UDP socket of the family bound to local and connected to peer (its
 * routing table is the opener's, which sets none; the kernel refuses to change it once bound, EBUSY) */
static bool as_asked(int fd, const struct sockaddr_storage *local, const struct sockaddr_storage *peer)
{
    int t = 0;
    socklen_t tl = sizeof t;
    struct sockaddr_storage a, b;
    socklen_t al = sizeof a, bl = sizeof b;
    return getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &tl) == 0 && t == SOCK_DGRAM &&
           getsockname(fd, (struct sockaddr *)&a, &al) == 0 && a.ss_family == local->ss_family &&
           sockaddr_same(&a, local) && getpeername(fd, (struct sockaddr *)&b, &bl) == 0 &&
           b.ss_family == peer->ss_family && sockaddr_same(&b, peer);
}

const char *opener_udp_reply(const struct sockaddr_storage *local, const struct sockaddr_storage *peer, int *fd)
{
    *fd = -1;
    if (local->ss_family != peer->ss_family || (local->ss_family != AF_INET && local->ss_family != AF_INET6))
        return errno = EAFNOSUPPORT, "address families";
    opener_req q = { .op = OPENER_UDP_REPLY, .fam = local->ss_family == AF_INET ? 4 : 6 };
    set_addr(local, q.local, &q.lport);
    set_addr(peer, q.peer, &q.pport);
    const char *why = NULL;
    opener_rep r = { 0 };
    int got = -1;
    pthread_mutex_lock(&g_mu);
    if (g_fd < 0 && mono_ms() - g_tried_ms < OPENER_RETRY_MS)
        why = "titer-opener is not reachable";
    else if (g_fd < 0)
        why = connect_opener();
    if (!why && !transact(&q, &r, &got, true)) {
        drop();                                 /* a late reply is never read as the next one's */
        why = "titer-opener did not answer";
    }
    uint64_t now = mono_ms();
    bool log = why && (!g_logged_ms || now - g_logged_ms >= 60000);
    if (log)
        g_logged_ms = now;
    pthread_mutex_unlock(&g_mu);
    if (why) {
        if (log)
            log_error("quic: %s: flows that need a reply socket are dropped until it answers", why);
        return errno = EHOSTUNREACH, why;
    }
    if (r.error) {
        errno = r.error;
        return r.error == EADDRNOTAVAIL ? "titer-opener refuses the address (an address of this machine or excluded)"
             : r.error == EACCES ? "titer-opener refuses the port (titeropener_flags -p)"
             : r.error == EAGAIN ? "titer-opener's rate is reached"
             : r.error == EADDRINUSE ? "another socket of this machine holds the port (titer-opener -p): none can be "
                                       "bound to it"
             : "titer-opener refuses the request";
    }
    if (!as_asked(got, local, peer)) {
        close(got);
        pthread_mutex_lock(&g_mu);
        drop();
        pthread_mutex_unlock(&g_mu);
        return errno = EPROTO, "titer-opener sent another socket than asked for";
    }
    int fl = fcntl(got, F_GETFL);
    if (fl < 0 || fcntl(got, F_SETFL, fl | O_NONBLOCK) != 0) {
        close(got);
        return "fcntl";
    }
    *fd = got;
    return NULL;
}
#endif
