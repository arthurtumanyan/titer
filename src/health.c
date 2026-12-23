/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "egress.h"
#include "evq.h"
#include "feature.h"
#include "health.h"
#include "lb.h"
#include "live.h"
#include "log.h"
#include "rules.h"
#include "util.h"

#define BATCH 256

static pthread_t g_th;
static bool g_running;
static int g_wake = -1, g_wake_r = -1;   /* written at the stop; polled */
static atomic_bool g_stop;
static const config *g_c;             /* the round's configuration (only this thread reads it) */

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static size_t put16(uint8_t *p, unsigned v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
    return 2;
}

size_t health_client_hello(const char *sni, uint8_t *out, size_t cap)
{
    static const uint8_t suites[] = { 0x13, 0x01, 0x13, 0x02, 0x13, 0x03, 0xc0, 0x2b, 0xc0, 0x2f, 0xc0, 0x2c,
                                      0xc0, 0x30, 0xcc, 0xa9, 0xcc, 0xa8, 0x00, 0x9c, 0x00, 0x9d, 0x00, 0x2f,
                                      0x00, 0x35 };
    static const uint8_t ext_fixed[] = {
        0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17,                 /* groups x25519, P-256 */
        0x00, 0x0b, 0x00, 0x02, 0x01, 0x00,                                         /* point formats */
        0x00, 0x0d, 0x00, 0x14, 0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,     /* signature algorithms */
        0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01, 0x02, 0x01,
        0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03,                       /* versions 1.3, 1.2 */
        0x00, 0x33, 0x00, 0x02, 0x00, 0x00,     /* key_share without shares: TLS 1.3 servers answer with a
                                                 * HelloRetryRequest instead of a missing_extension alert */
    };
    size_t hl = sni ? strlen(sni) : 0;
    if (hl > 253)
        return 0;
    size_t ext_len = sizeof ext_fixed + (hl ? 9 + hl : 0);
    size_t body = 2 + 32 + 1 + 2 + sizeof suites + 2 + 2 + ext_len;
    size_t total = 5 + 4 + body;
    if (cap < total)
        return 0;
    uint8_t *p = out;
    *p++ = 0x16;
    *p++ = 0x03;
    *p++ = 0x01;
    p += put16(p, (unsigned)(4 + body));
    *p++ = 0x01;                                   /* ClientHello */
    *p++ = 0;
    p += put16(p, (unsigned)body);
    *p++ = 0x03;
    *p++ = 0x03;
    for (int i = 0; i < 32; i++)                   /* random: not secret, nothing is negotiated */
        *p++ = (uint8_t)(0x5a ^ (i * 37));
    *p++ = 0;                                      /* no session id */
    p += put16(p, sizeof suites);
    memcpy(p, suites, sizeof suites);
    p += sizeof suites;
    *p++ = 1;
    *p++ = 0;                                      /* null compression */
    p += put16(p, (unsigned)ext_len);
    if (hl) {
        p += put16(p, 0);                          /* server_name */
        p += put16(p, (unsigned)(hl + 5));
        p += put16(p, (unsigned)(hl + 3));
        *p++ = 0;                                  /* host_name */
        p += put16(p, (unsigned)hl);
        memcpy(p, sni, hl);
        p += hl;
    }
    memcpy(p, ext_fixed, sizeof ext_fixed);
    p += sizeof ext_fixed;
    return (size_t)(p - out);
}

typedef struct {
    backend      *b;
    const rule_t *r;
    int           fd;
    uint8_t       phase;            /* 0 connecting, 1 waiting for the TLS answer, 2 done */
    bool          ok;
    char          why[96];          /* a copy: strerror(3) may answer from one buffer of its own (FreeBSD), which the
                                     * next target's error would overwrite before this one is reported */
} target;

static const char *first_exact_host(const rule_t *r)
{
    for (int i = 0; i < r->n_hosts; i++)
        if (r->hosts[i].kind == HOST_EXACT)
            return r->hosts[i].pattern;
    return NULL;
}

static void finish(target *t, bool ok, const char *why)
{
    if (t->fd >= 0) {
        struct linger l = { 1, 0 };                 /* no TIME_WAIT left behind by checks */
        setsockopt(t->fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
        close(t->fd);
        t->fd = -1;
    }
    t->phase = 2;
    t->ok = ok;
    snprintf(t->why, sizeof t->why, "%s", why ? why : "");
}

static void start(target *t)
{
    int fam = t->b->addr.ss_family;
    t->phase = 0;
    t->fd = socket(fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (t->fd < 0) {
        finish(t, false, "cannot create a socket");
        return;
    }
    const char *why = egress_apply(t->fd, t->r, fam, &t->b->addr);
    if (why) {
        finish(t, false, why);
        return;
    }
    socklen_t l = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
    if (connect(t->fd, (const struct sockaddr *)&t->b->addr, l) != 0 && errno != EINPROGRESS)
        finish(t, false, strerror(errno));
}

static void step(target *t, short re)
{
    if (t->phase == 0) {
        int err = 0;
        socklen_t l = sizeof err;
        if (getsockopt(t->fd, SOL_SOCKET, SO_ERROR, &err, &l) != 0 || err) {
            finish(t, false, strerror(err ? err : errno));
            return;
        }
        if (g_c->health_check != HC_TLS) {
            finish(t, true, NULL);
            return;
        }
        uint8_t ch[600];
        size_t n = health_client_hello(first_exact_host(t->r), ch, sizeof ch);
        if (send(t->fd, ch, n, MSG_NOSIGNAL | MSG_DONTWAIT) != (ssize_t)n) {
            finish(t, false, "cannot send the ClientHello");
            return;
        }
        t->phase = 1;
        return;
    }
    (void)re;
    uint8_t h[2];
    ssize_t n = recv(t->fd, h, sizeof h, MSG_DONTWAIT);
    if (n > 0) {
        if ((h[0] == 0x16 || h[0] == 0x15) && (n < 2 || h[1] == 0x03))
            finish(t, true, NULL);                  /* a handshake message or an alert */
        else
            finish(t, false, "the answer is not TLS");
    } else if (n == 0) {
        finish(t, false, "closed without a TLS answer");
    } else if (errno != EAGAIN) {
        finish(t, false, strerror(errno));
    }
}

static void report(target *t, uint64_t now)
{
    char a[64];
    sockaddr_format(&t->b->addr, a, sizeof a);
    if (t->ok) {
        if (lb_report_ok(t->b, true)) {
            log_info("upstream %s is up", a);
        }
    } else {
        log_debug("health check of %s failed: %s", a, t->why);
        if (lb_report_fail(t->b, now)) {
            log_warn("upstream %s is down: %s", a, t->why);
        }
    }
}

static void run_batch(target *t, size_t n)
{
    struct pollfd pf[BATCH + 1];
    uint64_t deadline = mono_ms() + g_c->health_timeout_ms;
    for (size_t i = 0; i < n; i++)
        start(&t[i]);
    for (;;) {
        size_t k = 0;
        uint32_t idx[BATCH];
        for (size_t i = 0; i < n; i++)
            if (t[i].phase < 2) {
                pf[k].fd = t[i].fd;
                pf[k].events = t[i].phase == 0 ? POLLOUT : POLLIN;
                pf[k].revents = 0;
                idx[k++] = (uint32_t)i;
            }
        if (!k)
            break;
        uint64_t now = mono_ms();
        if (now >= deadline || atomic_load(&g_stop)) {
            for (size_t j = 0; j < k; j++)
                finish(&t[idx[j]], false, "no answer within health_timeout");
            break;
        }
        pf[k].fd = g_wake_r;
        pf[k].events = POLLIN;
        pf[k].revents = 0;
        int r = poll(pf, k + 1, (int)(deadline - now));
        if (r < 0 && errno != EINTR)
            break;
        if (atomic_load(&g_stop))
            continue;                               /* the loop's top ends the checks */
        for (size_t j = 0; j < k; j++)
            if (pf[j].revents)
                step(&t[idx[j]], pf[j].revents);
    }
    uint64_t now = mono_ms();
    for (size_t i = 0; i < n; i++) {
        if (t[i].phase < 2)
            finish(&t[i], false, "check aborted");
        if (!atomic_load(&g_stop))
            report(&t[i], now);
    }
}

static void round_once(target *t, uint8_t *seen)
{
    ruleset *rs = rules_acquire();
    if (!rs)
        return;
    memset(seen, 0, LB_MAX_BACKENDS);
    size_t n = 0;
    for (size_t i = 0; i < rules_count(rs) && !atomic_load(&g_stop); i++) {
        const rule_t *r = rules_get(rs, i);
        if (r->n_upstreams < 2 || r->via_kind != VIA_NONE)
            continue;
        for (int j = 0; j < r->n_upstreams; j++) {
            backend *b = r->upstreams[j].is_ip ? lb_backend(&r->upstreams[j].addr) : NULL;
            if (!b || seen[lb_index(b)])
                continue;
            seen[lb_index(b)] = 1;
            t[n++] = (target){ .b = b, .r = r, .fd = -1 };
            if (n == BATCH) {
                run_batch(t, n);
                n = 0;
            }
        }
    }
    if (n)
        run_batch(t, n);
    rules_release(rs);
}

static void *health_main(void *arg)
{
    (void)arg;
    thread_signals();
    target *t = malloc(BATCH * sizeof *t);
    uint8_t *seen = malloc(LB_MAX_BACKENDS);
    if (!t || !seen) {
        log_error("health checks: out of memory, no checks will run");
        free(t);
        free(seen);
        return NULL;
    }
    const config *start = g_c;
    while (!atomic_load(&g_stop)) {
        const config *lc = live_acquire();              /* health_* as reloaded; "off" skips rounds */
        g_c = lc ? lc : start;
        uint64_t next = mono_ms() + g_c->health_interval_ms;
        if (g_c->health_check != HC_OFF)
            round_once(t, seen);
        g_c = start;
        live_release(lc);
        for (uint64_t now; !atomic_load(&g_stop) && (now = mono_ms()) < next;) {
            struct pollfd pf = { .fd = g_wake_r, .events = POLLIN };
            poll(&pf, 1, (int)(next - now));
        }
    }
    free(t);
    free(seen);
    return NULL;
}

bool health_start(const config *c)
{
    g_c = c;
    atomic_store(&g_stop, false);
    int wk[2];
    if (evq_wake_open(wk) != 0)
        return false;
    g_wake_r = wk[0];
    g_wake = wk[1];
    if (pthread_create(&g_th, NULL, health_main, NULL) != 0) {
        evq_wake_close(wk);
        g_wake = g_wake_r = -1;
        return false;
    }
    g_running = true;
    return true;
}

void health_stop(void)
{
    if (!g_running)
        return;
    atomic_store(&g_stop, true);
    evq_wake(g_wake);
    pthread_join(g_th, NULL);
    evq_wake_close((int[2]){ g_wake_r, g_wake });
    g_wake = g_wake_r = -1;
    g_running = false;
}
