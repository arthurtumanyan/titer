/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "account.h"
#include "events.h"
#include "fetch.h"
#include "live.h"
#include "log.h"
#include "sbuf.h"
#include "util.h"

typedef struct {
    uint16_t len;
    char     s[EVENTS_LINE];
} ev_t;

enum { SK_REDIS, SK_UNIX, SK_HTTP };

typedef struct {
    uint8_t  type;
    src_url  u;                         /* redis: key = channel; http: key = path */
    struct sockaddr_un un;
    socklen_t unlen;
    int      fd;                        /* redis: the kept connection; unix: the datagram socket */
    char     name[700];                 /* for messages: no password */
    bool     failing;                   /* a failure was logged; the next success is logged too */
} sink;

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cond;
static ev_t *g_q;                       /* EVENTS_QUEUE entries, a ring */
static ev_t *g_batch;                   /* EVENTS_BATCH entries: what the thread is sending */
static size_t g_head, g_n;
static bool g_stop, g_running;
static pthread_t g_th;
static const config *g_c;

/* source_timeout as reloaded; the rest of g_c (the sinks, account_*) a reload does not change */
static uint64_t source_timeout(void)
{
    const config *lc = live_acquire();
    uint64_t t = lc ? lc->source_timeout_ms : g_c->source_timeout_ms;
    live_release(lc);
    return t;
}
static sink g_sinks[CFG_MAX_EVENTS];
static uint32_t g_nsinks;               /* set before the workers start, cleared after they stopped */
static uint32_t g_nopen;                /* sinks set up by events_start */
static sink g_acct;                     /* account_redis, when set */
static bool g_has_acct;
static atomic_uint_fast64_t st_queued, st_dropped, st_sent, st_failed, st_pushes, st_push_fail;

static bool fail(char *err, size_t errlen, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

bool events_enabled(void) { return g_nsinks > 0; }

void events_push(const char *json, size_t len)
{
    if (!g_nsinks)
        return;
    if (len >= EVENTS_LINE) {                       /* cannot happen with titer's fields; counted, not cut */
        atomic_fetch_add(&st_dropped, 1);
        return;
    }
    pthread_mutex_lock(&g_lock);
    if (g_n == EVENTS_QUEUE) {
        pthread_mutex_unlock(&g_lock);
        atomic_fetch_add(&st_dropped, 1);
        return;
    }
    ev_t *e = &g_q[(g_head + g_n) % EVENTS_QUEUE];
    memcpy(e->s, json, len);
    e->len = (uint16_t)len;
    g_n++;
    pthread_cond_signal(&g_cond);
    pthread_mutex_unlock(&g_lock);
    atomic_fetch_add(&st_queued, 1);
}

void events_stats(events_stats_t *s)
{
    s->queued = atomic_load(&st_queued);
    s->dropped = atomic_load(&st_dropped);
    s->sent = atomic_load(&st_sent);
    s->failed = atomic_load(&st_failed);
    s->account_pushes = atomic_load(&st_pushes);
    s->account_failures = atomic_load(&st_push_fail);
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

/* A delivery (connecting, sending and the whole answer) ends by this deadline, as a fetch of a source
 * does: a destination that sends a byte now and then cannot hold the thread, nor titer's stop. */
static uint64_t delivery_deadline(uint64_t to) { return mono_ms() + FETCH_DEADLINE_STEPS * to; }

/* Wait for fd to become readable within to and by deadline; false with a message otherwise. */
static bool wait_answer(int fd, uint64_t to, uint64_t deadline, char *err, size_t errlen)
{
    uint64_t now = mono_ms();
    int w = now >= deadline ? 0 : (int)(deadline - now < to ? deadline - now : to);
    struct pollfd pf = { .fd = fd, .events = POLLIN };
    if (w > 0 && poll(&pf, 1, w) == 1)
        return true;
    if (mono_ms() >= deadline)
        return fail(err, errlen, "not complete within %u times source_timeout (the deadline of a whole delivery)",
                    FETCH_DEADLINE_STEPS);
    return fail(err, errlen, "no answer within %llu ms", (unsigned long long)to);
}

/* ---- Redis: a kept connection, pipelined commands, every reply read ------------- */
static void sink_close(sink *k)
{
    if (k->fd >= 0)
        close(k->fd);
    k->fd = -1;
}

/* Read count replies; false at the first error reply (its text in err) or a broken stream. */
static bool read_replies(int fd, long count, uint64_t to, uint64_t deadline, char *err, size_t errlen)
{
    uint8_t buf[8192];
    size_t len = 0;
    while (count > 0) {
        long rl = resp_reply_len(buf, len, 1 << 20);
        if (rl == RESP_MORE) {
            if (len == sizeof buf)
                return fail(err, errlen, "reply too long");
            if (!wait_answer(fd, to, deadline, err, errlen))
                return false;
            ssize_t k = recv(fd, buf + len, sizeof buf - len, 0);
            if (k == 0)
                return fail(err, errlen, "the server closed the connection");
            if (k < 0) {
                if (errno == EAGAIN || errno == EINTR)
                    continue;
                return fail(err, errlen, "recv: %s", strerror(errno));
            }
            len += (size_t)k;
            continue;
        }
        if (rl < 0)
            return fail(err, errlen, "malformed reply");
        resp_val v;
        resp_parse(buf, (size_t)rl, &v);
        if (v.type == RT_ERROR) {
            char et[808];
            resp_error_text(&v, et, sizeof et);
            return fail(err, errlen, "%s", et);
        }
        memmove(buf, buf + rl, len - (size_t)rl);
        len -= (size_t)rl;
        count--;
    }
    return true;
}

/* Send cmds (ncmd commands) on k's connection, opening it (with AUTH and SELECT) if needed. */
static bool redis_send(sink *k, const char *cmds, size_t n, long ncmd, char *err, size_t errlen)
{
    uint64_t to = source_timeout(), deadline = delivery_deadline(to);
    char head[1024], dbs[16];
    size_t hl = 0;
    long hn = 0;
    if (k->fd < 0) {
        if ((k->fd = fetch_dial(&k->u, to, deadline, err, errlen)) < 0)
            return false;
        if ((hl = resp_auth(head, sizeof head, &k->u)))
            hn++;
        if (k->u.db) {
            snprintf(dbs, sizeof dbs, "%u", k->u.db);
            const char *a[] = { "SELECT", dbs };
            hl += resp_command(head + hl, sizeof head - hl, 2, a);
            hn++;
        }
    }
    if ((hl && !send_all(k->fd, head, hl, to, deadline, err, errlen)) ||
        !send_all(k->fd, cmds, n, to, deadline, err, errlen) || !read_replies(k->fd, hn + ncmd, to, deadline, err, errlen)) {
        sink_close(k);
        return false;
    }
    return true;
}

/* ---- delivering a batch to one sink ------------------------------------------ */
static bool deliver_redis(sink *k, ev_t *const *b, size_t n, char *err, size_t errlen)
{
    sbuf cmds;
    sbuf_init(&cmds, (size_t)EVENTS_BATCH * (EVENTS_LINE + 600));
    for (size_t i = 0; i < n; i++) {
        char json[EVENTS_LINE];
        memcpy(json, b[i]->s, b[i]->len);
        json[b[i]->len] = '\0';
        const char *a[] = { "PUBLISH", k->u.key, json };
        char one[EVENTS_LINE + 600];
        size_t l = resp_command(one, sizeof one, 3, a);
        sbuf_add(&cmds, one, l);
    }
    bool ok = !cmds.failed && redis_send(k, cmds.p, cmds.len, (long)n, err, errlen);
    if (cmds.failed)
        fail(err, errlen, "out of memory");
    sbuf_free(&cmds);
    return ok;
}

/* A connected datagram socket: when the receiver's queue is full, poll() waits until it has
 * room (at most source_timeout per event), so a burst is not lost to a receiver that keeps up. Linux says the queue
 * is full with EAGAIN; FreeBSD and OpenBSD with ENOBUFS, and poll() may report room meanwhile: then a short pause
 * between the tries, within the same bound. */
static bool deliver_unix(sink *k, ev_t *const *b, size_t n, size_t *sent, char *err, size_t errlen)
{
    *sent = 0;
    if (k->fd < 0) {
        if ((k->fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)) < 0)
            return fail(err, errlen, "socket: %s", strerror(errno));
        if (connect(k->fd, (struct sockaddr *)&k->un, k->unlen) != 0) {
            fail(err, errlen, "%s", strerror(errno));
            sink_close(k);
            return false;
        }
    }
    for (size_t i = 0; i < n; i++) {
        uint64_t end = mono_ms() + source_timeout();
        while (send(k->fd, b[i]->s, b[i]->len, MSG_NOSIGNAL) < 0) {
            int e = errno;
            bool full = e == EAGAIN || e == EWOULDBLOCK || e == ENOBUFS;
            uint64_t now = mono_ms();
            struct pollfd pf = { .fd = k->fd, .events = POLLOUT };
            if (full && now < end && poll(&pf, 1, (int)(end - now)) == 1) {
                if (e == ENOBUFS) {
                    struct timespec ms = { 0, 1000000 };
                    nanosleep(&ms, NULL);
                }
                continue;
            }
            if (e == EINTR)
                continue;
            fail(err, errlen, "%s", full ? "the receiver reads too slowly" : strerror(e));
            if (!full)
                sink_close(k);              /* the receiver went away: connect again next time */
            return false;
        }
        (*sent)++;
    }
    return true;
}

static bool deliver_http(sink *k, ev_t *const *b, size_t n, char *err, size_t errlen)
{
    uint64_t to = source_timeout(), deadline = delivery_deadline(to);
    sbuf body, req;
    sbuf_init(&body, (size_t)EVENTS_BATCH * (EVENTS_LINE + 1) + 2);
    sbuf_init(&req, (size_t)EVENTS_BATCH * (EVENTS_LINE + 1) + 2048);
    sbuf_add(&body, "[", 1);
    for (size_t i = 0; i < n; i++) {
        if (i)
            sbuf_add(&body, ",", 1);
        sbuf_add(&body, b[i]->s, b[i]->len);
    }
    sbuf_add(&body, "]", 1);
    sbuf_printf(&req, "POST %s HTTP/1.1\r\nHost: %s%s%s:%u\r\nContent-Type: application/json\r\n"
                "Content-Length: %zu\r\nConnection: close\r\n\r\n", k->u.key, strchr(k->u.host, ':') ? "[" : "",
                k->u.host, strchr(k->u.host, ':') ? "]" : "", k->u.port, body.len);
    sbuf_add(&req, body.p ? body.p : "", body.len);
    bool ok = false;
    int fd = -1;
    if (body.failed || req.failed) {
        fail(err, errlen, "out of memory");
        goto out;
    }
    if ((fd = fetch_dial(&k->u, to, deadline, err, errlen)) < 0 || !send_all(fd, req.p, req.len, to, deadline, err, errlen))
        goto out;
    uint8_t head[4096];
    size_t len = 0;
    http_resp r;
    int h;
    while ((h = http_resp_head(head, len, &r)) == 0) {
        if (!wait_answer(fd, to, deadline, err, errlen))
            goto out;
        ssize_t got = recv(fd, head + len, sizeof head - len, 0);
        if (got <= 0) {
            fail(err, errlen, got == 0 ? "the server closed the connection before the end of the head"
                                       : "recv: %s", strerror(errno));
            goto out;
        }
        len += (size_t)got;
    }
    if (h < 0)
        fail(err, errlen, "malformed HTTP response");
    else if (r.status < 200 || r.status > 299)
        fail(err, errlen, "HTTP status %d", r.status);
    else
        ok = true;
out:
    if (fd >= 0)
        close(fd);
    sbuf_free(&body);
    sbuf_free(&req);
    return ok;
}

static void report(sink *k, bool ok, const char *what, const char *err)
{
    if (ok && k->failing)
        log_info("%s %s: working again", what, k->name);
    else if (!ok && !k->failing)
        log_warn("%s %s: %s; failing until it works again", what, k->name, err);
    k->failing = !ok;
}

static void deliver(ev_t *const *b, size_t n)
{
    char err[300];
    for (uint32_t i = 0; i < g_nsinks; i++) {
        sink *k = &g_sinks[i];
        size_t sent = n;
        bool ok;
        switch (k->type) {
        case SK_REDIS: ok = deliver_redis(k, b, n, err, sizeof err); sent = ok ? n : 0; break;
        case SK_UNIX:  ok = deliver_unix(k, b, n, &sent, err, sizeof err); break;
        default:       ok = deliver_http(k, b, n, err, sizeof err); sent = ok ? n : 0; break;
        }
        atomic_fetch_add(&st_sent, sent);
        atomic_fetch_add(&st_failed, n - sent);
        report(k, ok, "events", err);
    }
}

/* ---- accounting counters in Redis --------------------------------------------- */
int events_account_commands(const char *prefix, const char *kind, const char *key, uint64_t conns,
                            uint64_t denied, uint64_t up, uint64_t down, char *out, size_t cap, size_t *len)
{
    char hkey[ACCT_HKEY_MAX], num[24];
    if ((size_t)snprintf(hkey, sizeof hkey, "%s:%s:%s", prefix, kind, key) >= sizeof hkey)
        return -1;                  /* cut short, it would add to another row's hash */
    const char *field[] = { "conns", "denied", "up", "down" };
    uint64_t val[] = { conns, denied, up, down };
    int n = 0;
    for (int i = 0; i < 4; i++) {
        if (!val[i])
            continue;
        snprintf(num, sizeof num, "%llu", (unsigned long long)val[i]);
        const char *a[] = { "HINCRBY", hkey, field[i], num };
        size_t l = resp_command(out + *len, cap - *len, 4, a);
        if (!l)
            return -1;
        *len += l;
        n++;
    }
    return n;
}

typedef struct {
    sbuf    *cmds;
    long     n;
    const char *kind;
} push_ctx;

static void push_row(const acc_row *d, void *arg)
{
    push_ctx *p = arg;
    char one[4 * (ACCT_HKEY_MAX + 100)];    /* four HINCRBY of the longest key: 3337 bytes */
    size_t l = 0;
    int k = events_account_commands(g_acct.u.key, p->kind, d->key, d->conns, d->denied, d->up, d->down, one,
                                    sizeof one, &l);
    if (k > 0) {
        sbuf_add(p->cmds, one, l);
        p->n += k;
    }
}

static void account_push(void)
{
    sbuf cmds;
    sbuf_init(&cmds, (size_t)64 << 20);
    push_ctx p = { &cmds, 0, "host" };
    account_delta(ACC_HOSTS, push_row, &p);
    p.kind = "client";
    account_delta(ACC_CLIENTS, push_row, &p);
    if (!p.n) {
        sbuf_free(&cmds);
        return;
    }
    char err[300];
    bool ok = !cmds.failed && redis_send(&g_acct, cmds.p, cmds.len, p.n, err, sizeof err);
    if (cmds.failed)
        snprintf(err, sizeof err, "out of memory");
    atomic_fetch_add(ok ? &st_pushes : &st_push_fail, 1);
    if (!ok)            /* the deltas of this interval are not sent again: totals in Redis stay a lower bound */
        log_warn("account_redis %s: %s; %ld counter update(s) of this interval are lost", g_acct.name, err, p.n);
    else if (g_acct.failing)
        log_info("account_redis %s: working again", g_acct.name);
    g_acct.failing = !ok;
    sbuf_free(&cmds);
}

/* ---- the thread ------------------------------------------------------------------ */
static void *events_main(void *arg)
{
    (void)arg;
    thread_signals();
    uint64_t next_push = g_has_acct ? mono_ms() + g_c->account_interval_ms : 0;
    ev_t *const batch = g_batch, *ptr[EVENTS_BATCH];
    for (size_t i = 0; i < EVENTS_BATCH; i++)
        ptr[i] = &batch[i];
    for (;;) {
        pthread_mutex_lock(&g_lock);
        while (!g_n && !g_stop) {
            if (!next_push) {
                pthread_cond_wait(&g_cond, &g_lock);
                continue;
            }
            uint64_t now = mono_ms();
            if (now >= next_push)
                break;
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t ns = (uint64_t)ts.tv_nsec + (next_push - now) * 1000000;
            ts.tv_sec += (time_t)(ns / 1000000000);
            ts.tv_nsec = (long)(ns % 1000000000);
            pthread_cond_timedwait(&g_cond, &g_lock, &ts);
        }
        size_t n = 0;
        while (g_n && n < EVENTS_BATCH) {
            batch[n++] = g_q[g_head];
            g_head = (g_head + 1) % EVENTS_QUEUE;
            g_n--;
        }
        bool stop = g_stop && !g_n;
        pthread_mutex_unlock(&g_lock);
        if (n)
            deliver(ptr, n);
        if (next_push && (stop || mono_ms() >= next_push)) {
            account_push();
            next_push = mono_ms() + g_c->account_interval_ms;
        }
        if (stop)
            break;
    }
    return NULL;
}

static bool sink_init(sink *k, const char *url, char *err, size_t errlen)
{
    memset(k, 0, sizeof *k);
    k->fd = -1;
    if (!strncmp(url, "unix:", 5)) {
        k->type = SK_UNIX;
        k->un.sun_family = AF_UNIX;
        snprintf(k->un.sun_path, sizeof k->un.sun_path, "%s", url + 5);       /* length checked by config */
        k->unlen = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(k->un.sun_path) + 1);
        snprintf(k->name, sizeof k->name, "%s", url);
        return true;
    }
    bool ok = !strncmp(url, "http://", 7) ? http_url_parse(url, &k->u, err, errlen) : src_url_parse(url, &k->u, err, errlen);
    k->type = k->u.kind == SRC_HTTP ? SK_HTTP : SK_REDIS;
    src_url_name(&k->u, k->name, sizeof k->name);
    return ok;
}

bool events_start(const config *c, char *err, size_t errlen)
{
    g_c = c;
    g_nsinks = g_nopen = 0;
    g_has_acct = c->account_redis[0] && c->account_max;
    g_acct.fd = -1;
    for (uint32_t i = 0; i < c->n_events; i++, g_nopen++)
        if (!sink_init(&g_sinks[i], c->events[i], err, errlen))
            return false;
    if (g_has_acct && !sink_init(&g_acct, c->account_redis, err, errlen))
        return false;
    if (!c->n_events && !g_has_acct)
        return true;
    if ((c->n_events && !(g_q = calloc(EVENTS_QUEUE, sizeof *g_q))) || !(g_batch = malloc(sizeof(ev_t) * EVENTS_BATCH))) {
        free(g_q);
        g_q = NULL;
        return fail(err, errlen, "events: out of memory");
    }
    pthread_condattr_t ca;
    pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&g_cond, &ca);
    pthread_condattr_destroy(&ca);
    g_head = g_n = 0;
    g_stop = false;
    if (pthread_create(&g_th, NULL, events_main, NULL) != 0) {
        free(g_q);
        free(g_batch);
        g_q = g_batch = NULL;
        return fail(err, errlen, "events: cannot start a thread");
    }
    g_nsinks = c->n_events;                     /* events are queued from now on */
    g_running = true;
    return true;
}

void events_stop(void)
{
    if (!g_running)
        return;
    pthread_mutex_lock(&g_lock);
    g_stop = true;
    pthread_cond_signal(&g_cond);
    pthread_mutex_unlock(&g_lock);
    pthread_join(g_th, NULL);
    g_running = false;
    g_nsinks = 0;
    for (uint32_t i = 0; i < g_nopen; i++)
        sink_close(&g_sinks[i]);
    sink_close(&g_acct);
    pthread_cond_destroy(&g_cond);
    free(g_q);
    free(g_batch);
    g_q = g_batch = NULL;
}
