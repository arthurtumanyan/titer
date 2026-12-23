/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The insides of admin.c, built into this test: the per-address table of the HTTP endpoint (the
 * key of an address, the entry a new address takes), the request bucket, the backoff after a
 * failed login, the body cache and its render limit, the poll time-out, sending and reading on
 * a non-blocking socket (EAGAIN, a peer that is gone), the refusals sent at accept, the HTTP
 * thread's start and stop with a connection open, and a titerctl line of the largest size.
 * admin.c is built here as in a titer without the upgrade feature (titerctl upgrade refused).
 * The endpoint itself is tested end to end by tests/integ/test_admin.py.
 */
#include "../../src/feature.h"
#undef FEAT_upgrade
#define FEAT_upgrade 0
#include "../../src/admin.c"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include "t.h"
#include "config.h"

static struct sockaddr_storage addr(const char *ip)
{
    struct sockaddr_storage ss = { 0 };
    if (strchr(ip, ':')) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
        a->sin6_family = AF_INET6;
        inet_pton(AF_INET6, ip, &a->sin6_addr);
    } else {
        struct sockaddr_in *a = (struct sockaddr_in *)&ss;
        a->sin_family = AF_INET;
        inet_pton(AF_INET, ip, &a->sin_addr);
    }
    return ss;
}

static int find(hstate *h, const char *ip)
{
    struct sockaddr_storage ss = addr(ip);
    return client_find(h, &ss, 1000);
}

static void clients(void)
{
    /* proves: F-ADMIN-LIMITS */
    hstate *h = calloc(1, sizeof *h);
    int a = find(h, "127.0.0.1");
    /* a second address takes a free entry, not the one just taken (seen 0 is still in use) */
    int b = find(h, "10.0.0.1");
    CHECK(a != b && find(h, "127.0.0.1") == a && find(h, "10.0.0.1") == b);
    /* an IPv4 address and the same one mapped into IPv6 are one client */
    CHECK(find(h, "::ffff:127.0.0.1") == a);
    /* an IPv6 address whose first bytes spell the IPv4 key (family 4, 127.0.0.1) is another client */
    CHECK(find(h, "47f:0:100::1") != a);
    /* IPv6: one /64 is one client */
    int c = find(h, "2001:db8::1");
    CHECK(find(h, "2001:db8::ffff:2") == c && find(h, "2001:db8:0:1::1") != c && c != a && c != b);
    free(h);
}

static void tokens(void)
{
    /* proves: F-ADMIN-LIMITS */
    client_ent e = { .used = true, .tokens = (uint64_t)ADMIN_CLIENT_BURST * 1000, .refill = 5000 };
    int n = 0;
    while (n < 100 && take_token(&e, 5000))
        n++;
    CHECK_EQ(n, ADMIN_CLIENT_BURST);
    CHECK(!take_token(&e, 5099));                   /* 0.99 of a request after 99 ms */
    CHECK(take_token(&e, 5100) && !take_token(&e, 5100));   /* a whole one after 100 ms (10 a second) */
    CHECK(take_token(&e, 1005100) && e.tokens == (uint64_t)(ADMIN_CLIENT_BURST - 1) * 1000);  /* full again, no more */
}

static void cache(void)
{
    /* proves: F-ADMIN-LIMITS */
    hstate *h = calloc(1, sizeof *h);
    const uint64_t t = 1000000;
    body_t *b1 = cache_get(h, ADMIN_HTTP_METRICS, 0, t);
    CHECK(b1 && h->renders == 1);
    body_t *b2 = cache_get(h, ADMIN_HTTP_METRICS, 0, t + 999);   /* younger than a second: the same body */
    CHECK(b2 == b1 && h->renders == 1);
    body_t *b3 = cache_get(h, ADMIN_HTTP_METRICS, 0, t + 1000);  /* a second old: rendered again */
    CHECK(b3 && b3 != b1 && h->renders == 1 && h->window == t + 1000);
    body_release(b1);
    body_release(b2);
    body_release(b3);
    /* 8 renders a second in all: /stats with tops 1..7 now, then the 9th is refused */
    for (size_t top = 1; top <= 7; top++) {
        body_t *b = cache_get(h, ADMIN_HTTP_STATS, top, t + 1000 + top);
        CHECK(b != NULL);
        body_release(b);
    }
    CHECK(h->renders == 8 && cache_get(h, ADMIN_HTTP_STATS, 50, t + 1999) == NULL);
    /* every entry taken (metrics in 0, tops 1..7 in 1..7, rendered in that order); the metrics
     * again in a new window: entry 0 rendered again, so the oldest is now entry 1 (top 1) */
    body_t *b = cache_get(h, ADMIN_HTTP_METRICS, 0, t + 2000);
    CHECK(b && h->cache[0].kind == ADMIN_HTTP_METRICS && h->cache[0].at == t + 2000);
    body_release(b);
    b = cache_get(h, ADMIN_HTTP_STATS, 9, t + 2001);           /* a new variant replaces the oldest */
    CHECK(b && h->cache[1].kind == ADMIN_HTTP_STATS && h->cache[1].top == 9);
    for (int i = 2; i < ADMIN_CACHE_N; i++)
        CHECK(h->cache[i].kind == ADMIN_HTTP_STATS && h->cache[i].top == (size_t)i);
    body_release(b);
    for (int i = 0; i < ADMIN_CACHE_N; i++)
        body_release(h->cache[i].body);
    free(h);
}

static void timeouts(void)
{
    /* proves: F-ADMIN-LIMITS */
    hstate *h = calloc(1, sizeof *h);
    CHECK_EQ(poll_timeout(h, 100), -1);
    h->n = 3;
    h->c[0].deadline = 3000;
    h->c[1].deadline = 2500;                        /* the first deadline: not the one in place 0 */
    h->c[2].deadline = 2700;
    CHECK_EQ(poll_timeout(h, 1000), 1500);
    h->c[0].deadline = 1000;                        /* due now: poll returns at once */
    CHECK_EQ(poll_timeout(h, 1000), 0);
    CHECK_EQ(poll_timeout(h, 1200), 0);             /* overdue */
    free(h);
}

static size_t drain(int fd, char *buf, size_t cap)
{
    size_t n = 0;
    struct pollfd pf = { .fd = fd, .events = POLLIN };
    while (n < cap - 1 && poll(&pf, 1, 2000) == 1) {
        ssize_t k = recv(fd, buf + n, cap - 1 - n, 0);
        if (k <= 0)
            break;
        n += (size_t)k;
    }
    buf[n] = '\0';
    return n;
}

static void refusals(void)
{
    /* proves: F-ADMIN-LIMITS */
    static const char busy[] = "HTTP/1.0 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Type: text/plain\r\n"
                               "Content-Length: 21\r\nConnection: close\r\n\r\ntoo many connections\n";
    static const char many[] = "HTTP/1.0 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain\r\n"
                               "Content-Length: 18\r\nConnection: close\r\n\r\ntoo many requests\n";
    char buf[512];
    for (int full = 0; full < 2; full++) {
        int sp[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        hstate hz = { 0 };
        refuse(&hz, sp[0], ADMIN_REFUSED_LIMIT, full);   /* closes sp[0] */
        size_t n = drain(sp[1], buf, sizeof buf);
        const char *want = full ? busy : many;
        CHECK(n == strlen(want) && !memcmp(buf, want, n));   /* exactly the reply: no NUL after it */
        close(sp[1]);
    }
}

static void users_file(char *path, size_t cap)
{
    snprintf(path, cap, "/tmp/titer-admin-users-XXXXXX");
    int fd = mkstemp(path);
    static const char U[] = "prom:scrape-pw\n";
    CHECK(fd >= 0 && write(fd, U, sizeof U - 1) == (ssize_t)(sizeof U - 1));
    close(fd);
}

static char last_out[1024];                         /* the whole answer of the last request() */

/* one request through hconn_request; the status line of the answer ("" when none) */
static const char *request(hstate *h, hconn *c, const char *head, uint64_t now, char *status, size_t cap)
{
    char copy[512];
    snprintf(copy, sizeof copy, "%s", head);
    c->req = copy;
    c->len = strlen(copy);
    c->body = NULL;
    hconn_request(h, c, now);
    size_t l = c->out.p ? strcspn(c->out.p, "\r") : 0;
    snprintf(status, cap, "%.*s", (int)l, c->out.p ? c->out.p : "");
    snprintf(last_out, sizeof last_out, "%s", c->out.p ? c->out.p : "");
    if (c->out.p && strstr(c->out.p, "429"))
        CHECK(c->out.len == strlen(c->out.p));      /* no NUL after the body */
    sbuf_free(&c->out);
    body_release(c->body);
    c->body = NULL;
    c->req = NULL;
    return status;
}

static void backoff(void)
{
    /* proves: F-ADMIN-LOGIN F-ADMIN-LIMITS */
    char path[64], err[256], st[64];
    users_file(path, sizeof path);
    config cfg = { 0 };
    snprintf(cfg.admin_users, sizeof cfg.admin_users, "%s", path);
    const config *lc = live_new(&cfg, err, sizeof err);
    unlink(path);
    CHECK(lc != NULL);
    if (!lc)
        return;
    live_publish(lc);
    hstate *h = calloc(1, sizeof *h);
    hconn c = { .fd = -1 };
    client_ent *e = &h->cl[c.client];
    static const char bad[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTp4\r\n\r\n";        /* prom:x */
    static const char good[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTpzY3JhcGUtcHc=\r\n\r\n";
    static const char none[] = "GET /metrics HTTP/1.1\r\n\r\n";
    const uint64_t t = 1000000;
    CHECK_STR(request(h, &c, bad, t, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(e->blocked_until == t + ADMIN_BACKOFF_MIN_MS);    /* 250 ms after the first */
    /* in the backoff a login is not checked: 401 with the reason, so that a browser asks again */
    CHECK_STR(request(h, &c, good, t + 249, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(strstr(last_out, "Retry-After: 1\r\n") && strstr(last_out, "WWW-Authenticate: Basic realm=\"titer\"\r\n") &&
          strstr(last_out, "\r\n\r\nlogin refused: too many failed logins from this address, try again in 1 s\n"));
    /* a request without a login (a browser's first one) is answered as usual and adds no failure */
    CHECK_STR(request(h, &c, none, t + 100, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(strstr(last_out, "\r\n\r\nauthorization required\n") && e->blocked_until == t + ADMIN_BACKOFF_MIN_MS);
    CHECK_STR(request(h, &c, good, t + 250, st, sizeof st), "HTTP/1.0 200 OK");    /* over */
    /* without a login no backoff starts: the right login right after it is answered (a browser) */
    CHECK_STR(request(h, &c, none, t + 260, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(e->blocked_until == t + ADMIN_BACKOFF_MIN_MS);
    CHECK_STR(request(h, &c, good, t + 261, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK_STR(request(h, &c, bad, t + 300, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(e->blocked_until == t + 300 + 250);       /* the good login started the count again */
    CHECK_STR(request(h, &c, bad, t + 600, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(e->blocked_until == t + 600 + 500);       /* doubled */
    for (int i = 0; i < 20; i++)
        request(h, &c, bad, t + 10000 + (uint64_t)i * 10000, st, sizeof st);
    CHECK(e->blocked_until == t + 200000 + ADMIN_BACKOFF_MAX_MS);   /* at most 8 s */
    /* a minute without a failure: the count starts again (exactly 60 s after the last one) */
    CHECK_STR(request(h, &c, bad, t + 200000 + ADMIN_BACKOFF_RESET_MS, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(e->blocked_until == t + 200000 + ADMIN_BACKOFF_RESET_MS + 250);
    for (int i = 0; i < ADMIN_CACHE_N; i++)
        body_release(h->cache[i].body);
    free(h);
    live_shutdown();
}

/* a connection of ip as hconn_accept makes it */
static hconn conn_of(hstate *h, const char *ip, uint64_t now)
{
    struct sockaddr_storage sa = addr(ip);
    hconn c = { .fd = -1, .client = client_find(h, &sa, now) };
    h->cl[c.client].seen = now;
    prefix_key(&sa, c.pkey);
    return c;
}

/* the network entry of ip */
static int net_of(hstate *h, const char *ip, uint64_t now)
{
    struct sockaddr_storage sa = addr(ip);
    uint8_t k[17];
    prefix_key(&sa, k);
    return prefix_find(h, k, now);
}

/* the first network 2001:db8:G::/48 from G = from on whose slot of the side table is free: the slots
 * come from a keyed hash under a random key, so a fixed network may collide with one that holds a slot */
static unsigned free_net(hstate *h, unsigned from)
{
    for (unsigned g = from; g < 0x10000; g++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x::1", g);
        struct sockaddr_storage sa = addr(ip);
        uint8_t k[17];
        prefix_key(&sa, k);
        if (!h->pf[side_slot(h, k)].used)
            return g;
    }
    CHECK(0);
    return from;
}

/* the logins checked so far: each wrong one counts as auth */
static uint64_t checked_wrong(void) { return atomic_load(&g_refused[ADMIN_REFUSED_AUTH]); }

/* One address guessing is held by its own backoff and leaves its network alone; a
 * second failing address holds the network (IPv4 /24, IPv6 /48): in each of its backoffs ADMIN_NET_CHECKS
 * logins of untrusted addresses are checked (a right one served), the others refused unchecked; logins
 * of untrusted addresses are checked at most ADMIN_AUTH_RATE a second in all, those with recent failures
 * only within their share, 429 beyond; an address that logged in well in the last day is always
 * checked; networks with a recent failure keep their entries, the others that come share the overflow
 * entry, which has a backoff of its own and picks the share by the address's failures; the entry is
 * looked up again at the request */
static void prefixes(void)
{
    /* proves: F-ADMIN-LOGIN F-ADMIN-LIMITS */
    char path[64], err[256], st[64];
    users_file(path, sizeof path);
    config cfg = { 0 };
    snprintf(cfg.admin_users, sizeof cfg.admin_users, "%s", path);
    const config *lc = live_new(&cfg, err, sizeof err);
    unlink(path);
    CHECK(lc != NULL);
    if (!lc)
        return;
    live_publish(lc);
    hstate *h = calloc(1, sizeof *h);
    static const char bad[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTp4\r\n\r\n";        /* prom:x */
    static const char good[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTpzY3JhcGUtcHc=\r\n\r\n";
    uint64_t t = 1000000;
    /* the operator's address logs in well: trusted from now on */
    hconn ca = conn_of(h, "2001:db8:1:ffff::1", t);
    CHECK_STR(request(h, &ca, good, t, st, sizeof st), "HTTP/1.0 200 OK");
    /* the first failing address of a /48: the network not held; the second: held */
    hconn g1 = conn_of(h, "2001:db8:1:1::1", t + 10);
    request(h, &g1, bad, t + 10, st, sizeof st);
    int pn = net_of(h, "2001:db8:1:1::1", t + 10);
    CHECK(h->pf[pn].addrs == 1 && h->pf[pn].blocked_until <= t + 10);
    hconn g2 = conn_of(h, "2001:db8:1:2::1", t + 20);
    request(h, &g2, bad, t + 20, st, sizeof st);
    CHECK(h->pf[pn].addrs == 2 && h->pf[pn].blocked_until == t + 20 + ADMIN_BACKOFF_MIN_MS);
    CHECK_EQ(h->pf[pn].checks, ADMIN_NET_CHECKS);
    /* in the held network a right password of a new address is checked and served (one of the network's
     * checks), a wrong one uses the other, and then nothing more is compared: refused as the network's */
    hconn nw = conn_of(h, "2001:db8:1:3::1", t + 30);
    CHECK_STR(request(h, &nw, good, t + 30, st, sizeof st), "HTTP/1.0 200 OK");
    hconn g3 = conn_of(h, "2001:db8:1:4::1", t + 31);
    uint64_t c0 = checked_wrong();
    request(h, &g3, bad, t + 31, st, sizeof st);
    CHECK(checked_wrong() == c0 + 1 && h->pf[pn].checks == 0);
    hconn g4 = conn_of(h, "2001:db8:1:5::1", t + 32);
    CHECK_STR(request(h, &g4, good, t + 32, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK(strstr(last_out, "too many failed logins from this network") != NULL);
    request(h, &g4, bad, t + 33, st, sizeof st);
    CHECK(checked_wrong() == c0 + 1);               /* not compared */
    /* the trusted address is served inside it; after the backoff a right login of g4 is served */
    CHECK_STR(request(h, &ca, good, t + 34, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK_STR(request(h, &g4, good, h->pf[pn].blocked_until, st, sizeof st), "HTTP/1.0 200 OK");
    /* a flood from networks with failures: 50 /48s each with a failure (made at the fresh bucket's rate),
     * then 1000 guesses in 1 s from new /64s of them: at most the failing bucket's burst and rate are
     * compared; a right login from a network without failures is served during it, and so is the trusted
     * address */
    t += 100000;
    for (unsigned i = 0; i < 50; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x:1::1", 0x2000 + i);
        hconn c = conn_of(h, ip, t + (uint64_t)i * 250);
        request(h, &c, bad, t + (uint64_t)i * 250, st, sizeof st);
    }
    t += 50 * 250 + 3000;
    c0 = checked_wrong();
    uint64_t r0 = atomic_load(&g_refused[ADMIN_REFUSED_AUTH_RATE]);
    bool fresh_ok = false, trusted_ok = false;
    for (unsigned i = 0; i < 1000; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x:%x::1", 0x2000 + i % 50, 0x100 + i);
        hconn c = conn_of(h, ip, t + i);
        request(h, &c, bad, t + i, st, sizeof st);
        if (i == 500) {
            hconn fr = conn_of(h, "2001:db8:7777::1", t + i);
            fresh_ok = !strcmp(request(h, &fr, good, t + i, st, sizeof st), "HTTP/1.0 200 OK");
            trusted_ok = !strcmp(request(h, &ca, good, t + i, st, sizeof st), "HTTP/1.0 200 OK");
        }
    }
    uint64_t compared = checked_wrong() - c0, limited = atomic_load(&g_refused[ADMIN_REFUSED_AUTH_RATE]) - r0;
    CHECK(compared <= ADMIN_AUTH_FAILING_BURST + ADMIN_AUTH_FAILING_RATE && compared >= ADMIN_AUTH_FAILING_BURST / 2 &&
          limited > 0);                         /* within the failing share */
    CHECK(fresh_ok && trusted_ok);
    /* both kinds at once, 1000 each in 1 s: all compared together within the total bucket */
    t += 100000;
    c0 = checked_wrong();
    for (unsigned i = 0; i < 2000; i++) {
        char ip[64];
        if (i & 1)
            snprintf(ip, sizeof ip, "2001:dba:%x:1::1", i);                     /* networks without failures */
        else
            snprintf(ip, sizeof ip, "2001:db8:%x:%x::1", 0x2000 + i % 50, 0x4000 + i);   /* with */
        hconn c = conn_of(h, ip, t + i / 2);
        request(h, &c, bad, t + i / 2, st, sizeof st);
    }
    compared = checked_wrong() - c0;
    CHECK(compared <= ADMIN_AUTH_BURST + ADMIN_AUTH_RATE && compared >= ADMIN_AUTH_BURST);
    /* a flood from 1000 networks without failures in 1 s: the fresh bucket bounds it the same way */
    t += 100000;
    c0 = checked_wrong();
    for (unsigned i = 0; i < 1000; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db9:%x:1::1", i);
        hconn c = conn_of(h, ip, t + i);
        request(h, &c, bad, t + i, st, sizeof st);
    }
    compared = checked_wrong() - c0;
    CHECK(compared <= ADMIN_AUTH_BURST + ADMIN_AUTH_RATE && compared >= ADMIN_AUTH_BURST);
    /* one address guessing in 192.0.2.0/24 for 10 s: held by its own backoff, its network untouched; a new
     * address of the network with the right password is served */
    t += 100000;
    hconn g = conn_of(h, "192.0.2.66", t);
    unsigned gchecked = 0;
    for (unsigned i = 0; i < 100; i++) {
        c0 = checked_wrong();
        request(h, &g, bad, t + (uint64_t)i * 100, st, sizeof st);
        gchecked += checked_wrong() != c0;
    }
    CHECK(gchecked >= 5 && gchecked <= 7);          /* 10 s: after 250, 500, 1000, 2000 and 4000 ms */
    int gn = net_of(h, "192.0.2.66", t + 9950);
    CHECK(h->pf[gn].addrs == 1 && h->pf[gn].fails == 0);
    hconn op = conn_of(h, "192.0.2.7", t + 9950);
    CHECK_STR(request(h, &op, good, t + 9950, st, sizeof st), "HTTP/1.0 200 OK");
    /* IPv4: one /24 is one network */
    CHECK(net_of(h, "192.0.2.1", t) == net_of(h, "192.0.2.200", t) && net_of(h, "192.0.2.1", t) != net_of(h, "192.0.3.1", t));
    /* a /48 in its first-address phase keeps its place while the table fills up with failing networks;
     * those that find no place share the overflow entry, which holds no one: a right login of a new address
     * mapped to it is served after two failures there; the /48's second address holds it */
    t += 100000;
    hconn f1 = conn_of(h, "2001:db8:aaaa:1::1", t);
    request(h, &f1, bad, t, st, sizeof st);
    int fa = net_of(h, "2001:db8:aaaa:1::1", t);
    for (unsigned i = 0; i < 2 * ADMIN_PREFIXES; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x:1::1", 0x5000 + i);
        uint64_t now = t + 1 + (uint64_t)i * 110;      /* within a minute; about half of them compared */
        hconn c = conn_of(h, ip, now);
        request(h, &c, bad, now, st, sizeof st);
    }
    uint64_t tf = t + 1 + 2 * ADMIN_PREFIXES * 110;
    CHECK(net_of(h, "2001:db8:aaaa:1::1", tf) == fa && h->pf[fa].addrs == 1);
    /* the table is full of failing networks: new ones get slots of the side table, each its own (two
     * networks there do not hold each other, an address's own backoff is never the slot's) */
    uint64_t ts = tf + 2500;                        /* the total bucket has refilled */
    hconn f2 = conn_of(h, "2001:db8:aaaa:2::1", ts);         /* the /48 kept in the table: its second address */
    request(h, &f2, bad, ts, st, sizeof st);
    CHECK(h->pf[fa].addrs == 2 && h->pf[fa].blocked_until > ts);
    unsigned gx = free_net(h, 0xee01);
    char xa1[64], xa2[64], xa9[64];
    snprintf(xa1, sizeof xa1, "2001:db8:%x:1::1", gx);
    snprintf(xa2, sizeof xa2, "2001:db8:%x:2::1", gx);
    snprintf(xa9, sizeof xa9, "2001:db8:%x:9::1", gx);
    int x1 = net_of(h, xa1, ts);
    CHECK(x1 >= ADMIN_PREFIXES);
    char x2ip[64] = "";
    int x2 = -1;
    snprintf(x2ip, sizeof x2ip, "2001:db8:%x:1::1", free_net(h, 0xef00));
    x2 = net_of(h, x2ip, ts);
    CHECK(x2 >= ADMIN_PREFIXES && x2 != x1);
    hconn s1 = conn_of(h, xa1, ts);
    request(h, &s1, bad, ts, st, sizeof st);
    h->pf[x1].fails = 5;                            /* (as after earlier failures: the slot's next step is long) */
    hconn s2 = conn_of(h, xa2, ts + 1);   /* after s1 failed: its entry is kept */
    request(h, &s2, bad, ts + 1, st, sizeof st);
    CHECK(h->pf[x1].addrs == 2 && h->pf[x1].blocked_until > ts + 1);
    CHECK(h->cl[s2.client].blocked_until == h->pf[x1].blocked_until);   /* its network's slot: waits as long */
    hconn sx = conn_of(h, x2ip, ts + 2);
    CHECK_STR(request(h, &sx, good, ts + 2, st, sizeof st), "HTTP/1.0 200 OK");  /* not held by x1 */
    /* the failing share used up: a client of the side table without failures of its own uses the others'
     * share and is served; one with a failure of its own (its own backoff over) is not checked: 429 */
    h->auth[1].tokens = 0;
    h->auth[1].refill = ts + 2;
    char ova[64];
    snprintf(ova, sizeof ova, "2001:db8:%x:1::1", free_net(h, 0xeeee));
    hconn ov = conn_of(h, ova, ts + 2);             /* a network with a slot of its own, no failures */
    CHECK(net_of(h, ova, ts + 2) >= ADMIN_PREFIXES);
    CHECK_STR(request(h, &ov, good, ts + 2, st, sizeof st), "HTTP/1.0 200 OK");
    h->cl[s1.client].blocked_until = 0;
    h->pf[x1].blocked_until = 0;
    CHECK_STR(request(h, &s1, good, ts + 2, st, sizeof st), "HTTP/1.0 429 Too Many Requests");
    hconn sn = conn_of(h, xa9, ts + 2);    /* no failure of its own: its network's slot counts */
    CHECK_STR(request(h, &sn, good, ts + 2, st, sizeof st), "HTTP/1.0 429 Too Many Requests");
    /* a network whose slot collides with x1's (found by the slot hash): it shares the slot, but takes its
     * share and its own backoff by the address only */
    char yip[64] = "";
    struct sockaddr_storage ysa;
    uint8_t ykey[17];
    bool found = false;
    for (unsigned i = 0; i < 200000 && !found; i++) {
        snprintf(yip, sizeof yip, "2001:%x:%x::1", 0xd000 + i / 60000, i % 60000);
        ysa = addr(yip);
        prefix_key(&ysa, ykey);
        found = side_slot(h, ykey) == x1 && memcmp(ykey, h->pf[x1].key, 17);
    }
    CHECK(found);
    hconn y = conn_of(h, yip, ts + 2);
    CHECK_EQ(net_of(h, yip, ts + 2), x1);          /* shared: x1 has recent failures */
    CHECK_STR(request(h, &y, good, ts + 2, st, sizeof st), "HTTP/1.0 200 OK");    /* the others' share */
    h->pf[x1].fails = 5;
    request(h, &y, bad, ts + 3, st, sizeof st);
    CHECK(h->cl[y.client].blocked_until == ts + 3 + ADMIN_BACKOFF_MIN_MS && h->pf[x1].blocked_until > ts + 3 + 1000);
    h->auth[1].tokens = (uint64_t)ADMIN_AUTH_FAILING_BURST * 1000;
    h->pf[x1].blocked_until = ts + 1 + ADMIN_BACKOFF_MIN_MS;
    /* a network that failed in the side table moves its state when the table frees a place: its hold, and
     * two addresses failing across the move still hold it */
    unsigned gw = free_net(h, 0xee21);
    char wa1[64], wa2[64];
    snprintf(wa1, sizeof wa1, "2001:db8:%x:1::1", gw);
    snprintf(wa2, sizeof wa2, "2001:db8:%x:2::1", gw);
    hconn w1 = conn_of(h, wa1, ts + 4);
    request(h, &w1, bad, ts + 4, st, sizeof st);
    hconn w2 = conn_of(h, wa2, ts + 5);
    request(h, &w2, bad, ts + 5, st, sizeof st);
    int ws = net_of(h, wa1, ts + 5);
    CHECK(ws >= ADMIN_PREFIXES && h->pf[ws].addrs == 2);
    uint64_t wb = h->pf[ws].blocked_until;
    CHECK(wb > ts + 5);
    int fr1 = fa == 0 ? 1 : 0;                      /* a place of the table freed */
    h->pf[fr1].used = false;
    CHECK_EQ(net_of(h, wa1, ts + 6), fr1);
    CHECK(h->pf[fr1].addrs == 2 && h->pf[fr1].blocked_until == wb && !h->pf[ws].used);
    unsigned gz = free_net(h, 0xee31);
    char za1[64], za2[64];
    snprintf(za1, sizeof za1, "2001:db8:%x:1::1", gz);
    snprintf(za2, sizeof za2, "2001:db8:%x:2::1", gz);
    hconn z1 = conn_of(h, za1, ts + 7);
    request(h, &z1, bad, ts + 7, st, sizeof st);
    int zs = net_of(h, za1, ts + 7);
    CHECK(zs >= ADMIN_PREFIXES && h->pf[zs].addrs == 1);
    int fr2 = fr1 + 1 == fa ? fr1 + 2 : fr1 + 1;
    h->pf[fr2].used = false;
    hconn z2 = conn_of(h, za2, ts + 8);
    request(h, &z2, bad, ts + 8, st, sizeof st);
    CHECK(h->pf[fr2].addrs == 2 && h->pf[fr2].blocked_until > ts + 8 && !h->pf[zs].used);
    /* x1 guessing: of 50 guesses in 100 ms from new addresses of it at most its checks are compared */
    c0 = checked_wrong();
    for (unsigned i = 0; i < 50; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x:%x::1", gx, 0x100 + i);
        hconn c = conn_of(h, ip, ts + 3 + i * 2);
        request(h, &c, bad, ts + 3 + i * 2, st, sizeof st);
    }
    CHECK(checked_wrong() - c0 <= ADMIN_NET_CHECKS);
    /* a flood with the table full: 1000 guesses in 1 s from 1000 new networks, within the total bucket */
    uint64_t tq = ts + 200;
    c0 = checked_wrong();
    for (unsigned i = 0; i < 1000; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:dbb:%x:1::1", i);
        hconn c = conn_of(h, ip, tq + i);
        request(h, &c, bad, tq + i, st, sizeof st);
    }
    CHECK(checked_wrong() - c0 <= ADMIN_AUTH_BURST + ADMIN_AUTH_RATE);
    /* a connection whose network's entry was replaced while it was open: its failure counts for its own
     * network, not for the one that took the place (networks without failures replace each other) */
    t = tf + 2 * ADMIN_BACKOFF_RESET_MS;            /* every failure above is old now */
    hconn late = conn_of(h, "2001:db8:5555::1", t);
    int old = net_of(h, "2001:db8:5555::1", t);
    for (unsigned i = 0; i < 2 * ADMIN_PREFIXES; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "2001:db8:%x::1", 0x9000 + i);
        net_of(h, ip, t + 1 + i);
    }
    CHECK(memcmp(h->pf[old].key, late.pkey, 17) != 0);  /* replaced */
    request(h, &late, bad, t + 1000, st, sizeof st);
    CHECK(h->pf[old].addrs == 0 && h->pf[net_of(h, "2001:db8:5555::1", t + 1001)].addrs == 1);
    /* an address in a backoff is not evicted by addresses without failures */
    t += 10000;
    hconn c1 = conn_of(h, "198.51.100.7", t);
    int ci = c1.client;
    request(h, &c1, bad, t, st, sizeof st);
    for (unsigned i = 0; i < 2 * ADMIN_CLIENTS; i++) {
        char ip[64];
        snprintf(ip, sizeof ip, "203.0.%u.%u", i / 200, i % 200 + 1);
        conn_of(h, ip, t + 1 + i);
    }
    struct sockaddr_storage a1 = addr("198.51.100.7");
    CHECK(client_find(h, &a1, t + 1000) == ci && h->cl[ci].fails == 1);
    for (int i = 0; i < ADMIN_CACHE_N; i++)
        body_release(h->cache[i].body);
    free(h);
    live_shutdown();
}

/* A good login clears the address's failures and its place among its network's failing addresses when they were all
 * of the same login: a user who mistyped a password once, logged in and mistyped it again does not
 * put the network in a backoff. Two failing addresses still do, and the network's running backoff stays when one of
 * them logs in. A good login of another user clears nothing: an account does not reset the backoff of guesses at
 * another one from the same address. */
static void login_clear(void)
{
    /* proves: F-ADMIN-LOGIN */
    char path[64], err[256], st[64];
    snprintf(path, sizeof path, "/tmp/titer-admin-users-XXXXXX");
    int fd = mkstemp(path);
    static const char U[] = "prom:scrape-pw\nops:ops-pw\n";
    CHECK(fd >= 0 && write(fd, U, sizeof U - 1) == (ssize_t)(sizeof U - 1));
    close(fd);
    config cfg = { 0 };
    snprintf(cfg.admin_users, sizeof cfg.admin_users, "%s", path);
    const config *lc = live_new(&cfg, err, sizeof err);
    unlink(path);
    CHECK(lc != NULL);
    if (!lc)
        return;
    live_publish(lc);
    hstate *h = calloc(1, sizeof *h);
    static const char bad[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTp4\r\n\r\n";        /* prom:x */
    static const char good[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic cHJvbTpzY3JhcGUtcHc=\r\n\r\n";
    static const char obad[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic b3BzOng=\r\n\r\n";        /* ops:x */
    static const char ogood[] = "GET /metrics HTTP/1.1\r\nAuthorization: Basic b3BzOm9wcy1wdw==\r\n\r\n";
    uint64_t t = 1000000;
    /* failure, good login, failure of one address and user: the address counted once, the count started again, the
     * network not held (a new address of it logs in at once) */
    hconn a = conn_of(h, "198.51.100.1", t);
    CHECK_STR(request(h, &a, bad, t, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    int an = net_of(h, "198.51.100.1", t);
    CHECK_EQ(h->pf[an].addrs, 1);
    CHECK_STR(request(h, &a, good, t + 300, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK_EQ(h->pf[an].addrs, 0);
    CHECK_STR(request(h, &a, bad, t + 600, st, sizeof st), "HTTP/1.0 401 Unauthorized");
    CHECK_EQ(h->pf[an].addrs, 1);
    CHECK(h->pf[an].blocked_until <= t + 600);
    CHECK(h->cl[a.client].blocked_until == t + 600 + ADMIN_BACKOFF_MIN_MS);
    hconn a2 = conn_of(h, "198.51.100.2", t + 601);
    CHECK_STR(request(h, &a2, good, t + 601, st, sizeof st), "HTTP/1.0 200 OK");
    /* the same address failing again and again in one row is still one failing address */
    for (unsigned i = 0; i < 4; i++)
        request(h, &a, bad, t + 10000 + i * 9000, st, sizeof st);
    CHECK(h->pf[an].addrs == 1 && h->pf[an].blocked_until <= t + 40000);
    /* two failing addresses hold the network; one of them logging in leaves the running backoff alone */
    t += 200000;
    hconn b1 = conn_of(h, "203.0.113.1", t), b2 = conn_of(h, "203.0.113.2", t + 1);
    request(h, &b1, bad, t, st, sizeof st);
    request(h, &b2, bad, t + 1, st, sizeof st);
    int bn = net_of(h, "203.0.113.1", t + 1);
    CHECK(h->pf[bn].addrs == 2 && h->pf[bn].blocked_until == t + 1 + ADMIN_BACKOFF_MIN_MS);
    CHECK(h->cl[b2.client].blocked_until == t + 1 + ADMIN_BACKOFF_MIN_MS);
    hconn b3 = conn_of(h, "203.0.113.3", t + 2);
    request(h, &b3, bad, t + 2, st, sizeof st);     /* one of the network's checks: a third failing address */
    uint64_t held = h->pf[bn].blocked_until;
    CHECK(held > t + 2 + ADMIN_BACKOFF_MIN_MS);
    CHECK_STR(request(h, &b1, good, t + 300, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK(h->pf[bn].addrs == 2 && h->pf[bn].blocked_until == held);
    /* a login of another user clears nothing: ops guessed, prom logs in, ops guesses on doubled */
    t += 200000;
    hconn g = conn_of(h, "192.0.2.10", t);
    request(h, &g, obad, t, st, sizeof st);
    int gn = net_of(h, "192.0.2.10", t);
    CHECK_STR(request(h, &g, good, t + 300, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK(h->cl[g.client].fails == 1 && h->pf[gn].addrs == 1);
    request(h, &g, obad, t + 600, st, sizeof st);
    CHECK(h->cl[g.client].blocked_until == t + 600 + 2 * ADMIN_BACKOFF_MIN_MS);
    uint64_t tg = t + 2000;
    for (unsigned i = 0; i < 6; i++, tg += ADMIN_BACKOFF_MAX_MS + 100) {
        CHECK_STR(request(h, &g, good, tg, st, sizeof st), "HTTP/1.0 200 OK");
        request(h, &g, obad, tg + 1, st, sizeof st);
    }
    CHECK(h->cl[g.client].blocked_until == tg - ADMIN_BACKOFF_MAX_MS - 100 + 1 + ADMIN_BACKOFF_MAX_MS);
    CHECK_EQ(h->pf[gn].addrs, 1);
    /* failures of two users, then a good login of one of them: not cleared either */
    t += 200000;
    hconn m = conn_of(h, "192.0.2.20", t);
    request(h, &m, bad, t, st, sizeof st);
    request(h, &m, obad, t + 300, st, sizeof st);
    CHECK_STR(request(h, &m, ogood, t + 1000, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK_EQ(h->cl[m.client].fails, 2);
    /* only failures of ops: its own good login clears them */
    hconn o = conn_of(h, "192.0.2.30", t + 1001);
    request(h, &o, obad, t + 1001, st, sizeof st);
    CHECK_STR(request(h, &o, ogood, t + 1300, st, sizeof st), "HTTP/1.0 200 OK");
    CHECK_EQ(h->cl[o.client].fails, 0);
    for (int i = 0; i < ADMIN_CACHE_N; i++)
        body_release(h->cache[i].body);
    free(h);
    live_shutdown();
}

static int listener(struct sockaddr_in *a)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    socklen_t l = sizeof *a;
    *a = (struct sockaddr_in){ .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(fd >= 0 && bind(fd, (struct sockaddr *)a, l) == 0 && listen(fd, 16) == 0 &&
          getsockname(fd, (struct sockaddr *)a, &l) == 0);
    return fd;
}

static int dial(const struct sockaddr_in *a)
{
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0 && connect(fd, (const struct sockaddr *)a, sizeof *a) == 0);
    return fd;
}

/* dial, and the connection queued on the listener lfd once this returns: OpenBSD completes the loopback handshake
 * before connect(2) returns but may queue the connection on the listener a moment later, so that an accept at once
 * finds nothing; for a test that accepts itself */
static int dial_queued(const struct sockaddr_in *a, int lfd)
{
    int fd = dial(a);
    struct pollfd p = { lfd, POLLIN, 0 };
    CHECK(poll(&p, 1, 2000) == 1);
    return fd;
}

static void accepts(void)
{
    /* proves: F-ADMIN-LIMITS */
    struct sockaddr_in a;
    g_tcp = listener(&a);
    hstate *h = calloc(1, sizeof *h);
    h->lfd = g_tcp;
    struct sockaddr_storage lo = addr("127.0.0.1");
    client_ent *e = &h->cl[client_find(h, &lo, 5000)];
    e->blocked_until = 5000;                        /* the backoff ends now: accepted */
    int fd = dial_queued(&a, g_tcp);
    hconn_accept(h, 5000);
    CHECK(h->n == 1 && e->conns == 1);
    e->blocked_until = 5001;                        /* in a backoff: still accepted, the request decides */
    int fd2 = dial_queued(&a, g_tcp);
    hconn_accept(h, 5000);
    CHECK(h->n == 2 && e->conns == 2);
    close(fd2);
    while (h->n)
        hconn_close(h, h->n - 1);
    close(fd);
    close(g_tcp);
    g_tcp = -1;
    free(h);
}

static void io(void)
{
    /* proves: F-ADMIN */
    hstate *h = calloc(1, sizeof *h);
    int sp[2];
    char buf[512];
    /* reading: nothing there yet (EAGAIN) keeps the connection; a peer reset ends it */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
    hconn c = { .fd = sp[0], .req = malloc(ADMIN_REQ_MAX), .cap = ADMIN_REQ_MAX };
    CHECK(!hconn_read(h, &c, 1000));
    CHECK(send(sp[0], "x", 1, 0) == 1);
    close(sp[1]);                                   /* closed with data unread: ECONNRESET for sp[0] */
    CHECK(hconn_read(h, &c, 1000));
    free(c.req);
    close(sp[0]);
    /* a whole head: answered and sent at once, then done */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
    c = (hconn){ .fd = sp[0], .req = malloc(ADMIN_REQ_MAX), .cap = ADMIN_REQ_MAX };
    static const char head[] = "GET /nothing HTTP/1.1\r\n\r\n";
    CHECK(send(sp[1], head, sizeof head - 1, 0) == (ssize_t)(sizeof head - 1));
    CHECK(hconn_read(h, &c, 1000) && c.req == NULL);
    close(sp[0]);
    CHECK(drain(sp[1], buf, sizeof buf) > 0 && !strncmp(buf, "HTTP/1.0 404 Not Found\r\n", 24));
    sbuf_free(&c.out);
    close(sp[1]);
    /* sending: a full socket buffer (EAGAIN) keeps the connection, a peer that is gone ends it */
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sp) == 0);
    c = (hconn){ .fd = sp[0] };
    int sndbuf = 65536;                             /* net.core.wmem_default may be 1 MiB or more */
    CHECK(setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof sndbuf) == 0);
    sbuf_init(&c.out, (size_t)8 << 20);
    for (int i = 0; i < 1 << 16; i++)
        sbuf_add(&c.out, "0123456789abcdef", 16);   /* 1 MiB: more than the socket takes */
    CHECK(!hconn_send(&c) && c.off > 0 && c.off < c.out.len);
    close(sp[1]);
    CHECK(hconn_send(&c));                          /* EPIPE */
    sbuf_free(&c.out);
    close(sp[0]);
    free(h);
}

static void thread(void)
{
    /* proves: F-ADMIN */
    struct sockaddr_in a;
    char err[256], buf[512];
    g_tcp = listener(&a);
    CHECK(admin_start(err, sizeof err) && g_http_running && !g_ctl_running);
    int idle = dial(&a);                            /* a head never finished: open at the stop */
    CHECK(send(idle, "GET /", 5, 0) == 5);
    int fd = dial(&a);                              /* accepted after the first (one queue) */
    static const char head[] = "GET /nothing HTTP/1.1\r\n\r\n";
    CHECK(send(fd, head, sizeof head - 1, 0) == (ssize_t)(sizeof head - 1));
    CHECK(drain(fd, buf, sizeof buf) > 0 && !strncmp(buf, "HTTP/1.0 404 ", 13));
    close(fd);
    admin_stop();
    CHECK(!g_http_running && g_tcp == -1 && g_ev == -1);
    struct timeval tv = { .tv_sec = 1 };
    setsockopt(idle, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    CHECK(recv(idle, buf, sizeof buf, 0) == 0);     /* the stop closed it */
    close(idle);
}

static void ctl_line(void)
{
    /* proves: F-CTL */
    static char line[ADMIN_REQ_MAX + 2];
    char buf[512];
    for (int over = 0; over < 2; over++) {
        size_t n = ADMIN_REQ_MAX - 1 + (size_t)over;    /* 8191 bytes and the newline: the largest */
        memcpy(line, "help", 4);
        memset(line + 4, ' ', n - 4);
        line[n] = '\n';
        int sp[2];
        CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
        CHECK(send(sp[1], line, n + 1, 0) == (ssize_t)(n + 1));
        serve(sp[0]);
        close_conn(sp[0]);
        drain(sp[1], buf, sizeof buf);
        CHECK(over ? !strncmp(buf, "ERR no complete request line", 28) : !strncmp(buf, "OK\n", 3));
        close(sp[1]);
    }
    /* a titer built without upgrade: titerctl upgrade is refused (ERR, exit status 1) */
    sbuf b;
    sbuf_init(&b, 4096);
    CHECK(!admin_command("upgrade", &b) && strstr(b.p, "upgrade: this titer was built without upgrade"));
    sbuf_free(&b);
}

int main(void)
{
    clients();
    tokens();
    cache();
    timeouts();
    refusals();
    backoff();
    prefixes();
    login_clear();
    accepts();
    io();
    thread();
    ctl_line();
    return T_DONE();
}
