/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The flow table and the records of quicrelay.c, built into this test with one hash bucket, so
 * that every flow is on the same chain: a lookup must compare listener, client and original
 * destination in full, and removing a flow must leave the others findable. Also the address
 * helpers, the access-log line and the recognition of another QUIC connection on a relayed
 * flow (the client Initial of RFC 9001 A.2 as golden file). Also, with a clock the test sets: the
 * connection IDs and limits of a server's Retry and of the datagrams held before a decision, the
 * facts read from a hello (a name of the largest size), the per-client hello count, the limits
 * changed by a reload, the poll time-out and the time-outs of flows, the end of the thread's
 * loop and a titerctl request it does not answer in time. The relay itself is tested end to end
 * by tests/integ/test_quic.py.
 */
#define QUIC_BUCKETS 1
/* time.h first: on 32-bit musl it renames clock_gettime to __clock_gettime64 by an asm label, which
 * would otherwise go to t_clock_gettime and replace the C library's clock in the whole test */
#include <time.h>
#define clock_gettime t_clock_gettime   /* quicrelay.c's monotonic clock, set by the test (t_mono) */
static int t_clock_gettime(clockid_t id, struct timespec *ts);
#include "../../src/quicrelay.c"
#undef clock_gettime

#include <arpa/inet.h>
#include "metrics.h"
#include "t.h"
#include "util.h"

static uint64_t t_mono;                 /* ms; 0: the real clock */

static int t_clock_gettime(clockid_t id, struct timespec *ts)
{
    if (id == CLOCK_MONOTONIC && t_mono) {
        ts->tv_sec = (time_t)(t_mono / 1000);
        ts->tv_nsec = (long)(t_mono % 1000) * 1000000;
        return 0;
    }
    return clock_gettime(id, ts);
}

static struct sockaddr_storage v4(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in *a = (struct sockaddr_in *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    inet_pton(AF_INET, ip, &a->sin_addr);
    return ss;
}

static struct sockaddr_storage v6(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a->sin6_addr);
    return ss;
}

static config cfg;

static void table(void)
{
    /* proves: F-QUIC-RELAY */
    struct sockaddr_storage p1 = v4("10.1.0.2", 5000), p1b = v4("10.1.0.2", 5001), p2 = v4("10.1.0.3", 5000),
                            o1 = v4("10.2.0.2", 443), o2 = v4("10.2.0.3", 443), o1b = v4("10.2.0.2", 444),
                            q1 = v6("fd01::2", 5000), q2 = v6("fd02::2", 443);
    flow *a = flow_new(0, &p1, &o1), *b = flow_new(0, &p2, &o1), *c = flow_new(0, &p1, &o2),
         *d = flow_new(1, &p1, &o1), *e = flow_new(0, &p1b, &o1), *f = flow_new(0, &p1, &o1b),
         *g = flow_new(0, &q1, &q2);
    CHECK(a && b && c && d && e && f && g);
    CHECK_EQ(g_nflows, 7);
    CHECK_EQ(g_npending, 7);
    /* each found by all of listener, client address and port, destination address and port */
    CHECK(find(0, &p1, &o1) == a);
    CHECK(find(0, &p2, &o1) == b);
    CHECK(find(0, &p1, &o2) == c);
    CHECK(find(1, &p1, &o1) == d);
    CHECK(find(0, &p1b, &o1) == e);
    CHECK(find(0, &p1, &o1b) == f);
    CHECK(find(0, &q1, &q2) == g);
    CHECK(find(0, &p2, &o2) == NULL);
    CHECK(find(2, &p1, &o1) == NULL);
    CHECK(find(0, &q1, &o1) == NULL);
    /* removed from the middle, the head and the tail of the chain */
    flow_free(b, NULL);
    CHECK(find(0, &p2, &o1) == NULL);
    CHECK(find(0, &p1, &o1) == a && find(0, &p1, &o2) == c && find(1, &p1, &o1) == d);
    flow_free(g, NULL);                         /* the last one added: the head */
    CHECK(find(0, &q1, &q2) == NULL && find(0, &p1, &o1b) == f);
    flow_free(a, NULL);                         /* the first one added: the tail */
    CHECK(find(0, &p1, &o1) == NULL && find(0, &p1b, &o1) == e && find(1, &p1, &o1) == d);
    CHECK_EQ(g_nflows, 4);
    CHECK_EQ(g_npending, 4);
    /* hello_end gives back the place of a flow that waited for a hello, once */
    hello_end(c);
    hello_end(c);
    CHECK_EQ(g_npending, 3);
    CHECK_EQ(g_nflows, 4);
    while (g_flows)
        flow_free(g_flows, NULL);
    free_dead();
    CHECK_EQ(g_nflows, 0);
    CHECK_EQ(g_npending, 0);
    CHECK(g_hash[0] == NULL);

    /* at most QUIC_PENDING flows wait for a hello */
    for (int i = 0; i < QUIC_PENDING; i++) {
        struct sockaddr_storage p = v4("10.1.0.2", (uint16_t)(10000 + i));
        CHECK(flow_new(0, &p, &o1) != NULL);
    }
    struct sockaddr_storage p = v4("10.1.0.2", 20000);
    CHECK(flow_new(0, &p, &o1) == NULL);
    CHECK_EQ(g_nflows, QUIC_PENDING);
    hello_end(g_flows);                         /* decided: no longer waiting, so room for one */
    CHECK(flow_new(0, &p, &o1) != NULL);
    CHECK(flow_new(0, &p1, &o1) == NULL);
    while (g_flows)
        flow_free(g_flows, NULL);
    free_dead();
}

static void addresses(void)
{
    struct sockaddr_storage m = v6("::ffff:10.1.0.2", 7), p6 = v6("fd01::2", 8), p4 = v4("10.1.0.2", 9), z = v6("::", 1);
    unmap(&m);
    CHECK(m.ss_family == AF_INET && ((struct sockaddr_in *)&m)->sin_addr.s_addr == inet_addr("10.1.0.2") &&
          port_of(&m) == 7);
    struct sockaddr_storage keep = p6;
    unmap(&p6);
    CHECK(memcmp(&keep, &p6, sizeof keep) == 0);
    keep = p4;
    unmap(&p4);
    CHECK(memcmp(&keep, &p4, sizeof keep) == 0);
    keep = z;
    unmap(&z);
    CHECK(memcmp(&keep, &z, sizeof keep) == 0);
    CHECK_EQ(port_of(&p6), 8);
    CHECK_EQ(port_of(&p4), 9);
    CHECK_EQ(sa_len(&p4), sizeof(struct sockaddr_in));
    CHECK_EQ(sa_len(&p6), sizeof(struct sockaddr_in6));
}

static void records(void)
{
    struct sockaddr_storage p = v4("10.1.0.2", 5000), o = v4("10.2.0.2", 443), u = v4("10.2.0.3", 443);
    flow *f = flow_new(0, &p, &o);
    CHECK(f != NULL);
    char line[1024];
    str_copy(f->host, "a.example");
    f->proto = P_QUIC;
    f->up = 1234;
    f->down = 56789;
    logfmt fa, fe;
    logfmt_access_default(&fa);
    logfmt_all(&fe);
    size_t n = record(f, "closed", NULL, &fa, false, true, line, sizeof line);
    CHECK(n == strlen(line) && n > 21 && line[n - 1] == '\n');
    CHECK(strncmp(line + 21, "q 10.1.0.2:5000 10.2.0.2:443 a.example quic rule=0 closed up=1234 down=56789 ms=", 80) == 0);
    f->dst = u;                                 /* the destination it was sent to, once known */
    f->proto = P_UDP;
    f->host[0] = '\0';
    n = record(f, "denied", NULL, &fe, true, false, line, sizeof line);
    CHECK(n == strlen(line) && line[n - 1] == '}');
    CHECK(strstr(line, "\"listener\":\"q\",\"client\":\"10.1.0.2:5000\",\"dst\":\"10.2.0.3:443\",\"host\":\"\","
                       "\"proto\":\"udp\",\"rule\":0,\"result\":\"denied\",\"up\":1234,\"down\":56789,\"ms\":") != NULL);
    n = record(f, "denied", NULL, &fe, true, true, line, sizeof line);
    CHECK(line[n - 1] == '\n' && line[n - 2] == '}');
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, 40), 0);   /* does not fit: nothing */
    n = record(f, "closed", NULL, &fa, false, true, line, sizeof line);
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, n), 0);   /* one byte short (the NUL): nothing */
    CHECK_EQ(record(f, "closed", NULL, &fa, false, true, line, n + 1), n);
    flow_free(f, NULL);
    free_dead();
}

static void other_connection(void)
{
    /* proves: F-QUIC-RELAY */
    static uint8_t d[2048], bad[2048];
    FILE *fp = fopen("tests/golden/quic-v1-rfc9001.bin", "rb");
    CHECK(fp != NULL);
    if (!fp)
        return;
    size_t n = fread(d, 1, sizeof d, fp);
    fclose(fp);
    CHECK(n >= QUIC_MIN_DGRAM);
    static const uint8_t rfc_dcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
    flow f;
    memset(&f, 0, sizeof f);
    CHECK(new_connection(&f, d, n));                   /* a flow decided as plain UDP: any QUIC Initial */
    f.dcid_len = 8;
    memcpy(f.dcid, rfc_dcid, 8);
    CHECK(!new_connection(&f, d, n));                  /* the connection decided on */
    memset(f.dcid, 0x11, 8);
    CHECK(new_connection(&f, d, n));                   /* a client Initial under its own keys */
    f.dcid_len = 9;
    CHECK(new_connection(&f, d, n));                   /* DCID length differs */
    f.dcid_len = 8;
    memcpy(bad, d, n);
    bad[n - 1] ^= 1;                                   /* does not authenticate under its own keys: */
    CHECK(!new_connection(&f, bad, n));                /* a later Initial of the same connection */
    uint8_t *five = malloc(5);                         /* a long header cut after its version: */
    CHECK(five != NULL);
    if (five) {
        memcpy(five, d, 5);
        CHECK(!new_connection(&f, five, 5));           /* nothing read past its end */
        free(five);
    }
    memcpy(bad, d, n);
    bad[0] = 0x40;                                     /* short header */
    CHECK(!new_connection(&f, bad, n));
}

/* a long header up to the DCID: v1, the DCID of n bytes */
static size_t long_head(uint8_t *p, uint8_t first, const uint8_t *cid, uint8_t n)
{
    p[0] = first;
    p[1] = p[2] = p[3] = 0;
    p[4] = 1;
    p[5] = n;
    memcpy(p + 6, cid, n);
    return 6u + n;
}

/* a server's Retry to the client's DCID 0x11.., with the new connection ID scid */
static size_t retry_pkt(uint8_t *p, const uint8_t *scid, uint8_t sl)
{
    static const uint8_t cdcid[8] = { 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11 };
    size_t n = long_head(p, 0xf0, cdcid, 8);
    p[n++] = sl;
    memcpy(p + n, scid, sl);
    n += sl;
    memcpy(p + n, "tokn", 4);                           /* the token, then the integrity tag */
    memset(p + n + 4, 0x77, 16);
    return n + 20;
}

static void retries(void)
{
    /* proves: F-QUIC-RELAY */
    static const uint8_t cid[4] = { 0xa, 0xb, 0xc, 0xd };
    uint8_t d[64] = { 0 }, p[128], s1[8], s2[8];
    size_t hl = long_head(d, 0xc0, cid, 4);
    CHECK(same_dcid(d, hl, cid, 4));                    /* the header up to the DCID, nothing after it */
    CHECK(!same_dcid(d, hl - 1, cid, 4));
    d[5] = 5;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* another DCID length */
    d[5] = 4;
    d[9] = 0xe;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* another DCID */
    d[9] = 0xd;
    d[0] = 0x40;
    CHECK(!same_dcid(d, 30, cid, 4));                   /* a short header: no version, no DCID length */
    memset(s1, 0x51, 8);
    memset(s2, 0x52, 8);
    flow *f = calloc(1, sizeof *f);
    size_t n1 = retry_pkt(p, s1, 8);
    f->proto = P_QUIC;
    retry_seen(f, p, n1);                               /* no connection decided on yet (no DCID) */
    CHECK(!f->retried && !f->rqs && !f->rdcid_len);
    f->proto = P_UDP;
    f->dcid_len = 8;
    retry_seen(f, p, n1);                               /* a flow decided as plain UDP */
    CHECK(!f->retried && !f->rqs && !f->rdcid_len);
    f->proto = P_QUIC;
    retry_seen(f, p, n1);
    CHECK(f->retried && f->rqs && f->rdcid_len == 8 && !memcmp(f->rdcid, s1, 8));
    quic_hello_state *rqs = f->rqs;
    retry_seen(f, p, retry_pkt(p, s2, 8));              /* only the first Retry counts */
    CHECK(f->rqs == rqs && !memcmp(f->rdcid, s1, 8));
    /* the hello under the Retry's ID, after a first Initial of it: a datagram without an Initial
     * (a Handshake packet) waits for the next */
    f->held_tail = &f->held;
    f->rqs->version = QUIC_V1;
    f->rqs->dcid_len = 8;
    memcpy(f->rqs->dcid, s1, 8);
    uint8_t small[64];
    size_t sn = long_head(small, 0xe0, s1, 8);
    small[sn++] = 0;                                    /* SCID length, length 32 */
    small[sn++] = 0x40;
    small[sn++] = 32;
    memset(small + sn, 0x33, 32);
    sn += 32;
    quic_hello_state probe;
    tls_hello th;
    probe = *f->rqs;
    CHECK_EQ(quic_hello_feed(&probe, small, sn, g_scratch, &th), QUIC_IGNORED);
    retry_hello(f, small, sn);
    CHECK(f->rqs == rqs && f->rdcid_len == 8 && f->n_held == 1);
    /* at the hold limits it is dropped with what was held (counted as sent by the client) */
    for (int i = 1; i < QUIC_HOLD; i++)
        hold(f, small, 10);
    uint64_t want = f->held_bytes;
    retry_hello(f, small, sn);
    CHECK(!f->rqs && !f->rdcid_len && !f->n_held && f->up == want);
    f->rqs = malloc(sizeof *f->rqs);
    quic_hello_init(f->rqs);
    f->rdcid_len = 8;
    f->up = 0;
    static uint8_t big[QUIC_HOLD_BYTES];
    hold(f, big, QUIC_HOLD_BYTES - 1);
    hold(f, big, 1);                                    /* 64 KiB held: the byte limit */
    retry_hello(f, small, sn);
    CHECK(!f->rqs && f->up == QUIC_HOLD_BYTES);
    /* a long header with a zero-length DCID on a relayed flow without a Retry is relayed */
    int sp[2];
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0);
    f->sfd = sp[0];
    f->state = F_RELAY;
    f->up = 0;
    uint8_t z[40] = { 0 };
    long_head(z, 0xe0, cid, 0);
    from_client(f, z, sizeof z);
    CHECK(f->up == sizeof z);
    close(sp[0]);
    close(sp[1]);
    free(f);
}

static void holds(void)
{
    /* proves: F-QUIC-RELAY */
    flow *f = calloc(1, sizeof *f);
    f->held_tail = &f->held;
    f->state = F_RESOLVE;                               /* waiting for a lookup: held for the server */
    static uint8_t d[QUIC_HOLD_BYTES];
    for (int i = 0; i < QUIC_HOLD; i++)
        from_client(f, d, 10);
    CHECK(f->n_held == QUIC_HOLD && f->up == 0);
    from_client(f, d, 10);                              /* the 17th: not held, counted */
    CHECK(f->n_held == QUIC_HOLD && f->up == 10);
    held_free(f);
    from_client(f, d, QUIC_HOLD_BYTES - 1);
    from_client(f, d, 1);
    CHECK(f->n_held == 2 && f->held_bytes == QUIC_HOLD_BYTES);
    f->up = 0;
    from_client(f, d, 5);                               /* 64 KiB held: not held */
    CHECK(f->n_held == 2 && f->up == 5);
    held_free(f);
    free(f);
}

static void facts(void)
{
    /* proves: F-QUIC-RELAY */
    flow *f = calloc(1, sizeof *f);
    tls_hello *th = calloc(1, sizeof *th);
    conn_facts fs;
    char host[TITER_HOST_MAX + 1], ja4[JA4_LEN + 1];
    f->peer = v4("10.1.0.2", 5000);
    str_copy(th->sni, "a.example");
    th->sni_valid = true;
    memset(host, 'x', sizeof host);
    hello_facts(f, th, &fs, host, ja4);
    CHECK(!strcmp(host, "a.example") && fs.host == host);
    /* after a Retry: the same name and rule (no rules: none) */
    str_copy(f->host, "a.example");
    CHECK(same_decision(f, th));
    str_copy(th->sni, "b.example");
    CHECK(!same_decision(f, th));
    /* a name of the largest size, into the flow's own field: the fields after it stay */
    memset(th->sni, 'a', TITER_HOST_MAX);
    th->sni[TITER_HOST_MAX] = '\0';
    f->rs = (ruleset *)(uintptr_t)0x123457;
    hello_facts(f, th, &fs, f->host, ja4);
    CHECK(strlen(f->host) == TITER_HOST_MAX && f->rs == (ruleset *)(uintptr_t)0x123457);
    f->rs = NULL;
    CHECK(same_decision(f, th));
    free(th);
    free(f);
}

static void per_client(void)
{
    /* proves: F-QUIC-RELAY F-PROXY-LIMITS */
    flow *f = calloc(1, sizeof *f);
    climit *h = climit_new(QUIC_PENDING_CLIENT, QUIC_PENDING), *keep = g_hellos;
    g_hellos = h;
    uint8_t a[16] = { [10] = 0xff, [11] = 0xff, [12] = 10, [15] = 7 };
    bool c1, c2;
    CHECK(climit_acquire(h, a, &c1) && climit_acquire(h, a, &c2) && climit_count(h, a) == 2);
    memcpy(f->addr, a, 16);
    f->hello_held = true;
    f->held_tail = &f->held;
    hello_end(f);                                       /* decided */
    hello_end(f);                                       /* freed: the place is not given back twice */
    CHECK_EQ(climit_count(h, a), 1);
    g_hellos = keep;
    climit_free(h);
    free(f);
}

static void listeners(void)
{
    /* proves: F-QUIC-RELAY */
    listener_cfg l0 = cfg.listeners[0], l1 = cfg.listeners[1];
    cfg.listeners[0].addr = v4("127.0.0.1", 8443);     /* not a quic listener */
    cfg.listeners[1].addr = v4("127.0.0.1", 4433);
    g_nls = 1;
    g_ls[0] = (lsock){ .kind = K_LISTEN, .fd = 7, .li = 1 };
    struct sockaddr_storage q = v4("127.0.0.1", 4433), t = v4("127.0.0.1", 8443);
    CHECK(loops_back(&q) && !loops_back(&t));
    /* at most max: the descriptors and the counters */
    g_nls = 2;
    g_ls[1] = (lsock){ .kind = K_LISTEN, .fd = 8, .li = 0 };
    int ep = g_ep;
    g_ep = -1;                                          /* epoll_ctl fails: the flow is not watched */
    CHECK(!ep_add(0, &g_ls[0]) && !strncmp(g_ep_why, "cannot watch the flow's sockets: ", 33));
    g_ep = ep;
    int *one = malloc(sizeof *one);
    CHECK(quic_fds(one, 1) == 1 && one[0] == 7);
    free(one);
    quic_listener_stats *ls = malloc(sizeof *ls);
    CHECK(quic_stats(ls, 1) == 2 && !strcmp(ls[0].listener, "127.0.0.1:4433"));
    free(ls);
    /* /metrics: the families of the two listeners, no more */
    sbuf b;
    sbuf_init(&b, (size_t)4 << 20);
    metrics_prometheus(&b);
    int na = 0, nt = 0;
    for (const char *x = b.p; x && (x = strstr(x, "\ntiter_quic_flows_active{")); x++)
        na++;
    for (const char *x = b.p; x && (x = strstr(x, "\ntiter_quic_flows_total{")); x++)
        nt++;
    CHECK(na == 2 && nt == 2 * QR_COUNT);
    sbuf_free(&b);
    g_nls = CFG_MAX_LISTENERS;                          /* all of them: every counter of the last one */
    for (size_t i = 0; i < CFG_MAX_LISTENERS; i++)
        g_ls[i] = (lsock){ .kind = K_LISTEN, .fd = -1, .li = 0 };
    ls = malloc(CFG_MAX_LISTENERS * sizeof *ls);
    CHECK(quic_stats(ls, CFG_MAX_LISTENERS) == CFG_MAX_LISTENERS);
    free(ls);
    memset(g_ls, 0, sizeof g_ls);
    g_nls = 0;
    cfg.listeners[0] = l0;
    cfg.listeners[1] = l1;
}

static void lookups(void)
{
    /* proves: F-QUIC-RELAY */
    res_job *j = calloc(1, sizeof *j);
    j->n = RES_ADDRS;
    for (int k = 0; k < RES_ADDRS; k++)
        j->addr[k] = v6("fd02::2", 443);
    CHECK_EQ(pick_addr(j, AF_INET), 0);                 /* none of the client's family: the first */
    j->n = 3;
    j->addr[1] = v4("10.2.0.2", 443);
    j->addr[2] = v4("10.2.0.3", 443);
    CHECK_EQ(pick_addr(j, AF_INET), 1);                 /* the first of the client's family */
    CHECK_EQ(pick_addr(j, AF_INET6), 0);
    free(j);
}

static void reload_limits(void)
{
    /* proves: F-QUIC-RELAY F-PROXY-LIMITS */
    char err[256];
    g_climit = climit_new(2, 4);
    g_climit_max = 2;
    g_climit_cap = 4;
    g_hellos = climit_new(QUIC_PENDING_CLIENT, QUIC_PENDING);
    config c = cfg;
    c.max_connections_per_client = 3;                   /* a reload: 3 per client, still 4 in all */
    c.max_connections = 4;
    live_publish(live_new(&c, err, sizeof err));
    struct sockaddr_storage o = v4("10.2.0.2", 443);
    flow *f[6] = { 0 };
    for (int i = 0; i < 4; i++) {
        struct sockaddr_storage p = v4("10.1.0.7", (uint16_t)(1000 + i));
        f[i] = flow_new(0, &p, &o);
    }
    CHECK(f[0] && f[1] && f[2] && !f[3]);               /* the third from one address: the new limit */
    for (int i = 0; i < 4; i++)
        if (f[i])
            flow_free(f[i], NULL);
    free_dead();
    c.max_connections = 6;                              /* then 6 in all, 3 per client as before */
    live_publish(live_new(&c, err, sizeof err));
    char ip[32];
    for (int i = 0; i < 5; i++) {
        snprintf(ip, sizeof ip, "10.1.0.%d", 20 + i);
        struct sockaddr_storage p = v4(ip, 1000);
        f[i] = flow_new(0, &p, &o);
    }
    CHECK(f[0] && f[1] && f[2] && f[3] && f[4]);        /* 5 clients at once: more than the 4 before */
    CHECK_EQ(g_climit_cap, 6);                          /* the table sized for the new max_connections */
    for (int i = 0; i < 5; i++)
        if (f[i])
            flow_free(f[i], NULL);
    free_dead();
    live_shutdown();
    climit_free(g_climit);
    climit_free(g_hellos);
    g_climit = g_hellos = NULL;
}

static void timeouts(void)
{
    /* proves: F-QUIC-RELAY */
    CHECK_EQ(expire(), -1);                             /* no flow: no time-out */
    g_drained = true;
    CHECK_EQ(expire(), -1);                             /* draining without a deadline: none either */
    t_mono = 5000000;
    atomic_store(&g_deadline, t_mono + 500);
    CHECK_EQ(expire(), 500);                            /* draining: the deadline */
    atomic_store(&g_deadline, 0);
    g_drained = false;
    /* a lookup that has not come back by connect_timeout ends as resolve-timeout, also in the
     * millisecond it falls due */
    char err[256];
    live_publish(live_new(&cfg, err, sizeof err));
    struct sockaddr_storage p = v4("10.1.0.8", 1000), o = v4("10.2.0.2", 443);
    flow *f = flow_new(0, &p, &o);
    res_job *j = calloc(1, sizeof *j);
    CHECK(f && j);
    if (f && j) {
        str_copy(j->host, "slow.example");
        j->owner = f;
        f->res = j;
        f->state = F_RESOLVE;
        f->res_ms = t_mono - cfg.connect_timeout_ms;
        uint64_t before = atomic_load(&g_m_total[0][QR_RESOLVE_TIMEOUT]);
        expire();
        CHECK(atomic_load(&g_m_total[0][QR_RESOLVE_TIMEOUT]) == before + 1 && g_nflows == 0);
        free_dead();
    }
    free(j);                                            /* not queued: resolve_cancel left it to its lookup */
    /* the end of a flow is written to the access log */
    char path[] = "/tmp/titer-quic-alog-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0 && access_log_open(path, err, sizeof err));
    f = flow_new(0, &p, &o);
    if (f)
        flow_free(f, "denied");
    free_dead();
    access_log_close();
    char line[512] = "";
    ssize_t k = fd >= 0 ? read(fd, line, sizeof line - 1) : -1;
    CHECK(k > 0 && strstr(line, " q 10.1.0.8:1000 10.2.0.2:443 - udp rule=0 denied up=0 down=0 ms=0\n"));
    if (fd >= 0)
        close(fd);
    unlink(path);
    live_shutdown();
    t_mono = 0;
}

static atomic_bool t_asked;
static bool t_found;

static void *asker(void *arg)
{
    (void)arg;
    t_found = quic_kill(42);
    atomic_store(&t_asked, true);
    return NULL;
}

/* true when the asker has its answer within ms */
static bool answered(int ms)
{
    struct timespec ts = { 0, 10000000 };
    for (int i = 0; i < ms / 10 && !atomic_load(&t_asked); i++)
        nanosleep(&ts, NULL);
    return atomic_load(&t_asked);
}

static void answer(bool found)
{
    qctl_req *r = atomic_exchange(&g_req, NULL);
    CHECK(r && r->id == 42);
    if (!r)
        return;
    pthread_mutex_lock(&g_req_lock);
    r->found = found;
    r->done = true;
    pthread_cond_broadcast(&g_req_cond);
    pthread_mutex_unlock(&g_req_lock);
}

static void thread_end(void)
{
    /* proves: F-QUIC-RELAY F-CTL */
    g_ep = epoll_create1(EPOLL_CLOEXEC);
    g_wake = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    atomic_store(&g_stop, true);
    pthread_t th;
    CHECK(pthread_create(&th, NULL, quic_main, NULL) == 0 && pthread_join(th, NULL) == 0);
    CHECK(atomic_load(&g_exited));                      /* the loop has ended: requests are refused */
    CHECK(!quic_kill(42));
    close(g_ep);
    close(g_wake);
    g_ep = g_wake = -1;
    atomic_store(&g_stop, false);
    atomic_store(&g_exited, false);
    atomic_store(&g_alive, true);
    /* a thread slow to answer: the request waits for it (not only 100 ms) */
    atomic_store(&t_asked, false);
    CHECK(pthread_create(&th, NULL, asker, NULL) == 0);
    CHECK(!answered(300));
    answer(true);
    CHECK(answered(2000) && t_found);
    pthread_join(th, NULL);
    /* the loop ends without taking it: the sender takes it back and has no answer */
    atomic_store(&t_asked, false);
    CHECK(pthread_create(&th, NULL, asker, NULL) == 0);
    struct timespec ts = { 0, 10000000 };
    for (int i = 0; i < 100 && !atomic_load(&g_req); i++)
        nanosleep(&ts, NULL);
    atomic_store(&g_exited, true);
    bool back = answered(1000);
    CHECK(back && !t_found && !atomic_load(&g_req));
    if (!back)
        answer(false);                                  /* let it end */
    pthread_join(th, NULL);
    atomic_store(&g_alive, false);
    atomic_store(&g_exited, false);
}

int main(void)
{
    config_defaults(&cfg);
    cfg.n_listeners = 2;
    cfg.listeners[0].mode = cfg.listeners[1].mode = LM_QUIC;
    str_copy(cfg.listeners[0].name, "q");
    g_c = &cfg;
    table();
    addresses();
    records();
    other_connection();
    retries();
    holds();
    facts();
    per_client();
    listeners();
    lookups();
    reload_limits();
    timeouts();
    thread_end();
    return T_DONE();
}
