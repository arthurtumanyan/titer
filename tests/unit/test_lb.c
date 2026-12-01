/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Upstream choice and upstream state (lb.c):
 *   rr        strict rotation, a down or tried upstream is skipped;
 *   weighted  exact shares in every cycle of sum(weights) connections, spread out;
 *   hash      the same client always gets the same upstream; when one goes away only
 *             its clients move (rendezvous property), checked over 20000 clients;
 *   leastconn the fewest open connections, ties rotate;
 *   health    fall/rise thresholds, passive recovery, retry without checks;
 *   table     one state per address (IPv4 and mapped IPv4 are one), full table, threads.
 */
#include <arpa/inet.h>
#include <pthread.h>
#include <stdlib.h>
#include "t.h"
#include "lb.h"
#include "rules.h"

static rule_t R;

static void rule(const char *line)
{
    char err[256];
    rule_clear(&R);                     /* the previous rule's lists */
    if (!rule_parse_line(line, &R, err, sizeof err)) {
        fprintf(stderr, "rule '%s': %s\n", line, err);
        exit(2);
    }
}

static backend *B[RULE_MAX_LIST];

static void states(void)
{
    for (int i = 0; i < R.n_upstreams; i++)
        B[i] = lb_backend(&R.upstreams[i].addr);
}

static void client(uint32_t i, uint8_t a[16])
{
    memset(a, 0, 16);
    a[10] = a[11] = 0xff;
    a[12] = 198; a[13] = 51; a[14] = (uint8_t)(i >> 8); a[15] = (uint8_t)i;
    if (i >= 65536) {                               /* beyond that: IPv6 clients */
        a[0] = 0x20; a[1] = 0x01; a[2] = 0x0d; a[3] = 0xb8;
        a[10] = a[11] = 0;
        a[12] = (uint8_t)(i >> 24); a[13] = (uint8_t)(i >> 16);
    }
}

static const uint8_t C0[16] = { 0 };

static void rr(void)
{
    /* proves: F-LB-RR */
    lb_params p = { .rise = 2, .fall = 1, .retry_ms = 1000, .active_checks = true };
    lb_init(&p);
    rule("* -> upstream 10.0.0.1:1,10.0.0.2:1,10.0.0.3:1 lb rr");
    states();
    for (uint64_t s = 0; s < 30; s++)
        CHECK_EQ(lb_choose(&R, B, 0, C0, s, 0), (int)(s % 3));
    /* tried upstreams are skipped in order, then nothing is left */
    CHECK_EQ(lb_choose(&R, B, 1u << 1, C0, 1, 0), 2);
    CHECK_EQ(lb_choose(&R, B, (1u << 1) | (1u << 2), C0, 1, 0), 0);
    CHECK_EQ(lb_choose(&R, B, 7, C0, 1, 0), -1);
    /* a down upstream is skipped: its turns go to the next one */
    CHECK(lb_report_fail(B[1], 0));          /* fall 1: down at once */
    int count[3] = { 0 };
    for (uint64_t s = 0; s < 300; s++)
        count[lb_choose(&R, B, 0, C0, s, 0)]++;
    CHECK_EQ(count[0], 100);
    CHECK_EQ(count[1], 0);
    CHECK_EQ(count[2], 200);
    /* all down: tried anyway, in rotation order */
    lb_report_fail(B[0], 0);
    lb_report_fail(B[2], 0);
    for (uint64_t s = 0; s < 6; s++)
        CHECK_EQ(lb_choose(&R, B, 0, C0, s, 0), (int)(s % 3));
    /* down ones are tried after the usable ones */
    lb_report_ok(B[2], false);                   /* real traffic succeeded: up at once */
    CHECK_EQ(lb_choose(&R, B, 0, C0, 0, 0), 2);
    CHECK_EQ(lb_choose(&R, B, 1u << 2, C0, 0, 0), 0);
    /* no state at all (table full): counts as up */
    backend *none[3] = { NULL, NULL, NULL };
    for (uint64_t s = 0; s < 6; s++)
        CHECK_EQ(lb_choose(&R, none, 0, C0, s, 0), (int)(s % 3));
    lb_reset();
}

static void weighted(void)
{
    /* proves: F-LB-WEIGHTED */
    lb_params p = { .rise = 1, .fall = 1, .retry_ms = 1000, .active_checks = true };
    lb_init(&p);
    static const char *const lines[] = {
        "* -> upstream 10.0.0.1:1@3,10.0.0.2:1@1 lb weighted",
        "* -> upstream 10.0.0.1:1@5,10.0.0.2:1@3,10.0.0.3:1@2 lb weighted",
        "* -> upstream 10.0.0.1:1@1000,10.0.0.2:1@1 lb weighted",
        "* -> upstream 10.0.0.1:1@7,10.0.0.2:1@7,10.0.0.3:1@7,10.0.0.4:1@7 lb weighted",
        "* -> upstream 10.0.0.1:1@2,10.0.0.2:1@4 lb weighted",
    };
    char err[256];
    for (size_t l = 0; l < sizeof lines / sizeof lines[0]; l++) {
        /* from a rule set: rules_finish builds the schedule */
        ruleset *rs = rules_parse(lines[l], "t", err, sizeof err);
        CHECK(rs != NULL);
        const rule_t *W = rules_get(rs, 0);
        backend *wb[RULE_MAX_LIST];
        for (int i = 0; i < W->n_upstreams; i++)
            wb[i] = lb_backend(&W->upstreams[i].addr);
        uint32_t total = 0;
        for (int i = 0; i < W->n_upstreams; i++)
            total += W->upstreams[i].weight;
        /* exact shares in each of 5 consecutive cycles, from any starting point */
        for (uint64_t start = 0; start < 3; start++)
            for (uint64_t cyc = 0; cyc < 5; cyc++) {
                uint32_t cnt[RULE_MAX_LIST] = { 0 };
                for (uint64_t s = start + cyc * total; s < start + (cyc + 1) * total; s++)
                    cnt[lb_choose(W, wb, 0, C0, s, 0)]++;
                for (int i = 0; i < W->n_upstreams; i++)
                    CHECK_EQ(cnt[i], W->upstreams[i].weight);
            }
        /* spread out: an upstream with share w/total is never chosen more than
         * ceil(w / (total - w)) + 1 times in a row (unless it is all there is) */
        for (int i = 0; i < W->n_upstreams; i++) {
            uint32_t w = W->upstreams[i].weight, run = 0, worst = 0;
            if (w == total)
                continue;
            for (uint64_t s = 0; s < 3 * (uint64_t)total; s++) {
                run = lb_choose(W, wb, 0, C0, s, 0) == i ? run + 1 : 0;
                worst = run > worst ? run : worst;
            }
            CHECK(worst <= (w + (total - w) - 1) / (total - w) + 1 ||
                  (fprintf(stderr, "  %s: upstream %d chosen %u times in a row\n", lines[l], i, worst), 0));
        }
        /* outside a rule set (no schedule): still the exact shares, and nothing once all were tried */
        rule(lines[l]);
        states();
        uint32_t cnt[RULE_MAX_LIST] = { 0 };
        for (uint64_t s = 0; s < total; s++)
            cnt[lb_choose(&R, B, 0, C0, s, 0)]++;
        for (int i = 0; i < R.n_upstreams; i++)
            CHECK_EQ(cnt[i], R.upstreams[i].weight);
        CHECK_EQ(lb_choose(&R, B, (1u << R.n_upstreams) - 1, C0, 0, 0), -1);
        CHECK_EQ(lb_choose(W, wb, (1u << W->n_upstreams) - 1, C0, 0, 0), -1);
        rules_free(rs);
    }
    /* the largest list: 16 upstreams, weights 1..16 */
    {
        char line[1024] = "* -> upstream ";
        for (int i = 0; i < RULE_MAX_LIST; i++) {
            char u[32];
            snprintf(u, sizeof u, "%s10.0.1.%d:1@%d", i ? "," : "", i + 1, i + 1);
            strcat(line, u);
        }
        strcat(line, " lb weighted");
        ruleset *big = rules_parse(line, "t", err, sizeof err);
        CHECK(big != NULL);
        const rule_t *W = rules_get(big, 0);
        CHECK_EQ(W->n_upstreams, 16);
        CHECK_EQ(W->rt->wlen, 136);                 /* 1 + 2 + ... + 16, gcd 1 */
        backend *wb[RULE_MAX_LIST];
        for (int i = 0; i < 16; i++)
            wb[i] = lb_backend(&W->upstreams[i].addr);
        uint32_t cnt[RULE_MAX_LIST] = { 0 };
        for (uint64_t s = 0; s < 136; s++)
            cnt[lb_choose(W, wb, 0, C0, s, 0)]++;
        for (int i = 0; i < 16; i++)
            CHECK_EQ(cnt[i], i + 1);
        rules_free(big);
    }
    /* weights with a common divisor: the schedule is as short as it can be */
    {
        ruleset *g = rules_parse("* -> upstream 10.0.0.1:1@40,10.0.0.2:1@60 lb weighted", "t", err, sizeof err);
        CHECK_EQ(rules_get(g, 0)->rt->wlen, 5);
        rules_free(g);
    }
    /* a down upstream gets nothing; its slots go to the others, which keep at least their
     * own shares */
    ruleset *rs = rules_parse(lines[1], "t", err, sizeof err);
    const rule_t *W = rules_get(rs, 0);
    backend *wb[3];
    for (int i = 0; i < 3; i++)
        wb[i] = lb_backend(&W->upstreams[i].addr);
    lb_report_fail(wb[0], 0);
    uint32_t cnt[3] = { 0 };
    for (uint64_t s = 0; s < 50; s++)
        cnt[lb_choose(W, wb, 0, C0, s, 0)]++;
    CHECK_EQ(cnt[0], 0);
    CHECK(cnt[1] >= 15 && cnt[2] >= 10);
    CHECK_EQ(cnt[1] + cnt[2], 50);
    /* with tried bits too */
    CHECK_EQ(lb_choose(W, wb, 1u << 1, C0, 0, 0), 2);
    CHECK_EQ(lb_choose(W, wb, (1u << 1) | (1u << 2), C0, 0, 0), 0);   /* only the down one is left */
    CHECK_EQ(lb_choose(W, wb, 7, C0, 0, 0), -1);
    rules_free(rs);
    lb_reset();
}

static void hashing(void)
{
    /* proves: F-LB-HASH */
    lb_params p = { .rise = 1, .fall = 1, .retry_ms = 1000, .active_checks = true };
    lb_init(&p);
    rule("* -> upstream 10.0.0.1:443,10.0.0.2:443,[2001:db8::3]:443,10.0.0.4:443 lb hash");
    states();
    enum { N = 20000 };
    static int first[N];
    int cnt[4] = { 0 };
    uint8_t a[16];
    for (uint32_t i = 0; i < N; i++) {
        client(i * 7 + (i & 1 ? 65536 : 0), a);
        first[i] = lb_choose(&R, B, 0, a, i, 0);
        cnt[first[i]]++;
        CHECK_EQ(lb_choose(&R, B, 0, a, i * 31 + 5, 0), first[i]);       /* seq does not matter */
    }
    for (int k = 0; k < 4; k++)                     /* even: each within 25% +- 2% */
        CHECK(cnt[k] > N * 23 / 100 && cnt[k] < N * 27 / 100);
    /* upstream 2 goes down: its clients move, every other client stays */
    lb_report_fail(B[2], 0);
    int moved = 0, wrong = 0, cnt2[4] = { 0 };
    for (uint32_t i = 0; i < N; i++) {
        client(i * 7 + (i & 1 ? 65536 : 0), a);
        int now = lb_choose(&R, B, 0, a, i, 0);
        cnt2[now]++;
        if (first[i] == 2)
            moved += now != 2;
        else
            wrong += now != first[i];
    }
    CHECK_EQ(moved, cnt[2]);
    CHECK_EQ(wrong, 0);
    CHECK_EQ(cnt2[2], 0);
    for (int k = 0; k < 4; k++)                     /* the moved clients spread over the other three */
        if (k != 2)
            CHECK(cnt2[k] > N * 30 / 100 && cnt2[k] < N * 37 / 100);
    /* back up: everyone returns to the first choice */
    lb_report_ok(B[2], true);
    int back = 0;
    for (uint32_t i = 0; i < N; i++) {
        client(i * 7 + (i & 1 ? 65536 : 0), a);
        back += lb_choose(&R, B, 0, a, i, 0) == first[i];
    }
    CHECK_EQ(back, N);
    /* a failed attempt (tried bit) moves the client like a down upstream does */
    client(12345, a);
    int f = lb_choose(&R, B, 0, a, 0, 0);
    int g = lb_choose(&R, B, 1u << f, a, 0, 0);
    CHECK(g >= 0 && g != f);
    /* the score depends on the port too */
    struct sockaddr_storage x = R.upstreams[0].addr, y = x;
    ((struct sockaddr_in *)&y)->sin_port = htons(444);
    CHECK(lb_hash_score(a, &x) != lb_hash_score(a, &y));
    lb_reset();
}

static void leastconn(void)
{
    /* proves: F-LB-LEASTCONN */
    lb_params p = { .rise = 1, .fall = 1, .retry_ms = 1000, .active_checks = true };
    lb_init(&p);
    rule("* -> upstream 10.0.0.1:1,10.0.0.2:1,10.0.0.3:1 lb leastconn");
    states();
    /* all idle: ties rotate with seq */
    for (uint64_t s = 0; s < 9; s++)
        CHECK_EQ(lb_choose(&R, B, 0, C0, s, 0), (int)(s % 3));
    atomic_store(&B[0]->active, 5);
    atomic_store(&B[1]->active, 2);
    atomic_store(&B[2]->active, 4);
    for (uint64_t s = 0; s < 9; s++)
        CHECK_EQ(lb_choose(&R, B, 0, C0, s, 0), 1);
    CHECK_EQ(lb_choose(&R, B, 1u << 1, C0, 0, 0), 2);     /* the next fewest */
    atomic_store(&B[2]->active, 2);                        /* tie between 1 and 2 */
    int c1 = 0, c2 = 0;
    for (uint64_t s = 0; s < 30; s++) {
        int i = lb_choose(&R, B, 0, C0, s, 0);
        c1 += i == 1;
        c2 += i == 2;
    }
    CHECK_EQ(c1, 20);                                      /* starts at 0 or 1 -> 1; at 2 -> 2 */
    CHECK_EQ(c2, 10);
    lb_report_fail(B[1], 0);
    lb_report_fail(B[2], 0);
    CHECK_EQ(lb_choose(&R, B, 0, C0, 0, 0), 0);           /* the busy one, but the only one up */
    lb_reset();
}

static void health(void)
{
    /* proves: F-LB-HEALTH */
    lb_params p = { .rise = 2, .fall = 3, .retry_ms = 1000, .active_checks = true };
    lb_init(&p);
    rule("* -> upstream 10.0.0.1:1,10.0.0.2:1 lb rr");
    states();
    backend *b = B[0];
    CHECK(lb_usable(b, 0));
    CHECK(!lb_report_fail(b, 0));
    CHECK(!lb_report_fail(b, 0));
    CHECK(lb_usable(b, 0));                                /* 2 of 3 */
    CHECK(lb_report_fail(b, 0));                    /* the third: down, reported once */
    CHECK(!lb_usable(b, 0));
    CHECK(!lb_report_fail(b, 0));
    CHECK(!lb_usable(b, 1ull << 40));                      /* with checks, time alone does not help */
    CHECK(!lb_report_ok(b, true));                      /* 1 of 2 */
    CHECK(!lb_usable(b, 0));
    CHECK(!lb_report_fail(b, 0));                    /* a failure restarts the count */
    CHECK(!lb_report_ok(b, true));
    CHECK(lb_report_ok(b, true));                       /* 2 in a row: up */
    CHECK(lb_usable(b, 0));
    CHECK(!lb_report_ok(b, true));                      /* already up: no change */
    /* a success between failures resets the fall count */
    lb_report_fail(b, 0);
    lb_report_fail(b, 0);
    lb_report_ok(b, false);
    lb_report_fail(b, 0);
    lb_report_fail(b, 0);
    CHECK(lb_usable(b, 0));
    CHECK(lb_report_fail(b, 0));
    /* a real connection that succeeds brings it up at once */
    CHECK(lb_report_ok(b, false));
    CHECK(lb_usable(b, 0));
    /* without active checks: a down upstream is retried after retry_ms */
    lb_params q = { .rise = 2, .fall = 1, .retry_ms = 1000, .active_checks = false };
    lb_init(&q);
    CHECK(lb_report_fail(b, 5000));
    CHECK(!lb_usable(b, 5000));
    CHECK(!lb_usable(b, 5999));
    CHECK(lb_usable(b, 6000));
    CHECK(!lb_report_fail(b, 6000));                /* the retry failed: wait again */
    CHECK(!lb_usable(b, 6999));
    CHECK(lb_usable(b, 7000));
    CHECK(lb_report_ok(b, false));
    CHECK(lb_usable(b, 0));
    CHECK(lb_usable(NULL, 0));
    CHECK(!lb_report_ok(NULL, false) && !lb_report_fail(NULL, 0));
    lb_reset();
}

/* Only rules that need shared runtime state get it (rules.h): upstream lists, and rate limits
 * 'per rule'. Exactly 16 rules, the size of the first allocation, so that reading past the
 * last rule is caught by ASan. */
static void runtime(void)
{
    /* proves: F-LB-STATE */
    static const char *const text =
        "host a1 -> upstream 10.0.0.1:1,10.0.0.2:1\n"          /* list: yes */
        "host a2 -> upstream 10.0.0.1:1\n"                     /* one upstream: no */
        "host a3 -> ratelimit 1mbit per rule\n"                /* yes */
        "host a4 -> ratelimit 1mbit per client\n"              /* no */
        "host a5 -> ratelimit 1mbit\n"                         /* per conn: no */
        "host a6 -> allow\n"
        "host a7 -> upstream 10.0.0.1:1@2,10.0.0.2:1@3 lb weighted\n"
        "host a8 -> deny\nhost a9 -> deny\nhost a10 -> deny\nhost a11 -> deny\nhost a12 -> deny\n"
        "host a13 -> deny\nhost a14 -> deny\nhost a15 -> deny\n"
        "host a16 -> upstream 10.0.0.1:1 ratelimit 1mbit per rule\n";
    static const bool want[16] = { 1, 0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    char err[256];
    ruleset *rs = rules_parse(text, "t", err, sizeof err);
    CHECK(rs != NULL);
    CHECK_EQ(rules_count(rs), 16);
    for (size_t i = 0; i < 16; i++) {
        const rule_t *r = rules_get(rs, i);
        CHECK((r->rt != NULL) == want[i] || (fprintf(stderr, "  rule %zu: rt %p\n", i + 1, (void *)r->rt), 0));
        CHECK((r->rt && r->rt->wsched) == (i == 6));      /* a schedule only for lb weighted */
    }
    rules_free(rs);
}

static void *grab(void *arg)
{
    backend **out = arg;
    for (int i = 0; i < 64; i++) {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(80) };
        a.sin_addr.s_addr = htonl(0x0a000000u + (uint32_t)i);
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        memcpy(&ss, &a, sizeof a);
        out[i] = lb_backend(&ss);
    }
    return NULL;
}

static void table(void)
{
    /* proves: F-LB-STATE */
    struct sockaddr_storage a, b, m;
    memset(&a, 0, sizeof a);
    struct sockaddr_in *a4 = (struct sockaddr_in *)&a;
    a4->sin_family = AF_INET;
    a4->sin_port = htons(443);
    inet_pton(AF_INET, "192.0.2.1", &a4->sin_addr);
    b = a;
    ((struct sockaddr_in *)&b)->sin_port = htons(444);
    memset(&m, 0, sizeof m);
    struct sockaddr_in6 *m6 = (struct sockaddr_in6 *)&m;
    m6->sin6_family = AF_INET6;
    m6->sin6_port = htons(443);
    inet_pton(AF_INET6, "::ffff:192.0.2.1", &m6->sin6_addr);
    backend *x = lb_backend(&a);
    CHECK(x != NULL);
    CHECK(lb_backend(&a) == x);
    CHECK(lb_backend(&m) == x);                    /* the same address, written as mapped IPv6 */
    CHECK(lb_backend(&b) != x && lb_backend(&b) != NULL);
    CHECK(lb_index(x) < LB_MAX_BACKENDS);
    lb_reset();
    /* full: the 4097th address has no state; the earlier ones still have theirs */
    backend *first = NULL, *last = NULL;
    for (uint32_t i = 0; i < LB_MAX_BACKENDS; i++) {
        struct sockaddr_in6 s = { .sin6_family = AF_INET6, .sin6_port = htons(1) };
        s.sin6_addr.s6_addr[0] = 0x20;
        s.sin6_addr.s6_addr[14] = (uint8_t)(i >> 8);
        s.sin6_addr.s6_addr[15] = (uint8_t)i;
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof ss);
        memcpy(&ss, &s, sizeof s);
        backend *e = lb_backend(&ss);
        CHECK(e != NULL || (fprintf(stderr, "  address %u has no state\n", i), 0));
        if (i == 0)
            first = e;
        last = e;
    }
    CHECK(lb_backend(&a) == NULL);
    struct sockaddr_in6 s0 = { .sin6_family = AF_INET6, .sin6_port = htons(1) };
    s0.sin6_addr.s6_addr[0] = 0x20;
    struct sockaddr_storage ss0;
    memset(&ss0, 0, sizeof ss0);
    memcpy(&ss0, &s0, sizeof s0);
    CHECK(lb_backend(&ss0) == first);
    CHECK(last != NULL);
    lb_reset();
    /* threads adding the same addresses at the same time get the same states */
    enum { T = 8 };
    pthread_t th[T];
    static backend *got[T][64];
    for (int t = 0; t < T; t++)
        pthread_create(&th[t], NULL, grab, got[t]);
    for (int t = 0; t < T; t++)
        pthread_join(th[t], NULL);
    int same = 0;
    for (int t = 1; t < T; t++)
        for (int i = 0; i < 64; i++)
            same += got[t][i] == got[0][i] && got[0][i];
    CHECK_EQ(same, (T - 1) * 64);
    lb_reset();
}

int main(void)
{
    rr();
    weighted();
    hashing();
    leastconn();
    health();
    runtime();
    table();
    rule_clear(&R);
    return T_DONE();
}
