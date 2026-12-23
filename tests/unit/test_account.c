/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Traffic accounting (account.c): rows per host and per client, the order of the top list,
 * a full table ("(other)"), deltas for Redis, 8 threads adding at once with exact totals, and
 * the cost of a top list as long as the table.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "t.h"
#include "account.h"
#include "util.h"

static void sum_cb(const acc_row *r, void *arg)
{
    uint64_t *s = arg;
    s[0] += r->conns;
    s[1] += r->denied;
    s[2] += r->up;
    s[3] += r->down;
    s[4]++;
}

static void basics(void)
{
    /* proves: F-ACCOUNT */
    acc_row r[8];
    CHECK(account_init(0, true) && !account_enabled());
    account_add("a.example", "10.0.0.1", 1, 2, false);           /* off: nothing kept */
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 8), 0);
    CHECK(account_init(16, true) && account_enabled());
    account_add("big.example", "10.0.0.1", 1000, 9000, false);
    account_add("many.example", "10.0.0.2", 1, 1, false);
    account_add("many.example", "10.0.0.2", 1, 1, true);
    account_add("many.example", "10.0.0.1", 1, 1, false);
    account_add(NULL, "fd00::1", 5, 0, true);
    account_add("", "fd00::1", 0, 5, false);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 8), 3);
    CHECK(!strcmp(r[0].key, "big.example") && r[0].conns == 1 && r[0].up == 1000 && r[0].down == 9000 && !r[0].denied);
    CHECK(!strcmp(r[1].key, ACC_NOHOST) && r[1].conns == 2 && r[1].up == 5 && r[1].down == 5 && r[1].denied == 1);
    CHECK(!strcmp(r[2].key, "many.example") && r[2].conns == 3 && r[2].denied == 1 && r[2].up == 3);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 3);
    CHECK(!strcmp(r[0].key, "many.example") && !strcmp(r[1].key, ACC_NOHOST) && !strcmp(r[2].key, "big.example"));
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, NULL, 0), 0);    /* room for none: nothing written */
    acc_row *one = malloc(sizeof *one);                           /* exactly n rows: nothing beyond */
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, one, 1), 1);     /* only the largest */
    CHECK(!strcmp(one[0].key, "many.example"));
    free(one);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 0), 0);
    CHECK_EQ(account_top(ACC_CLIENTS, ACC_BY_BYTES, r, 8), 3);
    CHECK(!strcmp(r[0].key, "10.0.0.1") && r[0].conns == 2 && r[0].up == 1001);
    CHECK(!strcmp(r[1].key, "fd00::1") && r[1].conns == 2 && r[1].denied == 1);
    CHECK(!strcmp(r[2].key, "10.0.0.2") && r[2].conns == 2);
    CHECK_EQ(account_rows(ACC_HOSTS), 3);
    /* equal values: key order; a row is placed among the kept ones wherever it belongs */
    CHECK(account_init(16, true));
    const char *keys[] = { "d.example", "b.example", "e.example", "a.example", "c.example" };
    for (int i = 0; i < 5; i++)
        account_add(keys[i], "1.1.1.1", 10, 0, false);
    account_add("c.example", "1.1.1.1", 1, 0, false);
    acc_row *three = malloc(3 * sizeof *three);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, three, 3), 3);
    CHECK(!strcmp(three[0].key, "c.example") && !strcmp(three[1].key, "a.example") && !strcmp(three[2].key, "b.example"));
    free(three);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 5);
    CHECK(!strcmp(r[0].key, "c.example") && !strcmp(r[4].key, "e.example"));
}

/* An open connection's bytes (account_bytes) count without a connection; its row is ranked like any
 * other while it has no finished connection yet (a long download is in the top lists while it lasts) */
static void open_bytes(void)
{
    acc_row r[8];
    CHECK(account_init(16, true));
    account_bytes("long.example", "10.0.0.9", 5000, 70000);
    account_bytes("long.example", "10.0.0.9", 0, 0);              /* nothing moved: nothing claimed */
    account_add("short.example", "10.0.0.1", 10, 10, false);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 8), 2);
    CHECK(!strcmp(r[0].key, "long.example") && r[0].conns == 0 && r[0].up == 5000 && r[0].down == 70000);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 2);
    CHECK(!strcmp(r[0].key, "short.example") && !strcmp(r[1].key, "long.example"));
    CHECK_EQ(account_top(ACC_CLIENTS, ACC_BY_BYTES, r, 8), 2);
    CHECK(!strcmp(r[0].key, "10.0.0.9") && r[0].conns == 0 && r[0].down == 70000);
    account_add("long.example", "10.0.0.9", 1, 2, false);         /* it ends: the rest, and the connection */
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 1), 1);
    CHECK(r[0].conns == 1 && r[0].up == 5001 && r[0].down == 70002);
    account_bytes("never.example", "10.0.0.8", 0, 0);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 8), 2);      /* no row made for no bytes */
}

static void full(void)
{
    /* proves: F-ACCOUNT */
    acc_row r[8];
    char k[32];
    CHECK(account_init(4, true));
    for (int i = 0; i < 10; i++) {
        snprintf(k, sizeof k, "h%d.example", i);
        account_add(k, "10.0.0.1", 1, 0, false);
    }
    CHECK_EQ(account_rows(ACC_HOSTS), 4);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 5);
    CHECK(!strcmp(r[0].key, ACC_OTHER) && r[0].conns == 6);       /* the 6 that did not fit */
    account_add("h0.example", "10.0.0.1", 1, 0, false);           /* a known name still counts as itself */
    uint64_t s[5] = { 0 };
    account_each(ACC_HOSTS, sum_cb, s);
    CHECK(s[0] == 11 && s[4] == 5);
    /* deltas: everything once, then only what changed */
    memset(s, 0, sizeof s);
    account_delta(ACC_HOSTS, sum_cb, s);
    CHECK(s[0] == 11 && s[2] == 11 && s[4] == 5);
    memset(s, 0, sizeof s);
    account_delta(ACC_HOSTS, sum_cb, s);
    CHECK(s[4] == 0);
    account_add("h1.example", "10.0.0.1", 7, 3, true);
    memset(s, 0, sizeof s);
    account_delta(ACC_HOSTS, sum_cb, s);
    CHECK(s[0] == 1 && s[1] == 1 && s[2] == 7 && s[3] == 3 && s[4] == 1);
    /* the longest host name is a key as it is */
    char lng[254];
    memset(lng, 'a', 253);
    lng[253] = '\0';
    CHECK(account_init(4, true));
    account_add(lng, "10.0.0.1", 1, 0, false);
    CHECK(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 1) == 1 && !strcmp(r[0].key, lng));
    /* names longer than 64 bytes on average fill the name space before the rows: the rest
     * counts under "(other)", and the names that fit still count as themselves */
    CHECK(account_init(4, true));                                  /* 4 * 64 + 254 = 510 bytes of names */
    for (int i = 0; i < 4; i++) {
        lng[0] = (char)('a' + i);
        account_add(lng, "10.0.0.1", 1, 0, false);           /* 254 bytes each: two fit */
    }
    lng[0] = 'a';
    account_add(lng, "10.0.0.1", 1, 0, false);
    account_add("short.example", "10.0.0.1", 1, 0, false);   /* the table counts as full now */
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 3);
    CHECK(!strcmp(r[0].key, ACC_OTHER) && r[0].conns == 3);
    CHECK(r[1].conns == 2 && r[1].key[0] == 'a' && r[2].conns == 1 && r[2].key[0] == 'b');
    /* a name that fills the name space to the last byte still gets its row */
    CHECK(account_init(4, true));                                  /* 510 bytes: 254 + 254 + "x" and its NUL */
    lng[0] = 'a';
    account_add(lng, "10.0.0.1", 1, 0, false);
    lng[0] = 'b';
    account_add(lng, "10.0.0.1", 1, 0, false);
    account_add("x", "10.0.0.1", 1, 0, false);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_CONNS, r, 8), 3);
    CHECK(!strcmp(r[2].key, "x") && r[2].conns == 1);
    account_free();
    CHECK(!account_enabled());
}

/* 8 threads add to 300 names in a table of 256: every connection is counted exactly once,
 * every name that got a row has exactly one, and the rest is "(other)". */
enum { THREADS = 8, PER = 20000, NAMES = 300 };

static void *adder(void *arg)
{
    int id = (int)(intptr_t)arg;
    char k[32], c[32];
    for (int i = 0; i < PER; i++) {
        int n = (i * 7 + id * 13) % NAMES;
        snprintf(k, sizeof k, "n%d.example", n);
        snprintf(c, sizeof c, "10.0.%d.%d", id, n % 50);
        account_add(k, c, 2, 3, i % 10 == 0);
    }
    return NULL;
}

static void dup_cb(const acc_row *r, void *arg)
{
    int *seen = arg;
    int n;
    if (sscanf(r->key, "n%d.example", &n) == 1 && n >= 0 && n < NAMES)
        seen[n]++;
}

static void threads(void)
{
    /* proves: F-ACCOUNT */
    CHECK(account_init(256, true));
    pthread_t th[THREADS];
    for (int i = 0; i < THREADS; i++)
        pthread_create(&th[i], NULL, adder, (void *)(intptr_t)i);
    for (int i = 0; i < THREADS; i++)
        pthread_join(th[i], NULL);
    uint64_t s[5] = { 0 };
    account_each(ACC_HOSTS, sum_cb, s);
    CHECK_EQ(s[0], THREADS * PER);
    CHECK_EQ(s[1], THREADS * PER / 10);
    CHECK(s[2] == 2ull * THREADS * PER && s[3] == 3ull * THREADS * PER);
    CHECK_EQ(s[4], 257);                                    /* 256 rows and "(other)" */
    int seen[NAMES] = { 0 }, dup = 0;
    account_each(ACC_HOSTS, dup_cb, seen);
    for (int i = 0; i < NAMES; i++)
        dup += seen[i] > 1;
    CHECK_EQ(dup, 0);
    memset(s, 0, sizeof s);
    account_each(ACC_CLIENTS, sum_cb, s);
    CHECK(s[0] == THREADS * PER && s[4] == 257);
    account_free();
}

/* names longer than the arena's 64 bytes a row on average: the arena full after 3 of 253 bytes in a table of 8; the
 * others count under "(other)" without taking a row (before, each took one as a dead slot: 8 rows used, 3 shown) */
static void long_names(void)
{
    CHECK(account_init(8, false));
    char k[ACC_KEY_MAX];
    for (int i = 0; i < 8; i++) {
        memset(k, 'a' + i, 253);
        k[253] = '\0';
        account_add(k, "", 1, 1, false);
    }
    CHECK_EQ(account_rows(ACC_HOSTS), 3);
    uint64_t s[5] = { 0 };
    account_each(ACC_HOSTS, sum_cb, s);
    CHECK(s[0] == 8 && s[4] == 4);                      /* 3 rows and "(other)" */
    account_free();
}

static void no_clients(void)
{
    /* proves: F-PRIV-ACCOUNT */
    acc_row r[4];
    uint64_t s[5] = { 0 };
    CHECK(account_init(8, false) && account_enabled() && !account_clients_enabled());
    account_add("a.example", "10.0.0.1", 3, 4, true);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 4), 1);
    CHECK(!strcmp(r[0].key, "a.example") && r[0].conns == 1 && r[0].denied == 1 && r[0].up == 3 && r[0].down == 4);
    CHECK_EQ(account_top(ACC_CLIENTS, ACC_BY_BYTES, r, 4), 0);
    CHECK_EQ(account_rows(ACC_CLIENTS), 0);
    account_each(ACC_CLIENTS, sum_cb, s);
    account_delta(ACC_CLIENTS, sum_cb, s);
    CHECK_EQ(s[4], 0);
    account_delta(ACC_HOSTS, sum_cb, s);
    CHECK(s[4] == 1 && s[0] == 1);
    CHECK(account_init(8, true) && account_clients_enabled());
    account_free();
    CHECK(!account_enabled() && !account_clients_enabled());
}

/* The rows in table order with ever more bytes: each row walked belongs at the head of the
 * kept list. All 50000 asked for, and the top 1000: in order, and in well under a second
 * (a sorted list moved every kept row for each new one: over 10 s). */
enum { BIG = 50000 };
static int g_rank;

static void rank_cb(const acc_row *r, void *arg)
{
    (void)arg;
    account_add(r->key, "10.0.0.1", (uint64_t)++g_rank, 0, false);
}

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static void top_cost(void)
{
    char k[32];
    CHECK(account_init(BIG, false));
    for (int i = 0; i < BIG; i++) {
        snprintf(k, sizeof k, "r%d.example", i);
        account_add(k, "10.0.0.1", 0, 0, false);
    }
    g_rank = 0;
    account_each(ACC_HOSTS, rank_cb, NULL);                 /* rising in the order walked */
    acc_row *r = malloc(BIG * sizeof *r);
    CHECK(r != NULL);
    if (!r)
        return;
    double t0 = now_s();
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, BIG), BIG);
    double took = now_s() - t0;
    CHECK(took < 1.0);
    if (took >= 1.0)
        fprintf(stderr, "account_top of %d rows took %.1f s\n", BIG, took);
    int sorted = 1;
    for (int i = 0; i < BIG; i++)
        sorted &= r[i].up == (uint64_t)(BIG - i) && r[i].conns == 2;
    CHECK(sorted);
    CHECK_EQ(account_top(ACC_HOSTS, ACC_BY_BYTES, r, 1000), 1000);
    CHECK(r[0].up == BIG && r[999].up == BIG - 999);
    free(r);
    account_free();
}

static struct sockaddr_storage ip(const char *s)
{
    struct sockaddr_storage ss;
    socklen_t l;
    memset(&ss, 0, sizeof ss);
    CHECK(parse_ip(s, &ss, &l));
    return ss;
}

/* account_key: the row of a connection without a host name is its destination's address, or the name its own client
 * looked up through a dns listener for that address; the choice is kept for the connection */
static void keys(void)
{
    /* proves: F-ACCOUNT */
    char k[ACC_KEY_MAX];
    struct sockaddr_storage cl = ip("192.168.50.172"), cl2 = ip("192.168.50.9"), d4 = ip("47.243.84.227"),
                            d6 = ip("2001:db8::7"), mapped = ip("::ffff:192.168.50.172"), none;
    memset(&none, 0, sizeof none);
    uint16_t ref = 0;
    CHECK(account_init(16, true));
    account_key(&cl, &d4, &ref, k, sizeof k);
    CHECK_STR(k, "47.243.84.227");
    ref = 0;
    account_key(&cl, &d6, &ref, k, sizeof k);
    CHECK_STR(k, "2001:db8::7");
    ref = 0;
    account_key(&cl, &none, &ref, k, sizeof k);
    CHECK_STR(k, ACC_NOHOST);
    ref = 0;
    account_key(&cl, NULL, &ref, k, sizeof k);
    CHECK_STR(k, ACC_NOHOST);
    /* the client looked peer.example up and got 47.243.84.227 (over a dual-stack socket: its address IPv4-mapped) */
    uint8_t a16[16];
    sockaddr_to16(&d4, a16);
    account_name_put(&mapped, a16, "peer.example", 30);
    uint16_t r1 = 0, r2 = 0, r3 = 0;
    account_key(&cl, &d4, &r1, k, sizeof k);
    CHECK_STR(k, "peer.example");
    account_key(&cl2, &d4, &r2, k, sizeof k);                    /* another client did not ask: the address */
    CHECK_STR(k, "47.243.84.227");
    account_key(&cl, &d4, &r1, k, sizeof k);                     /* the same connection again: the same row */
    CHECK_STR(k, "peer.example");
    /* a connection that took the address keeps it when the name comes later (one row per connection) */
    account_name_put(&cl2, a16, "late.example", 30);
    account_key(&cl2, &d4, &r2, k, sizeof k);
    CHECK_STR(k, "47.243.84.227");
    account_key(&cl2, &d4, &r3, k, sizeof k);                    /* a new connection: the name */
    CHECK_STR(k, "late.example");
    /* the place taken by a newer answer for another name: the connection that had the old name goes on under its
     * address, a new one gets the new name */
    account_name_put(&cl, a16, "other.example", 30);
    account_key(&cl, &d4, &r1, k, sizeof k);
    CHECK_STR(k, "47.243.84.227");
    uint16_t r4 = 0;
    account_key(&cl, &d4, &r4, k, sizeof k);
    CHECK_STR(k, "other.example");
    /* the same answer again keeps the connections that have it */
    account_name_put(&cl, a16, "other.example", 30);
    account_key(&cl, &d4, &r4, k, sizeof k);
    CHECK_STR(k, "other.example");
    /* names that are no names are not kept */
    sockaddr_to16(&d6, a16);
    account_name_put(&cl, a16, "", 30);
    account_name_put(&cl, a16, NULL, 30);
    uint16_t r5 = 0;
    account_key(&cl, &d6, &r5, k, sizeof k);
    CHECK_STR(k, "2001:db8::7");
    /* the rows: bytes of a flow without a name count under the address, not under "(none)" */
    char key[ACC_KEY_MAX];
    uint16_t r6 = 0;
    account_key(&cl, &d6, &r6, key, sizeof key);
    account_add(key, "192.168.50.172", 44, 28, false);
    acc_row row[4];
    size_t n = account_top(ACC_HOSTS, ACC_BY_BYTES, row, 4);
    CHECK(n == 1 && !strcmp(row[0].key, "2001:db8::7") && row[0].up == 44);
    account_free();
    /* accounting off: nothing kept, the address still named */
    CHECK(account_init(0, true));
    sockaddr_to16(&d4, a16);
    account_name_put(&cl, a16, "peer.example", 30);
    uint16_t r7 = 0;
    account_key(&cl, &d4, &r7, k, sizeof k);
    CHECK_STR(k, "47.243.84.227");
    account_free();
}

/* the place of the 32 bytes as an unkeyed FNV-1a hash would choose it (the hash of the commit before the keyed one) */
static size_t fnv_place(const uint8_t c[16], const uint8_t a[16])
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < 16; i++)
        h = (h ^ c[i]) * 1099511628211ULL;
    for (int i = 0; i < 16; i++)
        h = (h ^ a[i]) * 1099511628211ULL;
    return (size_t)((h ^ (h >> 29)) % ACC_NAMES);
}

/* The places of the names are keyed: 8 entries an outsider aimed at the places of 8 others (pairs that collide under
 * a hash known in advance) push at most one of them out by chance (about 8 in 1024 each), where an unkeyed hash lets
 * all 8 be pushed out. */
static void name_places(void)
{
    /* proves: F-ACCOUNT */
    CHECK(account_init(16, true));
    struct sockaddr_storage victim = ip("192.168.50.172"), forger;
    uint8_t v16[16], f16[16], a16[16], b16[16];
    sockaddr_to16(&victim, v16);
    int kept = 0;
    for (int k = 0; k < 8; k++) {
        char txt[48];
        snprintf(txt, sizeof txt, "198.51.100.%d", 10 + k);
        struct sockaddr_storage dst = ip(txt);
        sockaddr_to16(&dst, a16);
        account_name_put(&victim, a16, "victim.example", 300);
        /* a forged source and an address whose pair falls in the victim's place under the unkeyed hash */
        size_t want = fnv_place(v16, a16);
        bool found = false;
        for (unsigned x = 1; x < 2000000 && !found; x++) {
            snprintf(txt, sizeof txt, "10.%u.%u.%u", (x >> 16) & 255, (x >> 8) & 255, x & 255);
            forger = ip(txt);
            sockaddr_to16(&forger, f16);
            memcpy(b16, a16, 16);
            if (fnv_place(f16, b16) == want)
                found = true;
        }
        CHECK(found);
        account_name_put(&forger, b16, "forged.example", 300);
        char key[ACC_KEY_MAX];
        uint16_t ref = 0;
        account_key(&victim, &dst, &ref, key, sizeof key);
        kept += !strcmp(key, "victim.example");
    }
    CHECK(kept >= 7);
    account_free();
}

/* the place of a row's name as an unkeyed FNV-1a hash chose it (the hash of the commit before the keyed one) */
static size_t fnv_row(const char *k, size_t cap)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *k; k++)
        h = (h ^ (uint8_t)*k) * 1099511628211ULL;
    return (size_t)((h ^ (h >> 29)) & (cap - 1));
}

typedef struct {
    char   (*names)[24];
    int      n, at;                     /* rows walked */
    bool     in_order;                  /* each walked as the at-th name added */
} walk_ctx;

static void walk_cb(const acc_row *r, void *arg)
{
    walk_ctx *w = arg;
    if (w->at < w->n && strcmp(r->key, w->names[w->at]) != 0)
        w->in_order = false;
    w->at++;
}

/* The places of the rows' names are keyed: 64 names that an unkeyed hash puts in one slot (as a client can choose
 * the SNI and Host it sends) would fill slots 0 to 63 one after the other in the order added, a run that every
 * lookup landing in it walks to its end. With the keyed hash they are spread over the table, so account_each (which
 * walks the slots in order) does not meet them in the order added. */
static void row_places(void)
{
    /* proves: F-ACCOUNT */
    enum { N = 64, CAP = 2048 };                    /* account_max 1024: 2048 slots */
    static char names[N][24];
    CHECK(account_init(1024, false));
    uint64_t seed = 1;
    for (int made = 0; made < N;) {
        seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
        snprintf(names[made], sizeof names[made], "%012llx.example", (unsigned long long)(seed >> 16));
        if (fnv_row(names[made], CAP) == 0)
            account_add(names[made++], "", 1, 1, false);
    }
    CHECK_EQ(account_rows(ACC_HOSTS), N);
    walk_ctx w = { names, N, 0, true };
    account_each(ACC_HOSTS, walk_cb, &w);
    CHECK_EQ(w.at, N);
    CHECK(!w.in_order);
    account_free();
}

int main(void)
{
    row_places();
    name_places();
    keys();
    open_bytes();
    no_clients();
    basics();
    full();
    threads();
    long_names();
    top_cost();
    return T_DONE();
}
