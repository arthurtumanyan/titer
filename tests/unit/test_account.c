/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Traffic accounting (account.c): rows per host and per client, the order of the top list,
 * a full table ("(other)"), deltas for Redis, 8 threads adding at once with exact totals, and
 * the cost of a top list as long as the table.
 */
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include "t.h"
#include "account.h"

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

int main(void)
{
    open_bytes();
    no_clients();
    basics();
    full();
    threads();
    top_cost();
    return T_DONE();
}
