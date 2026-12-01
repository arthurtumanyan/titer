/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Per-client limits: exact limit, release, a reference model under heavy collisions
 * (tiny tables, random acquire/release), table-full behaviour (fail closed), limits
 * changed while clients are counted (reloads), and concurrent use (meaningful under TSan).
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include "t.h"
#include "climit.h"

/* climit.c is built in with a lock that can turn the limit off just before it is taken: the
 * race between climit_acquire's unlocked and locked reads, forced */
static climit *g_off_at_lock;
static int lock_hook(pthread_mutex_t *m);
#define pthread_mutex_lock lock_hook
#include "../../src/climit.c"
#undef pthread_mutex_lock
static int lock_hook(pthread_mutex_t *m)
{
    if (g_off_at_lock)
        atomic_store(&g_off_at_lock->max, 0);
    return pthread_mutex_lock(m);
}

static void addr(uint32_t i, uint8_t a[16])
{
    memset(a, 0, 16);
    a[10] = a[11] = 0xff;
    a[12] = (uint8_t)(i >> 24); a[13] = (uint8_t)(i >> 16); a[14] = (uint8_t)(i >> 8); a[15] = (uint8_t)i;
}

static uint64_t rng = 12345;
static uint32_t rnd(uint32_t n) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng % n); }

static void *worker(void *arg)
{
    climit *l = arg;
    uint8_t a[16];
    bool k;
    for (int i = 0; i < 20000; i++) {
        addr((uint32_t)(i % 37), a);
        if (climit_acquire(l, a, &k) && k)
            climit_release(l, a);
    }
    return NULL;
}

static atomic_bool g_done;
static atomic_long g_refused;

/* the limit goes on and off but is never reached: no acquire may fail */
static void *counter(void *arg)
{
    climit *l = arg;
    uint8_t a[16];
    bool k;
    for (int i = 0; i < 20000; i++) {
        addr((uint32_t)(i % 37), a);
        if (!climit_acquire(l, a, &k))
            atomic_fetch_add(&g_refused, 1);
        else if (k)
            climit_release(l, a);
    }
    return NULL;
}

static void *toggler(void *arg)
{
    climit *l = arg;
    for (int i = 0; !atomic_load(&g_done); i++)
        climit_set(l, i % 2 ? 1000 : 0, 1000);
    return NULL;
}

/* a reload thread: the limit goes up, down, off and on while the workers count */
static void *setter(void *arg)
{
    climit *l = arg;
    static const uint32_t max[] = { 1000, 3, 0, 50, 0, 1000 };
    for (int i = 0; !atomic_load(&g_done); i++)
        climit_set(l, max[i % 6], 100 + (uint32_t)(i % 6) * 2000);
    climit_set(l, 1000, 100);
    return NULL;
}

int main(void)
{
    /* proves: F-PROXY-LIMITS */
    uint8_t a[16], b[16];
    bool counted;
    climit *off = climit_new(0, 100);
    addr(1, a);
    for (int i = 0; i < 1000; i++)
        CHECK(climit_acquire(off, a, &counted));                   /* 0 = no limit */
    CHECK(!counted);                                     /* ... and nothing to release */
    CHECK_EQ(climit_count(off, a), 0);
    climit_free(off);

    climit *l = climit_new(3, 100);
    addr(1, a); addr(2, b);
    CHECK(climit_acquire(l, a, &counted)); CHECK(counted);
    CHECK(climit_acquire(l, a, &counted)); CHECK(climit_acquire(l, a, &counted));
    CHECK(!climit_acquire(l, a, &counted));                        /* exactly 3 */
    CHECK(!counted);
    CHECK_EQ(climit_count(l, a), 3);
    CHECK(climit_acquire(l, b, &counted));                         /* other clients unaffected */
    climit_release(l, a);
    CHECK_EQ(climit_count(l, a), 2);
    CHECK(climit_acquire(l, a, &counted));
    CHECK(!climit_acquire(l, a, &counted));
    for (int i = 0; i < 3; i++) climit_release(l, a);
    CHECK_EQ(climit_count(l, a), 0);
    climit_release(l, a);                                /* releasing an absent client: no effect */
    CHECK_EQ(climit_count(l, a), 0);
    CHECK_EQ(climit_count(l, b), 1);
    climit_free(l);

    /* tiny table, many clients, random churn: counts must always equal a reference model.
     * Acquire may fail only at the limit or when the client's stripe is full. */
    enum { CLIENTS = 900 };
    static uint32_t ref[CLIENTS];
    l = climit_new(4, 1);                                /* capacity 1 -> 8 slots per stripe, 512 total */
    long wrong = 0, full = 0;
    for (int op = 0; op < 300000; op++) {
        uint32_t c = rnd(CLIENTS);
        addr(c * 2654435761u, a);
        if (rnd(2)) {
            bool ok = climit_acquire(l, a, &counted);
            if (ok) {
                if (ref[c] >= 4) wrong++;
                ref[c]++;
            } else if (ref[c] < 4) {
                full++;                                  /* stripe full: fail closed */
            }
        } else if (ref[c]) {
            climit_release(l, a);
            ref[c]--;
        }
        if (op % 101 == 0) {
            uint32_t k = rnd(CLIENTS);
            addr(k * 2654435761u, b);
            if (climit_count(l, b) != ref[k]) wrong++;
        }
    }
    CHECK_EQ(wrong, 0);
    CHECK(full > 0);                                     /* the full-table path was exercised */
    for (uint32_t c = 0; c < CLIENTS; c++) {
        addr(c * 2654435761u, a);
        if (climit_count(l, a) != ref[c]) wrong++;
        while (ref[c]) { climit_release(l, a); ref[c]--; }
    }
    CHECK_EQ(wrong, 0);
    /* emptied table: every client can be admitted again (no lost slots after deletions) */
    long refused = 0;
    for (uint32_t c = 0; c < 300; c++) {
        addr(c * 2654435761u, a);
        if (!climit_acquire(l, a, &counted)) refused++;
    }
    CHECK(refused < 300);
    for (uint32_t c = 0; c < 300; c++) {
        addr(c * 2654435761u, a);
        climit_release(l, a);
        if (climit_count(l, a)) wrong++;
    }
    CHECK_EQ(wrong, 0);
    climit_free(l);

    /* sized from max_connections, the table never fills */
    l = climit_new(1, 5000);
    long fails = 0;
    for (uint32_t c = 0; c < 5000; c++) {
        addr(c, a);
        if (!climit_acquire(l, a, &counted)) fails++;
    }
    CHECK_EQ(fails, 0);
    climit_free(l);

    /* proves: F-RELOAD-CONF (max_connections_per_client) */
    /* turned on while connections are open: those were not counted; the new ones are */
    l = climit_new(0, 10);
    addr(1, a);
    CHECK(climit_acquire(l, a, &counted) && !counted);
    CHECK(climit_set(l, 2, 10));
    CHECK(climit_acquire(l, a, &counted) && counted);
    CHECK(climit_acquire(l, a, &counted) && counted);
    CHECK(!climit_acquire(l, a, &counted));
    CHECK_EQ(climit_count(l, a), 2);
    /* a lower limit: the client stays counted and is refused until it is below it */
    CHECK(climit_set(l, 1, 10));
    CHECK_EQ(climit_count(l, a), 2);
    climit_release(l, a);
    CHECK(!climit_acquire(l, a, &counted));
    climit_release(l, a);
    CHECK(climit_acquire(l, a, &counted) && counted);
    /* a higher one at once */
    CHECK(climit_set(l, 3, 10));
    CHECK(climit_acquire(l, a, &counted) && climit_acquire(l, a, &counted));
    CHECK(!climit_acquire(l, a, &counted));
    /* turned off: nothing is counted; the counted ones are still released */
    CHECK(climit_set(l, 0, 10));
    CHECK(climit_acquire(l, a, &counted) && !counted);
    CHECK_EQ(climit_count(l, a), 3);
    for (int i = 0; i < 3; i++) climit_release(l, a);
    CHECK_EQ(climit_count(l, a), 0);
    climit_free(l);

    /* a larger max_connections grows the table: every client counted before is still there */
    l = climit_new(2, 1);                                /* 8 slots per stripe */
    long lost = 0, refused2 = 0;
    for (uint32_t c = 0; c < 300; c++) {
        addr(c * 2654435761u, a);
        if (!climit_acquire(l, a, &counted)) refused2++;
    }
    for (uint32_t c = 0; c < 300; c++) {                 /* the ones admitted, as counted */
        addr(c * 2654435761u, a);
        ref[c] = climit_count(l, a);
    }
    CHECK(climit_set(l, 2, 20000));
    for (uint32_t c = 0; c < 300; c++) {
        addr(c * 2654435761u, a);
        if (climit_count(l, a) != ref[c]) lost++;
    }
    CHECK_EQ(lost, 0);
    long fails2 = 0;
    for (uint32_t c = 300; c < 6000; c++) {              /* and now there is room for many more */
        addr(c * 2654435761u, a);
        if (!climit_acquire(l, a, &counted)) fails2++;
    }
    CHECK_EQ(fails2, 0);
    CHECK(climit_set(l, 2, 1));                          /* a smaller capacity keeps the table */
    for (uint32_t c = 0; c < 6000; c++) {
        addr(c * 2654435761u, a);
        uint32_t n = climit_count(l, a);
        if (n != (c < 300 ? ref[c] : 1u)) lost++;
    }
    CHECK_EQ(lost, 0);
    (void)refused2;
    climit_free(l);

    /* a small growth of full stripes: 8 slots -> 16, so the moved clients collide and probe */
    l = climit_new(3, 1);
    for (uint32_t c = 0; c < CLIENTS; c++) {
        addr(c * 2654435761u, a);
        ref[c] = 0;
        for (int k = 0; k < 2; k++)
            if (climit_acquire(l, a, &counted)) ref[c]++;
    }
    CHECK(climit_set(l, 3, 100));                        /* 100 * 4 / 64 + 8 = 14 -> 16 slots */
    lost = 0;
    for (uint32_t c = 0; c < CLIENTS; c++) {
        addr(c * 2654435761u, a);
        if (climit_count(l, a) != ref[c]) lost++;
    }
    CHECK_EQ(lost, 0);
    for (uint32_t c = 0; c < CLIENTS; c++) {             /* and each can still be released to zero */
        addr(c * 2654435761u, a);
        while (ref[c]) { climit_release(l, a); ref[c]--; }
        if (climit_count(l, a)) lost++;
    }
    CHECK_EQ(lost, 0);
    climit_free(l);

    /* concurrent acquire/release from 4 threads while the limit changes, then everything is
     * back to zero */
    l = climit_new(1000, 100);
    pthread_t th[4], st;
    pthread_create(&st, NULL, setter, l);
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, worker, l);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    atomic_store(&g_done, true);
    pthread_join(st, NULL);
    for (uint32_t c = 0; c < 37; c++) {
        addr(c, a);
        CHECK_EQ(climit_count(l, a), 0);
    }
    climit_free(l);

    /* turned on and off while 4 threads count, never reached: nothing is refused, all back to 0 */
    l = climit_new(0, 1000);
    atomic_store(&g_done, false);
    pthread_create(&st, NULL, toggler, l);
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, counter, l);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    atomic_store(&g_done, true);
    pthread_join(st, NULL);
    CHECK_EQ(atomic_load(&g_refused), 0);
    for (uint32_t c = 0; c < 37; c++) {
        addr(c, a);
        CHECK_EQ(climit_count(l, a), 0);
    }
    climit_free(l);

    /* the limit is turned off between the unlocked read and the locked one: allowed, not counted */
    l = climit_new(5, 1000);
    addr(1, a);
    g_off_at_lock = l;
    counted = true;
    CHECK(climit_acquire(l, a, &counted));
    CHECK(!counted);
    g_off_at_lock = NULL;
    CHECK_EQ(climit_count(l, a), 0);
    climit_free(l);
    return T_DONE();
}
