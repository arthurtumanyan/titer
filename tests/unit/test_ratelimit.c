/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Rate limits (ratelimit.c) on a simulated clock: a sender that always sends what it may
 * moves exactly rate * time + burst bytes; the wait time is exact to the microsecond;
 * several threads sharing one bucket together get the rate of one; shared-bucket
 * reference counting.
 */
#include <pthread.h>
#include <stdlib.h>
#include "t.h"
#include "ratelimit.h"

/* Send in steps of step_us for up to dur_us, at most `max` bytes per step; returns bytes
 * sent, *span the time from the first to the last step. */
static uint64_t simulate(uint64_t rate, uint64_t dur_us, uint64_t step_us, uint64_t max, uint64_t *span)
{
    atomic_uint_fast64_t tat = 0;
    uint64_t sent = 0, t0 = 1000000;
    for (uint64_t t = t0; t <= t0 + dur_us; t += step_us) {
        *span = t - t0;
        uint64_t a = rl_allowed(&tat, rate, t);
        if (a > max)
            a = max;
        if (a) {
            rl_consume(&tat, rate, a, t);
            sent += a;
        }
    }
    return sent;
}

static void rates(void)
{
    /* proves: F-RATE-ACCURACY */
    static const uint64_t R[] = { 1, 1000, 125000, 1 << 20, 10000000, 125000000, 1ULL << 40 };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) {
        uint64_t rate = R[i], burst = rl_burst_us(rate) * rate / 1000000;
        CHECK(burst >= RL_BURST_MIN);                     /* "at least 16 KiB", for every rate */
        CHECK(rl_burst_us(rate) >= RL_BURST_US);
        uint64_t dur = rate < 1000 ? 100000000ULL : 10000000ULL;     /* 100 s or 10 s */
        for (uint64_t step = 1000; step <= 50000; step *= 7) {
            uint64_t span;
            uint64_t got = simulate(rate, dur, step, UINT64_MAX, &span);
            uint64_t want = rate / 1000000 * span + rate % 1000000 * span / 1000000 + burst;
            /* exact up to the integer rounding of each step's cost (1 us per send) */
            uint64_t slack = (dur / step + 2) * (rate / 1000000 + 1) + 2;
            CHECK((got <= want + 1 && got + slack >= want) ||
                  (fprintf(stderr, "  rate %llu step %llu: %llu bytes, want %llu\n", (unsigned long long)rate,
                           (unsigned long long)step, (unsigned long long)got, (unsigned long long)want), 0));
        }
    }
    /* the burst is at least 16 KiB and at least 0.1 s for every rate, also where the division
     * is not exact (rates below 163840 B/s use the 16 KiB minimum) */
    int short_burst = 0;
    for (uint64_t rate = 1; rate < 400000; rate += 997)
        short_burst += rl_burst_us(rate) * rate / 1000000 < RL_BURST_MIN || rl_burst_us(rate) < RL_BURST_US;
    CHECK_EQ(short_burst, 0);
    /* a slow sender cannot save up more than the burst */
    atomic_uint_fast64_t tat = 0;
    CHECK_EQ(rl_allowed(&tat, 1000000, 5000000), rl_burst_us(1000000) * 1000000 / 1000000);
    rl_consume(&tat, 1000000, 100000, 5000000);
    CHECK_EQ(rl_allowed(&tat, 1000000, 5000000), 0);
    CHECK_EQ(rl_allowed(&tat, 1000000, 500000000), 100000);   /* long idle: still one burst */
}

static void waits(void)
{
    /* proves: F-RATE-ACCURACY */
    static const uint64_t R[] = { 1, 3000, 125000, 1 << 20, 123456789 };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) {
        uint64_t rate = R[i], now = 7000000;
        atomic_uint_fast64_t tat = 0;
        uint64_t chunk = rl_chunk(rate);
        CHECK(chunk >= 1 && chunk <= 65536);
        CHECK(chunk <= rl_burst_us(rate) * rate / 1000000);
        CHECK_EQ(rl_wait_us(&tat, rate, chunk, now), 0);         /* a fresh bucket: at once */
        rl_consume(&tat, rate, rl_allowed(&tat, rate, now), now); /* empty it */
        CHECK_EQ(rl_allowed(&tat, rate, now), 0);
        uint64_t w = rl_wait_us(&tat, rate, chunk, now);
        CHECK(w > 0);
        CHECK(rl_allowed(&tat, rate, now + w) >= chunk);           /* enough after the wait ... */
        CHECK(rl_allowed(&tat, rate, now + w - 1) < chunk);        /* ... and not a microsecond earlier */
    }
    CHECK_EQ(rl_chunk(1), 1024 < rl_burst_us(1) / 1000000 ? 1024 : rl_burst_us(1) / 1000000);
    CHECK_EQ(rl_chunk(1000), 1024);
    CHECK_EQ(rl_chunk(1000000), 20000);
    CHECK_EQ(rl_chunk(1ULL << 40), 65536);
}

/* Senders sharing one bucket on a common clock. Each clock step every sender makes exactly
 * one attempt, all at the same time (between two barriers), so the result does not depend
 * on how fast the threads happen to run (an earlier version, which let the clock run ahead
 * on its own, failed under load). */
enum { T = 4, STEPS = 2000, STEP_US = 1000 };
static pthread_barrier_t bar;

typedef struct {
    atomic_uint_fast64_t *tat;
    atomic_uint_fast64_t *clock;
    uint64_t rate, sent;
} sender;

static void *send_loop(void *arg)
{
    sender *s = arg;
    for (int k = 0; k <= STEPS; k++) {
        pthread_barrier_wait(&bar);                 /* the clock is set */
        uint64_t t = atomic_load(s->clock);
        uint64_t a = rl_allowed(s->tat, s->rate, t);
        if (a > 4096)
            a = 4096;
        if (a) {
            rl_consume(s->tat, s->rate, a, t);
            s->sent += a;
        }
        pthread_barrier_wait(&bar);                 /* every sender has made its attempt */
    }
    return NULL;
}

static void shared(void)
{
    /* proves: F-RATE-SCOPE */
    atomic_uint_fast64_t tat = 0, clock = 1000000;
    uint64_t rate = 1000000, dur = (uint64_t)STEPS * STEP_US;
    sender s[T];
    pthread_t th[T];
    pthread_barrier_init(&bar, NULL, T + 1);
    for (int i = 0; i < T; i++) {
        s[i] = (sender){ &tat, &clock, rate, 0 };
        pthread_create(&th[i], NULL, send_loop, &s[i]);
    }
    for (int k = 0; k <= STEPS; k++) {
        atomic_store(&clock, 1000000 + (uint64_t)k * STEP_US);
        pthread_barrier_wait(&bar);
        pthread_barrier_wait(&bar);
    }
    for (int i = 0; i < T; i++)
        pthread_join(th[i], NULL);
    pthread_barrier_destroy(&bar);
    uint64_t total = 0;
    for (int i = 0; i < T; i++)
        total += s[i].sent;
    uint64_t want = rate * dur / 1000000 + rl_burst_us(rate) * rate / 1000000;
    /* senders that look at the bucket at the same moment may all send: at most one chunk
     * each beyond the limit; the burst is taken in 4096-byte pieces, so the last step may
     * leave up to one piece unsent */
    CHECK((total <= want + T * 4096 && total + 4096 >= want) ||
          (fprintf(stderr, "  shared: %llu bytes, want %llu\n", (unsigned long long)total,
                   (unsigned long long)want), 0));
    /* and they really did share: more than one sender sent */
    int active = 0;
    for (int i = 0; i < T; i++)
        active += s[i].sent > 0;
    CHECK(active > 1);

    rl_table *tb = rl_table_new();
    uint8_t a[16] = { 0 }, b[16] = { 0 };
    b[15] = 1;
    static int r1, r2;                                 /* only their addresses are used, as rule keys */
    rl_entry *e1 = rl_table_get(tb, &r1, a), *e2 = rl_table_get(tb, &r1, a);
    CHECK(e1 && e1 == e2);
    CHECK(rl_table_get(tb, &r1, b) != e1);                     /* another client */
    CHECK(rl_table_get(tb, &r2, a) != e1);                     /* another rule */
    CHECK_EQ(rl_table_size(tb), 3);
    rl_consume(rl_entry_tat(e1, 1), 1000, 1000, 5);
    CHECK(atomic_load(rl_entry_tat(e1, 1)) > 0);
    CHECK_EQ(atomic_load(rl_entry_tat(e1, 0)), 0);             /* directions are separate */
    rl_table_put(tb, e1);
    CHECK_EQ(rl_table_size(tb), 3);
    CHECK(rl_table_get(tb, &r1, a) == e2);                     /* still there: one user left */
    rl_table_put(tb, e2);
    rl_table_put(tb, e2);
    CHECK_EQ(rl_table_size(tb), 2);                            /* the last user removed it */
    rl_entry *e3 = rl_table_get(tb, &r1, a);
    CHECK_EQ(atomic_load(rl_entry_tat(e3, 1)), 0);             /* a new entry starts fresh */
    /* many clients colliding in the buckets */
    for (int i = 0; i < 5000; i++) {
        uint8_t c[16] = { 0 };
        c[0] = (uint8_t)(i >> 8);
        c[1] = (uint8_t)i;
        c[2] = 9;
        CHECK(rl_table_get(tb, &r2, c) != NULL);
    }
    CHECK_EQ(rl_table_size(tb), 3 + 5000);
    rl_table_free(tb);
}

int main(void)
{
    rates();
    waits();
    shared();
    return T_DONE();
}
