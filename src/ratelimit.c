/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

#include "ratelimit.h"

#define US 1000000ULL

uint64_t rl_burst_us(uint64_t rate)
{
    uint64_t m = (RL_BURST_MIN * US + rate - 1) / rate;
    return m > RL_BURST_US ? m : RL_BURST_US;
}

static uint64_t cost_us(uint64_t rate, uint64_t n)
{
    if (n > (1ULL << 40))
        n = 1ULL << 40;                    /* n * 10^6 stays below 2^64 */
    return (n * US + rate - 1) / rate;
}

uint64_t rl_allowed(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t now_us)
{
    uint64_t t = atomic_load_explicit(tat, memory_order_relaxed);
    uint64_t base = t > now_us ? t : now_us, limit = now_us + rl_burst_us(rate);
    if (base >= limit)
        return 0;
    return (limit - base) * rate / US;     /* below 2^57: burst_us * rate is bounded */
}

void rl_consume(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t n, uint64_t now_us)
{
    uint64_t c = cost_us(rate, n);
    uint64_t t = atomic_load_explicit(tat, memory_order_relaxed);
    for (;;) {
        uint64_t nt = (t > now_us ? t : now_us) + c;
        if (atomic_compare_exchange_weak_explicit(tat, &t, nt, memory_order_relaxed, memory_order_relaxed))
            return;
    }
}

uint64_t rl_wait_us(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t want, uint64_t now_us)
{
    uint64_t t = atomic_load_explicit(tat, memory_order_relaxed);
    uint64_t base = t > now_us ? t : now_us;
    uint64_t ready = base + cost_us(rate, want);       /* the credit must reach want ... */
    uint64_t b = rl_burst_us(rate);
    ready = ready > b ? ready - b : 0;                  /* ... within the burst window */
    return ready > now_us ? ready - now_us : 0;
}

uint64_t rl_chunk(uint64_t rate)
{
    uint64_t c = rate / 50, burst = rl_burst_us(rate) * rate / US;
    c = c < 1024 ? 1024 : c > 65536 ? 65536 : c;
    return c < burst ? c : burst;
}

/* ---- shared 'per client' buckets ---------------------------------------- */
#define RL_BUCKETS 1024

struct rl_entry {
    const void *rule;
    uint8_t     client[16];
    uint32_t    refs;
    atomic_uint_fast64_t tat[2];
    struct rl_entry *next;
};

struct rl_table {
    pthread_mutex_t m;
    uint32_t        n;
    rl_entry       *b[RL_BUCKETS];
};

static uint32_t slot(const void *rule, const uint8_t c[16])
{
    uint64_t h = 1469598103934665603ULL ^ (uint64_t)(uintptr_t)rule;
    for (int i = 0; i < 16; i++)
        h = (h ^ c[i]) * 1099511628211ULL;
    return (uint32_t)(h ^ (h >> 32)) % RL_BUCKETS;
}

rl_table *rl_table_new(void)
{
    rl_table *t = calloc(1, sizeof *t);
    if (t && pthread_mutex_init(&t->m, NULL) != 0) {
        free(t);
        return NULL;
    }
    return t;
}

void rl_table_free(rl_table *t)
{
    if (!t)
        return;
    for (int i = 0; i < RL_BUCKETS; i++)
        for (rl_entry *e = t->b[i], *n; e; e = n) {
            n = e->next;
            free(e);
        }
    pthread_mutex_destroy(&t->m);
    free(t);
}

rl_entry *rl_table_get(rl_table *t, const void *rule, const uint8_t client[16])
{
    uint32_t s = slot(rule, client);
    pthread_mutex_lock(&t->m);
    rl_entry *e = t->b[s];
    while (e && (e->rule != rule || memcmp(e->client, client, 16)))
        e = e->next;
    if (!e && (e = calloc(1, sizeof *e))) {
        e->rule = rule;
        memcpy(e->client, client, 16);
        e->next = t->b[s];
        t->b[s] = e;
        t->n++;
    }
    if (e)
        e->refs++;
    pthread_mutex_unlock(&t->m);
    return e;
}

void rl_table_put(rl_table *t, rl_entry *e)
{
    pthread_mutex_lock(&t->m);
    if (--e->refs == 0) {
        rl_entry **pp = &t->b[slot(e->rule, e->client)];
        while (*pp != e)
            pp = &(*pp)->next;
        *pp = e->next;
        t->n--;
        free(e);
    }
    pthread_mutex_unlock(&t->m);
}

atomic_uint_fast64_t *rl_entry_tat(rl_entry *e, int dir) { return &e->tat[dir]; }

uint32_t rl_table_size(rl_table *t)
{
    pthread_mutex_lock(&t->m);
    uint32_t n = t->n;
    pthread_mutex_unlock(&t->m);
    return n;
}
