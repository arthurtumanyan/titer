/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <pthread.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "climit.h"

#define STRIPES 64

typedef struct {
    uint8_t  addr[16];
    uint32_t count;              /* 0 = empty slot */
} slot;

typedef struct {
    pthread_mutex_t m;
    slot           *s;
    uint32_t        slots;       /* a power of two; 0 = nothing stored yet. Only grows */
} stripe;

struct climit {
    atomic_uint max;             /* a reload changes it; every stripe has room for it before */
    stripe   st[STRIPES];
};

static uint64_t hash(const uint8_t a[16])
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < 16; i++)
        h = (h ^ a[i]) * 1099511628211ULL;
    return h ^ (h >> 29);
}

/* at most capacity clients in total; keep each stripe at most half full even if the
 * hash puts twice the average number of clients into one stripe */
static uint32_t slots_for(uint32_t capacity)
{
    uint64_t want = (uint64_t)capacity * 4 / STRIPES + 8;
    uint32_t n = 8;
    while (n < want)
        n *= 2;
    return n;
}

/* Under the stripe's lock: n slots, the clients counted in it so far moved over. */
static bool grow(stripe *st, uint32_t n)
{
    slot *ns = calloc(n, sizeof(slot));
    if (!ns)
        return false;
    for (uint32_t k = 0; k < st->slots; k++) {
        slot *o = &st->s[k];
        if (!o->count)
            continue;
        uint32_t j = (uint32_t)(hash(o->addr) >> 6) & (n - 1);
        while (ns[j].count)
            j = (j + 1) & (n - 1);
        ns[j] = *o;
    }
    free(st->s);
    st->s = ns;
    st->slots = n;
    return true;
}

climit *climit_new(uint32_t max, uint32_t capacity)
{
    climit *l = calloc(1, sizeof *l);
    if (!l)
        return NULL;
    for (int i = 0; i < STRIPES; i++)
        pthread_mutex_init(&l->st[i].m, NULL);
    if (!climit_set(l, max, capacity)) {
        climit_free(l);
        return NULL;
    }
    return l;
}

bool climit_set(climit *l, uint32_t max, uint32_t capacity)
{
    /* one stripe at a time: the others are used meanwhile, and a client is in one stripe only */
    uint32_t n = max ? slots_for(capacity) : 0;
    bool ok = true;
    for (int i = 0; i < STRIPES && ok; i++) {
        pthread_mutex_lock(&l->st[i].m);
        ok = n <= l->st[i].slots || grow(&l->st[i], n);
        pthread_mutex_unlock(&l->st[i].m);
    }
    if (ok)
        atomic_store(&l->max, max);
    return ok;
}

void climit_free(climit *l)
{
    if (!l)
        return;
    for (int i = 0; i < STRIPES; i++) {
        free(l->st[i].s);
        pthread_mutex_destroy(&l->st[i].m);
    }
    free(l);
}

/* Position of addr in the stripe, or of the empty slot where it would go; -1 if full. */
static long find(const stripe *st, const uint8_t a[16], uint64_t h)
{
    const slot *s = st->s;
    uint32_t mask = st->slots - 1;
    for (uint32_t i = 0, j = (uint32_t)(h >> 6) & mask; i < st->slots; i++, j = (j + 1) & mask)
        if (!s[j].count || !memcmp(s[j].addr, a, 16))
            return j;
    return -1;
}

bool climit_acquire(climit *l, const uint8_t a[16], bool *counted)
{
    *counted = false;
    if (!atomic_load_explicit(&l->max, memory_order_relaxed))
        return true;
    uint64_t h = hash(a);
    stripe *st = &l->st[h % STRIPES];
    bool ok = false;
    pthread_mutex_lock(&st->m);
    uint32_t max = atomic_load_explicit(&l->max, memory_order_relaxed);
    long j = max ? find(st, a, h) : -2;
    if (j == -2) {
        ok = true;                   /* the limit was turned off meanwhile */
    } else if (j >= 0 && st->s[j].count < max) {
        if (!st->s[j].count)
            memcpy(st->s[j].addr, a, 16);
        st->s[j].count++;
        ok = *counted = true;
    }
    pthread_mutex_unlock(&st->m);
    return ok;
}

void climit_release(climit *l, const uint8_t a[16])
{
    uint64_t h = hash(a);
    stripe *st = &l->st[h % STRIPES];
    pthread_mutex_lock(&st->m);
    slot *s = st->s;
    uint32_t mask = st->slots - 1;
    long f = find(st, a, h);
    if (f >= 0 && s[f].count && --s[f].count == 0) {
        /* backward-shift deletion: move later members of the probe chain into the hole,
         * so that lookups can stop at the first empty slot */
        uint32_t i = (uint32_t)f, j = i;
        for (;;) {
            j = (j + 1) & mask;
            if (!s[j].count)
                break;
            uint32_t home = (uint32_t)(hash(s[j].addr) >> 6) & mask;
            /* s[j] may move to i only if i lies on its probe path, i.e. home is not in (i, j] */
            bool between = i <= j ? (home > i && home <= j) : (home > i || home <= j);
            if (!between) {
                s[i] = s[j];
                s[j].count = 0;
                i = j;
            }
        }
    }
    pthread_mutex_unlock(&st->m);
}

uint32_t climit_count(climit *l, const uint8_t a[16])
{
    uint64_t h = hash(a);
    stripe *st = &l->st[h % STRIPES];
    pthread_mutex_lock(&st->m);
    long j = find(st, a, h);
    uint32_t n = j >= 0 && st->s[j].count && !memcmp(st->s[j].addr, a, 16) ? st->s[j].count : 0;
    pthread_mutex_unlock(&st->m);
    return n;
}
