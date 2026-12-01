/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>

#include "account.h"

/* A slot is claimed once (state EMPTY -> WRITING -> READY) and never freed while titer runs;
 * the counters are only ever added to. Lookups and adds take no lock: a writer that finds a
 * slot being claimed waits the few instructions until its key is there. */
enum { EMPTY, WRITING, READY, DEAD };       /* DEAD: claimed when the name arena was full; skipped */

typedef struct {
    atomic_uint state;
    uint32_t koff;                      /* the key, in the table's name arena */
    atomic_uint_fast64_t conns, denied, up, down;
    uint64_t pushed[4];                 /* the values account_delta reported last */
} slot;

/* Names are kept in one arena per table, 64 bytes per row on average (host names are mostly
 * much shorter); a slot is 72 bytes. The arena is only written as names arrive. */
#define ARENA_PER_ROW 64

typedef struct {
    slot    *s;
    size_t   cap;                       /* a power of two, at least twice max: half full at most */
    uint32_t max;
    atomic_uint used;
    char    *arena;
    size_t   acap;
    atomic_size_t alen;
    slot     other;                     /* "(other)": the table (or its arena) is full */
} table;

static const char *key_of(const table *t, const slot *s) { return s == &t->other ? ACC_OTHER : t->arena + s->koff; }

static table g_t[2];

static uint64_t hash(const char *k)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *k; k++)
        h = (h ^ (uint8_t)*k) * 1099511628211ULL;
    return h ^ (h >> 29);
}

bool account_init(uint32_t max, bool clients)
{
    account_free();
    if (!max)
        return true;
    for (int t = 0; t < (clients ? 2 : 1); t++) {
        size_t cap = 16;
        while (cap < (size_t)max * 2)
            cap *= 2;
        g_t[t].acap = (size_t)max * ARENA_PER_ROW + ACC_KEY_MAX;
        if (!(g_t[t].s = calloc(cap, sizeof(slot))) || !(g_t[t].arena = malloc(g_t[t].acap))) {
            account_free();
            return false;
        }
        g_t[t].cap = cap;
        g_t[t].max = max;
        atomic_store(&g_t[t].other.state, READY);
    }
    return true;
}

void account_free(void)
{
    for (int t = 0; t < 2; t++) {
        free(g_t[t].s);
        free(g_t[t].arena);
        memset(&g_t[t], 0, sizeof g_t[t]);
    }
}

bool account_enabled(void) { return g_t[0].s != NULL; }
bool account_clients_enabled(void) { return g_t[ACC_CLIENTS].s != NULL; }

/* The slot of key, claiming an empty one if needed; "(other)" when the table is full. */
static slot *find(table *t, const char *key)
{
    for (size_t i = hash(key) & (t->cap - 1);; i = (i + 1) & (t->cap - 1)) {
        slot *s = &t->s[i];
        unsigned st = atomic_load_explicit(&s->state, memory_order_acquire);
        if (st == EMPTY) {
            if (atomic_fetch_add(&t->used, 1) >= t->max) {
                atomic_fetch_sub(&t->used, 1);
                return &t->other;
            }
            unsigned exp = EMPTY;
            if (atomic_compare_exchange_strong(&s->state, &exp, WRITING)) {
                size_t len = strlen(key) + 1, off = atomic_fetch_add(&t->alen, len);
                if (off + len > t->acap) {          /* names longer than 64 bytes on average */
                    atomic_store_explicit(&s->state, DEAD, memory_order_release);
                    return &t->other;           /* the row stays counted in used: the table is full */
                }
                memcpy(t->arena + off, key, len);
                s->koff = (uint32_t)off;
                atomic_store_explicit(&s->state, READY, memory_order_release);
                return s;
            }
            atomic_fetch_sub(&t->used, 1);  /* another writer claimed it first: look at it */
            st = exp;
        }
        while (st == WRITING)
            st = atomic_load_explicit(&s->state, memory_order_acquire);
        if (st == READY && !strcmp(t->arena + s->koff, key))
            return s;
    }
}

static void add(table *t, const char *key, uint64_t up, uint64_t down, bool conn, bool denied)
{
    slot *s = find(t, key);
    if (conn)
        atomic_fetch_add_explicit(&s->conns, 1, memory_order_relaxed);
    if (denied)
        atomic_fetch_add_explicit(&s->denied, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->up, up, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->down, down, memory_order_relaxed);
}

void account_add(const char *host, const char *client, uint64_t up, uint64_t down, bool denied)
{
    if (!g_t[0].s)
        return;
    add(&g_t[ACC_HOSTS], host && *host ? host : ACC_NOHOST, up, down, true, denied);
    if (g_t[ACC_CLIENTS].s)
        add(&g_t[ACC_CLIENTS], client, up, down, true, denied);
}

void account_bytes(const char *host, const char *client, uint64_t up, uint64_t down)
{
    if (!g_t[0].s || !(up | down))
        return;
    add(&g_t[ACC_HOSTS], host && *host ? host : ACC_NOHOST, up, down, false, false);
    if (g_t[ACC_CLIENTS].s)
        add(&g_t[ACC_CLIENTS], client, up, down, false, false);
}

static void row_of(const table *t, const slot *s, acc_row *r)
{
    strcpy(r->key, key_of(t, s));
    r->conns = atomic_load_explicit(&s->conns, memory_order_relaxed);
    r->denied = atomic_load_explicit(&s->denied, memory_order_relaxed);
    r->up = atomic_load_explicit(&s->up, memory_order_relaxed);
    r->down = atomic_load_explicit(&s->down, memory_order_relaxed);
}

/* r before q in the order asked for */
static bool before(const acc_row *r, const acc_row *q, enum acc_order by)
{
    uint64_t a = by == ACC_BY_BYTES ? r->up + r->down : by == ACC_BY_DENIED ? r->denied : r->conns;
    uint64_t b = by == ACC_BY_BYTES ? q->up + q->down : by == ACC_BY_DENIED ? q->denied : q->conns;
    return a != b ? a > b : strcmp(r->key, q->key) < 0;
}

/* out[0..n) as a heap with the row that comes last on top: out[i] comes after its children */
static void sift_down(acc_row *out, size_t n, size_t i, enum acc_order by)
{
    for (;;) {
        size_t l = 2 * i + 1, m = i;
        if (l < n && before(&out[m], &out[l], by))
            m = l;
        if (l + 1 < n && before(&out[m], &out[l + 1], by))
            m = l + 1;
        if (m == i)
            return;
        acc_row x = out[i];
        out[i] = out[m];
        out[m] = x;
        i = m;
    }
}

/* The kept n rows are a heap, so a row costs log n, not n: with insertion into a sorted list,
 * stats or top with N near the number of rows took minutes (rows walked in rising order). */
static void consider(const table *t, const slot *s, enum acc_order by, acc_row *out, size_t n, size_t *have)
{
    acc_row r;
    row_of(t, s, &r);
    if (s == &t->other && !r.conns && !r.up && !r.down)
        return;                             /* "(other)" before the table ever filled */
    if (*have == n) {
        if (!before(&r, &out[0], by))
            return;
        out[0] = r;
        sift_down(out, n, 0, by);
        return;
    }
    size_t i = (*have)++;
    while (i > 0 && before(&out[(i - 1) / 2], &r, by)) {
        out[i] = out[(i - 1) / 2];
        i = (i - 1) / 2;
    }
    out[i] = r;
}

size_t account_top(enum acc_table t, enum acc_order by, acc_row *out, size_t n)
{
    table *tb = &g_t[t];
    size_t have = 0;
    if (!tb->s || !n)
        return 0;
    for (size_t i = 0; i < tb->cap; i++)
        if (atomic_load_explicit(&tb->s[i].state, memory_order_acquire) == READY)
            consider(tb, &tb->s[i], by, out, n, &have);
    consider(tb, &tb->other, by, out, n, &have);
    for (size_t k = have; k > 1; k--) {     /* heap sort: the last row to the end, largest first */
        acc_row x = out[0];
        out[0] = out[k - 1];
        out[k - 1] = x;
        sift_down(out, k - 1, 0, by);
    }
    return have;
}

void account_each(enum acc_table t, void (*cb)(const acc_row *r, void *arg), void *arg)
{
    table *tb = &g_t[t];
    acc_row r;
    if (!tb->s)
        return;
    for (size_t i = 0; i < tb->cap; i++)
        if (atomic_load_explicit(&tb->s[i].state, memory_order_acquire) == READY) {
            row_of(tb, &tb->s[i], &r);
            cb(&r, arg);
        }
    row_of(tb, &tb->other, &r);
    if (r.conns || r.up || r.down)
        cb(&r, arg);
}

static void delta_of(const table *t, slot *s, void (*cb)(const acc_row *d, void *arg), void *arg)
{
    acc_row r;
    row_of(t, s, &r);
    uint64_t now[4] = { r.conns, r.denied, r.up, r.down };
    if (!memcmp(now, s->pushed, sizeof now))
        return;
    r.conns -= s->pushed[0];
    r.denied -= s->pushed[1];
    r.up -= s->pushed[2];
    r.down -= s->pushed[3];
    memcpy(s->pushed, now, sizeof now);
    cb(&r, arg);
}

void account_delta(enum acc_table t, void (*cb)(const acc_row *d, void *arg), void *arg)
{
    table *tb = &g_t[t];
    if (!tb->s)
        return;
    for (size_t i = 0; i < tb->cap; i++)
        if (atomic_load_explicit(&tb->s[i].state, memory_order_acquire) == READY)
            delta_of(tb, &tb->s[i], cb, arg);
    delta_of(tb, &tb->other, cb, arg);
}

size_t account_rows(enum acc_table t)
{
    return atomic_load(&g_t[t].used);
}
