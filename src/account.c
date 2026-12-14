/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "account.h"
#include "clientaddr.h"
#include "util.h"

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

static const char *key_of(const table *t, const slot *s)
{
    return s == &t->other ? ACC_OTHER : t->arena + s->koff;
}

/* a fixed row (ACC_FIXED_ROWS of them): listed once it counted something */
static bool fixed(const table *t, const slot *s)
{
    return s == &t->other;
}

static slot *find(table *t, const char *key, bool create);
static uint8_t g_nkey[16];              /* the key of the places' hash, random at each start: the place of a client and
                                         * address cannot be chosen from outside, to push another entry out */
static uint64_t now_ms(void);

#define ACC_TABLES 3                    /* hosts, clients and (feature api) the DNS-only clients */
static table g_t[ACC_TABLES];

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
    for (int t = 0; t < (clients ? (0 ? 3 : 2) : 1); t++) {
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
    if (getrandom(g_nkey, sizeof g_nkey, 0) != (ssize_t)sizeof g_nkey) {
        uint64_t t = now_ms() ^ (uint64_t)(uintptr_t)&g_nkey;      /* no entropy: still not known before the start */
        memcpy(g_nkey, &t, sizeof t);
    }
    return true;
}

/* ---- the names clients looked up (account_name_put, account_key) ----
 * One place per hash of the client and address: a newer answer takes the place, its generation grows so that the
 * connections that took the older name count under their address from then on. A spin lock: the writer is the dns
 * listener's thread, the readers look once per connection (account_key's reference). */
typedef struct {
    uint8_t  client[16], addr[16];
    uint64_t until_ms;                  /* monotonic; 0: empty */
    uint32_t gen;
    char     name[ACC_KEY_MAX];
} name_ent;

static name_ent *g_names;
static atomic_flag g_nlock = ATOMIC_FLAG_INIT;
#define REF_SET 0x8000U                 /* account_key's reference: chosen; the low 11 bits the place + 1 (0: the
                                         * address), bits 11 to 14 the low 4 bits of its generation (the client and
                                         * the address are compared as well) */
#define REF_PLACE 0x7ffU
#define REF_GEN(g) ((uint16_t)(((g) & 0xfU) << 11))
_Static_assert(ACC_NAMES < REF_PLACE, "a place + 1 fits in the reference");

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static size_t name_place(const uint8_t client[16], const uint8_t addr[16])
{
    uint8_t b[32];
    memcpy(b, client, 16);
    memcpy(b + 16, addr, 16);
    return (size_t)(siphash24(g_nkey, b, sizeof b) % ACC_NAMES);
}

static void nlock(void)
{
    while (atomic_flag_test_and_set_explicit(&g_nlock, memory_order_acquire))
        ;
}

static void nunlock(void) { atomic_flag_clear_explicit(&g_nlock, memory_order_release); }

void account_name_put(const struct sockaddr_storage *client, const uint8_t addr[16], const char *name, uint32_t ttl)
{
    size_t len = name ? strlen(name) : 0;
    if (!g_t[0].s || !client || !len || len >= ACC_KEY_MAX)
        return;
    uint8_t c16[16];
    sockaddr_to16(client, c16);
    if (ttl < ACC_NAME_MIN_S)
        ttl = ACC_NAME_MIN_S;
    if (ttl > ACC_NAME_MAX_S)
        ttl = ACC_NAME_MAX_S;
    uint64_t until = now_ms() + (uint64_t)ttl * 1000;
    size_t i;
    nlock();
    if (!g_names && !(g_names = calloc(ACC_NAMES, sizeof *g_names))) {
        nunlock();
        return;                         /* without names: the addresses */
    }
    i = name_place(c16, addr);          /* the key is set (below) before the table exists */
    name_ent *e = &g_names[i];
    if (!(e->until_ms && !memcmp(e->client, c16, 16) && !memcmp(e->addr, addr, 16) && !strcmp(e->name, name))) {
        memcpy(e->client, c16, 16);
        memcpy(e->addr, addr, 16);
        memcpy(e->name, name, len + 1);
        e->gen = (e->gen + 1) & 0x7fffffff;
    }
    e->until_ms = until;
    nunlock();
}

/* addr16 as text: an IPv4-mapped address as IPv4 */
static void addr16_text(const uint8_t a[16], char *out, size_t cap)
{
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    char t[INET6_ADDRSTRLEN];
    if (!memcmp(a, mapped, 12))
        inet_ntop(AF_INET, a + 12, t, sizeof t);
    else
        inet_ntop(AF_INET6, a, t, sizeof t);
    snprintf(out, cap, "%s", t);
}

/* ---- the addresses a TCP handshake proved (account_tcp_seen, account_tcp_proven) ----
 * The full 16-byte address, one place per keyed hash of it (the key of the names' places), a newer address taking the
 * place; an entry lasts ACC_PROVEN_S after the address's last handshake. Its own spin lock: a writer per accepted
 * connection, made only while a dns listener asks for it. */
typedef struct {
    uint8_t  addr[16];
    uint64_t until_ms;                  /* 0: empty */
} proven_ent;

static proven_ent *g_proven;
static atomic_flag g_plock = ATOMIC_FLAG_INIT;

static size_t proven_place(const uint8_t a[16])
{
    return (size_t)(siphash24(g_nkey, a, 16) % ACC_PROVEN);
}

void account_tcp_seen(const struct sockaddr_storage *peer)
{
    if (!g_t[0].s || !peer || (peer->ss_family != AF_INET && peer->ss_family != AF_INET6))
        return;
    uint8_t a[16];
    sockaddr_to16(peer, a);
    size_t i = proven_place(a);
    uint64_t until = now_ms() + (uint64_t)ACC_PROVEN_S * 1000;
    while (atomic_flag_test_and_set_explicit(&g_plock, memory_order_acquire))
        ;
    if (g_proven || (g_proven = calloc(ACC_PROVEN, sizeof *g_proven))) {
        memcpy(g_proven[i].addr, a, 16);
        g_proven[i].until_ms = until;
    }
    atomic_flag_clear_explicit(&g_plock, memory_order_release);
}

bool account_tcp_proven(const struct sockaddr_storage *peer)
{
    if (!g_t[0].s || !peer || (peer->ss_family != AF_INET && peer->ss_family != AF_INET6))
        return false;
    uint8_t a[16];
    sockaddr_to16(peer, a);
    size_t i = proven_place(a);
    bool ok = false;
    while (atomic_flag_test_and_set_explicit(&g_plock, memory_order_acquire))
        ;
    if (g_proven)
        ok = g_proven[i].until_ms > now_ms() && !memcmp(g_proven[i].addr, a, 16);
    atomic_flag_clear_explicit(&g_plock, memory_order_release);
    return ok;
}

void account_key(const struct sockaddr_storage *client, const struct sockaddr_storage *dst, uint16_t *ref, char *out,
                 size_t cap)
{
    if (!dst || (dst->ss_family != AF_INET && dst->ss_family != AF_INET6)) {
        snprintf(out, cap, "%s", ACC_NOHOST);
        return;
    }
    uint8_t d16[16];
    sockaddr_to16(dst, d16);
    if (!(*ref & REF_SET)) {            /* the first call: a name the client looked up for dst, still valid */
        *ref = REF_SET;
        if (client && (client->ss_family == AF_INET || client->ss_family == AF_INET6)) {
            uint8_t c16[16];
            sockaddr_to16(client, c16);
            size_t i = name_place(c16, d16);
            nlock();
            name_ent *e = g_names ? &g_names[i] : NULL;
            if (e && e->until_ms > now_ms() && !memcmp(e->client, c16, 16) && !memcmp(e->addr, d16, 16)) {
                *ref = (uint16_t)(REF_SET | REF_GEN(e->gen) | (i + 1));
                snprintf(out, cap, "%s", e->name);
                nunlock();
                return;
            }
            nunlock();
        }
    } else if (*ref & REF_PLACE) {      /* a name: while its place holds the same entry */
        size_t i = (*ref & REF_PLACE) - 1;
        nlock();
        uint8_t c16[16];
        if (client)
            sockaddr_to16(client, c16);
        if (client && g_names && i < ACC_NAMES && REF_GEN(g_names[i].gen) == (*ref & ~(REF_SET | REF_PLACE)) &&
            !memcmp(g_names[i].client, c16, 16) && !memcmp(g_names[i].addr, d16, 16)) {
            snprintf(out, cap, "%s", g_names[i].name);
            nunlock();
            return;
        }
        nunlock();
        *ref = REF_SET;                 /* replaced by a newer answer: the address from now on */
    }
    addr16_text(d16, out, cap);
}

void account_free(void)
{
    free(g_names);
    g_names = NULL;
    free(g_proven);
    g_proven = NULL;
    for (int t = 0; t < ACC_TABLES; t++) {
        free(g_t[t].s);
        free(g_t[t].arena);
        memset(&g_t[t], 0, sizeof g_t[t]);
    }
}

bool account_enabled(void) { return g_t[0].s != NULL; }

bool account_clients_enabled(void) { return g_t[ACC_CLIENTS].s != NULL; }

/* The slot of key, claiming an empty one if needed (create) or NULL when it has none (!create); "(other)" when the
 * table or its name arena is full. */
static slot *find(table *t, const char *key, bool create)
{
    for (size_t i = hash(key) & (t->cap - 1);; i = (i + 1) & (t->cap - 1)) {
        slot *s = &t->s[i];
        unsigned st = atomic_load_explicit(&s->state, memory_order_acquire);
        if (st == EMPTY) {
            if (!create)
                return NULL;
            size_t len = strlen(key) + 1;
            if (atomic_load_explicit(&t->alen, memory_order_relaxed) + len > t->acap)
                return &t->other;               /* names longer than 64 bytes on average: no slot claimed */
            if (atomic_fetch_add(&t->used, 1) >= t->max) {
                atomic_fetch_sub(&t->used, 1);
                return &t->other;
            }
            unsigned exp = EMPTY;
            if (atomic_compare_exchange_strong(&s->state, &exp, WRITING)) {
                size_t off = atomic_fetch_add(&t->alen, len);
                if (off + len > t->acap) {          /* another writer took the arena's rest meanwhile */
                    atomic_store_explicit(&s->state, DEAD, memory_order_release);
                    atomic_fetch_sub(&t->used, 1);  /* a dead slot holds no row (only writers racing for the arena's
                                                     * end make one, a few at most once it is full) */
                    return &t->other;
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

static void add_to(table *t, slot *s, uint64_t up, uint64_t down, bool conn, bool denied)
{
    (void)t;
    if (conn)
        atomic_fetch_add_explicit(&s->conns, 1, memory_order_relaxed);
    if (denied)
        atomic_fetch_add_explicit(&s->denied, 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->up, up, memory_order_relaxed);
    atomic_fetch_add_explicit(&s->down, down, memory_order_relaxed);
}

static void add(table *t, const char *key, uint64_t up, uint64_t down, bool conn, bool denied)
{
    add_to(t, find(t, key, true), up, down, conn, denied);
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
    if (fixed(t, s) && !r.conns && !r.up && !r.down && !r.denied
        )
        return;                             /* "(other)" before the table ever filled, a fixed row before its first count */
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
    if (r.conns || r.up || r.down || r.denied
        )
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
