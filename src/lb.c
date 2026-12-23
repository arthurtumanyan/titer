/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>

#include "lb.h"
#include "util.h"

static backend g_tab[LB_MAX_BACKENDS];
static pthread_mutex_t g_insert = PTHREAD_MUTEX_INITIALIZER;
/* set by lb_init before any use, and again by a reload while the workers read them */
static atomic_uint_fast32_t g_rise, g_fall;
static atomic_uint_fast64_t g_retry_ms;
static atomic_bool g_active;

void lb_init(const lb_params *p)
{
    atomic_store(&g_rise, p->rise);
    atomic_store(&g_fall, p->fall);
    atomic_store(&g_retry_ms, p->retry_ms);
    atomic_store(&g_active, p->active_checks);
}

void lb_reset(void)
{
    pthread_mutex_lock(&g_insert);
    for (size_t i = 0; i < LB_MAX_BACKENDS; i++) {
        atomic_store(&g_tab[i].used, false);
        atomic_store(&g_tab[i].active, 0);
        atomic_store(&g_tab[i].down, false);
        atomic_store(&g_tab[i].fails, 0);
        atomic_store(&g_tab[i].oks, 0);
        atomic_store(&g_tab[i].retry_at_ms, 0);
    }
    pthread_mutex_unlock(&g_insert);
}

static uint64_t mix(uint64_t x)               /* splitmix64 finalizer */
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static uint64_t addr_hash(const struct sockaddr_storage *a, uint64_t h)
{
    uint8_t k[16];
    sockaddr_to16(a, k);
    for (int i = 0; i < 16; i++)
        h = (h ^ k[i]) * 1099511628211ULL;
    uint16_t port = a->ss_family == AF_INET ? ((const struct sockaddr_in *)a)->sin_port
                                            : ((const struct sockaddr_in6 *)a)->sin6_port;
    h = (h ^ (port & 0xff)) * 1099511628211ULL;
    return (h ^ (port >> 8)) * 1099511628211ULL;
}

static backend *find(const struct sockaddr_storage *addr, size_t start, size_t *free_slot)
{
    for (size_t k = 0; k < LB_MAX_BACKENDS; k++) {
        backend *b = &g_tab[(start + k) % LB_MAX_BACKENDS];
        if (!atomic_load_explicit(&b->used, memory_order_acquire)) {
            if (free_slot)
                *free_slot = (start + k) % LB_MAX_BACKENDS;
            return NULL;                          /* slots fill in probe order: the end of the chain */
        }
        if (sockaddr_same(&b->addr, addr))
            return b;
    }
    if (free_slot)
        *free_slot = LB_MAX_BACKENDS;
    return NULL;
}

backend *lb_backend(const struct sockaddr_storage *addr)
{
    size_t start = mix(addr_hash(addr, 1469598103934665603ULL)) % LB_MAX_BACKENDS;
    backend *b = find(addr, start, NULL);
    if (b)
        return b;
    pthread_mutex_lock(&g_insert);
    size_t fs;
    b = find(addr, start, &fs);                   /* again: another thread may have added it */
    if (!b && fs < LB_MAX_BACKENDS) {
        b = &g_tab[fs];
        b->addr = *addr;
        atomic_store_explicit(&b->used, true, memory_order_release);
    }
    pthread_mutex_unlock(&g_insert);
    return b;
}

size_t lb_index(const backend *b) { return (size_t)(b - g_tab); }

void lb_each(void (*cb)(const backend *b, void *arg), void *arg)
{
    ruleset *rs = rules_acquire();
    if (!rs)
        return;
    uint8_t named[LB_MAX_BACKENDS / 8] = { 0 };   /* by slot: named by a rule in force (looked up, never added) */
    for (size_t i = 0; i < rules_count(rs); i++) {
        const rule_t *r = rules_get(rs, i);
        for (int j = 0; j < r->n_upstreams; j++) {
            if (!r->upstreams[j].is_ip)
                continue;
            const struct sockaddr_storage *a = &r->upstreams[j].addr;
            const backend *b = find(a, mix(addr_hash(a, 1469598103934665603ULL)) % LB_MAX_BACKENDS, NULL);
            if (b)
                named[lb_index(b) / 8] |= (uint8_t)(1u << (lb_index(b) % 8));
        }
    }
    for (size_t i = 0; i < LB_MAX_BACKENDS; i++)
        if ((named[i / 8] >> (i % 8)) & 1)
            cb(&g_tab[i], arg);
    rules_release(rs);
}

bool lb_usable(const backend *b, uint64_t now_ms)
{
    if (!b || !atomic_load(&b->down))
        return true;
    return !atomic_load(&g_active) && now_ms >= atomic_load(&b->retry_at_ms);
}

bool lb_report_ok(backend *b, bool check)
{
    if (!b)
        return false;
    atomic_store(&b->fails, 0);
    if (!atomic_load(&b->down))
        return false;
    if (check && atomic_fetch_add(&b->oks, 1) + 1 < atomic_load(&g_rise))
        return false;
    atomic_store(&b->oks, 0);
    return atomic_exchange(&b->down, false);
}

bool lb_report_fail(backend *b, uint64_t now_ms)
{
    if (!b)
        return false;
    atomic_store(&b->oks, 0);
    uint32_t f = (uint32_t)atomic_fetch_add(&b->fails, 1) + 1;
    if (atomic_load(&b->down)) {
        atomic_store(&b->retry_at_ms, now_ms + atomic_load(&g_retry_ms));
        return false;
    }
    if (f < atomic_load(&g_fall))
        return false;
    atomic_store(&b->retry_at_ms, now_ms + atomic_load(&g_retry_ms));
    return !atomic_exchange(&b->down, true);
}

uint64_t lb_hash_score(const uint8_t client[16], const struct sockaddr_storage *up)
{
    uint64_t h = 1469598103934665603ULL;
    for (int i = 0; i < 16; i++)
        h = (h ^ client[i]) * 1099511628211ULL;
    return mix(addr_hash(up, h));
}

int lb_choose(const rule_t *r, backend *const *be, uint32_t tried, const uint8_t client[16], uint64_t seq,
              uint64_t now_ms)
{
    uint32_t n = r->n_upstreams, ok = 0;
    /* through a proxy, titer's view of an upstream (up or down) does not apply: the proxy may
     * reach it when titer cannot; the open-connection counts still do */
    bool health = !r->via_kind;
    for (uint32_t i = 0; i < n; i++)
        if (!(tried & (1u << i)) && (!health || lb_usable(be[i], now_ms)))
            ok |= 1u << i;
    if (!ok)                                       /* nothing usable left: try the rest anyway */
        for (uint32_t i = 0; i < n; i++)
            if (!(tried & (1u << i)))
                ok |= 1u << i;
    if (!ok)
        return -1;
    switch (r->lb) {
    case LB_WEIGHTED: {
        const rule_rt *rt = r->rt;
        if (rt && rt->wsched) {
            /* the rule's smooth schedule; a slot of an upstream that cannot be used now
             * goes to the next usable one in the schedule */
            for (uint32_t k = 0; k < rt->wlen; k++) {
                uint32_t i = rt->wsched[(seq + k) % rt->wlen];
                if (ok & (1u << i))
                    return (int)i;
            }
            return -1;                             /* not reached: every upstream has slots */
        }
        /* no schedule (a rule outside a rule set): exact shares, in blocks */
        uint32_t total = 0;
        for (uint32_t i = 0; i < n; i++)
            if (ok & (1u << i))
                total += r->upstreams[i].weight;
        uint32_t pos = (uint32_t)(seq % total);
        for (uint32_t i = 0; i < n; i++)
            if (ok & (1u << i)) {
                if (pos < r->upstreams[i].weight)
                    return (int)i;
                pos -= r->upstreams[i].weight;
            }
        return -1;                                 /* not reached */
    }
    case LB_HASH: {
        int best = -1;
        uint64_t bs = 0;
        for (uint32_t i = 0; i < n; i++)
            if (ok & (1u << i)) {
                uint64_t s = lb_hash_score(client, &r->upstreams[i].addr);
                if (best < 0 || s > bs) {
                    best = (int)i;
                    bs = s;
                }
            }
        return best;
    }
    case LB_LEASTCONN: {
        int best = -1;
        uint64_t ba = 0;
        for (uint32_t k = 0; k < n; k++) {         /* ties: the first after a rotating start */
            uint32_t i = (uint32_t)((seq + k) % n);
            if (!(ok & (1u << i)))
                continue;
            uint64_t a = be[i] ? atomic_load(&be[i]->active) : 0;
            if (best < 0 || a < ba) {
                best = (int)i;
                ba = a;
            }
        }
        return best;
    }
    default:                                       /* LB_RR */
        for (uint32_t k = 0; k < n; k++) {
            uint32_t i = (uint32_t)((seq + k) % n);
            if (ok & (1u << i))
                return (int)i;
        }
        return -1;
    }
}
