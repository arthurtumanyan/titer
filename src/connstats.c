/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Counters of finished connections; see connstats.h.
 */
#include <pthread.h>
#include <stdatomic.h>
#include <string.h>
#include "connstats.h"

/* every result of docs/MONITORING.md "Access log"; anything else counts as "other" */
static const char *const RESULTS[] = {
    "ok", "denied", "client-closed", "client-reset", "upstream-reset", "client-gone", "upstream-gone",
    "connect-failed", "connect-timeout",
    "via-failed", "idle-timeout", "malformed-http", "bad-hello", "bad-proxy-header", "loop", "no-destination",
    "no-upstream", "resolve-failed", "resolve-timeout", "shutdown", "drained", "killed", "error",
    "bad-request", "auth-required", "user-feature", "user-revoked",
    "client-error", "bad-response", "unsolicited", "other",
};
#define NRES (sizeof RESULTS / sizeof RESULTS[0])
static atomic_uint_fast64_t g_res[NRES];

/* duration buckets, in milliseconds (upper bounds), and +Inf */
static const uint64_t BUCKET_MS[] = { 10, 100, 500, 1000, 5000, 30000, 60000, 300000, 1800000, 3600000 };
/* the bounds as Prometheus writes le back (its canonical float form: 0.01, 1.0) */
static const char *const BUCKET_LE[] = { "0.01", "0.1", "0.5", "1.0", "5.0", "30.0", "60.0", "300.0", "1800.0", "3600.0" };
#define NB (sizeof BUCKET_MS / sizeof BUCKET_MS[0])
static atomic_uint_fast64_t g_bucket[NB + 1], g_sum_ms, g_count;

typedef struct { char name[96]; uint64_t conns, up, down; } user_row;
static pthread_mutex_t g_ulock = PTHREAD_MUTEX_INITIALIZER;
static user_row g_users[CONNSTATS_USERS + 1];   /* the last row: "(other)" */
static unsigned g_nusers;

static unsigned res_index(const char *r)
{
    for (unsigned i = 0; i < NRES - 1; i++)
        if (!strcmp(r, RESULTS[i]))
            return i;
    return NRES - 1;
}

void connstats_end(const char *result, uint64_t ms, const char *user, uint64_t up, uint64_t down)
{
    atomic_fetch_add_explicit(&g_res[res_index(result ? result : "")], 1, memory_order_relaxed);
    unsigned b = 0;
    while (b < NB && ms > BUCKET_MS[b])
        b++;
    atomic_fetch_add_explicit(&g_bucket[b], 1, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_sum_ms, ms, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_count, 1, memory_order_relaxed);
    if (!user || !*user)
        return;
    pthread_mutex_lock(&g_ulock);
    user_row *u = NULL;
    for (unsigned i = 0; i < g_nusers && !u; i++)
        if (!strcmp(g_users[i].name, user))
            u = &g_users[i];
    if (!u && g_nusers < CONNSTATS_USERS && strlen(user) < sizeof u->name) {
        u = &g_users[g_nusers++];
        memcpy(u->name, user, strlen(user) + 1);
    }
    if (!u)
        u = &g_users[CONNSTATS_USERS];
    u->conns++;
    u->up += up;
    u->down += down;
    pthread_mutex_unlock(&g_ulock);
}

/* a label value: \ " and newline escaped (Prometheus text format) */
static void label(sbuf *b, const char *s)
{
    for (; *s; s++) {
        if (*s == '\\' || *s == '"')
            sbuf_printf(b, "\\%c", *s);
        else if (*s == '\n')
            sbuf_add(b, "\\n", 2);
        else
            sbuf_add(b, s, 1);
    }
}

void connstats_prometheus(sbuf *b)
{
    sbuf_printf(b, "# HELP titer_connections_ended_total Finished TCP connections by the result of their access-log "
                   "line.\n# TYPE titer_connections_ended_total counter\n");
    for (unsigned i = 0; i < NRES; i++)
        sbuf_printf(b, "titer_connections_ended_total{result=\"%s\"} %llu\n", RESULTS[i],
                    (unsigned long long)atomic_load(&g_res[i]));
    sbuf_printf(b, "# HELP titer_connection_duration_seconds How long finished TCP connections lasted (ms= of their "
                   "access-log line).\n# TYPE titer_connection_duration_seconds histogram\n");
    uint64_t cum = 0;
    for (unsigned i = 0; i < NB; i++) {
        cum += atomic_load(&g_bucket[i]);
        sbuf_printf(b, "titer_connection_duration_seconds_bucket{le=\"%s\"} %llu\n", BUCKET_LE[i], (unsigned long long)cum);
    }
    cum += atomic_load(&g_bucket[NB]);
    uint64_t sum = atomic_load(&g_sum_ms);
    sbuf_printf(b, "titer_connection_duration_seconds_bucket{le=\"+Inf\"} %llu\n"
                   "titer_connection_duration_seconds_sum %llu.%03llu\ntiter_connection_duration_seconds_count %llu\n",
                (unsigned long long)cum, (unsigned long long)(sum / 1000), (unsigned long long)(sum % 1000),
                (unsigned long long)atomic_load(&g_count));
    sbuf_printf(b, "# HELP titer_user_connections_total Finished connections per proxy login (as log_user names "
                   "it; the first %u logins, the rest as \"(other)\").\n# TYPE titer_user_connections_total counter\n",
                CONNSTATS_USERS);
    pthread_mutex_lock(&g_ulock);
    unsigned n = g_nusers;
    for (unsigned i = 0; i <= CONNSTATS_USERS; i++) {
        const user_row *u = &g_users[i];
        if (i >= n && (i < CONNSTATS_USERS || !u->conns))
            continue;
        sbuf_printf(b, "titer_user_connections_total{user=\"");
        label(b, i < CONNSTATS_USERS ? u->name : "(other)");
        sbuf_printf(b, "\"} %llu\n", (unsigned long long)u->conns);
    }
    sbuf_printf(b, "# HELP titer_user_bytes_total Bytes of finished connections per proxy login and direction.\n"
                   "# TYPE titer_user_bytes_total counter\n");
    for (unsigned i = 0; i <= CONNSTATS_USERS; i++) {
        const user_row *u = &g_users[i];
        if (i >= n && (i < CONNSTATS_USERS || !u->conns))
            continue;
        for (int d = 0; d < 2; d++) {
            sbuf_printf(b, "titer_user_bytes_total{user=\"");
            label(b, i < CONNSTATS_USERS ? u->name : "(other)");
            sbuf_printf(b, "\",direction=\"%s\"} %llu\n", d ? "down" : "up", (unsigned long long)(d ? u->down : u->up));
        }
    }
    pthread_mutex_unlock(&g_ulock);
}
