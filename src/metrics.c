/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdatomic.h>
#include <stdlib.h>
#include <time.h>

#include "account.h"
#include "connstats.h"
#include "admin.h"
#include "dns.h"
#include "events.h"
#include "lb.h"
#include "metrics.h"
#if FEAT_firewall
#include "fwlog.h"
#endif
#include "proxy.h"
#include "handover.h"
#include "quicrelay.h"
#include "rules.h"
#include "titer.h"
#include "util.h"

static atomic_uint_fast64_t g_start;

static uint64_t mono_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec;
}

void metrics_started(void) { atomic_store(&g_start, mono_s()); }

static uint64_t uptime(void) { return mono_s() - atomic_load(&g_start); }

static size_t rule_count(void)
{
    ruleset *rs = rules_acquire();
    size_t n = rs ? rules_count(rs) : 0;
    rules_release(rs);
    return n;
}

/* A Prometheus label value: \ " and newline escaped (host names and addresses have none, but
 * nothing here relies on that). */
static void prom_label(sbuf *b, const char *s)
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

static void prom_head(sbuf *b, const char *name, const char *type, const char *help)
{
    sbuf_printf(b, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, type);
}

/* One metric family at a time: Prometheus wants each family's samples together. */
typedef struct {
    sbuf *b;
    int   field;                        /* 0 conns, 1 denied, 2 up, 3 down; backends: 0 up, 1 active */
} prom_ctx;

static const char *const HOST_METRIC[] = { "titer_host_connections_total", "titer_host_denied_total",
                                           "titer_host_up_bytes_total", "titer_host_down_bytes_total" };

static void prom_host(const acc_row *r, void *arg)
{
    prom_ctx *x = arg;
    uint64_t v[] = { r->conns, r->denied, r->up, r->down };
    sbuf_printf(x->b, "%s{host=\"", HOST_METRIC[x->field]);
    prom_label(x->b, r->key);
    sbuf_printf(x->b, "\"} %llu\n", (unsigned long long)v[x->field]);
}

static void prom_backend(const backend *be, void *arg)
{
    prom_ctx *x = arg;
    char a[64];
    sockaddr_format(&be->addr, a, sizeof a);
    if (x->field == 0)
        sbuf_printf(x->b, "titer_backend_up{backend=\"%s\"} %d\n", a, !atomic_load(&be->down));
    else
        sbuf_printf(x->b, "titer_backend_active{backend=\"%s\"} %llu\n", a, (unsigned long long)atomic_load(&be->active));
}

/* The dns listeners' counters (none without a dns listener). */
static void prom_dns_query(const char *listener, const char *answer, uint64_t n, void *arg)
{
    sbuf *b = arg;
    sbuf_printf(b, "titer_dns_queries_total{listener=\"");
    prom_label(b, listener);
    sbuf_printf(b, "\",answer=\"%s\"} %llu\n", answer, (unsigned long long)n);
}

static void prom_dns(sbuf *b)
{
    if (!dns_serving())
        return;
    prom_head(b, "titer_dns_queries_total", "counter", "Queries answered per dns listener and answer kind.");
    dns_stats_each(prom_dns_query, b);
    prom_head(b, "titer_dns_forward_failures_total", "counter",
              "Tries of forwarded queries that got no usable reply from the server asked.");
    sbuf_printf(b, "titer_dns_forward_failures_total %llu\n", (unsigned long long)dns_forward_failures());
}

/* The flows of the quic listeners (nothing without one): their bytes as further samples of
 * titer_bytes_total (the samples without a proto label stay the TCP connections'), then the
 * flows ended per result and the flows open now, per listener. */
static void prom_quic(sbuf *b)
{
    quic_listener_stats ls[CFG_MAX_LISTENERS];
    size_t n = quic_stats(ls, CFG_MAX_LISTENERS);
    uint64_t up[2], down[2];
    if (!n)
        return;
    quic_bytes(up, down);
    for (int p = 0; p < 2; p++)
        sbuf_printf(b, "titer_bytes_total{direction=\"up\",proto=\"%s\"} %llu\ntiter_bytes_total{direction=\"down\",proto=\"%s\"} %llu\n",
                    p ? "udp" : "quic", (unsigned long long)up[p], p ? "udp" : "quic", (unsigned long long)down[p]);
    prom_head(b, "titer_quic_flows_total", "counter", "QUIC and UDP flows ended, per quic listener and result.");
    for (size_t i = 0; i < n; i++)
        for (int r = 0; r < QR_COUNT; r++) {
            sbuf_printf(b, "titer_quic_flows_total{listener=\"");
            prom_label(b, ls[i].listener);
            sbuf_printf(b, "\",result=\"%s\"} %llu\n", quic_result_name[r], (unsigned long long)ls[i].total[r]);
        }
    prom_head(b, "titer_quic_flows_active", "gauge", "QUIC and UDP flows open now, per quic listener.");
    for (size_t i = 0; i < n; i++) {
        sbuf_printf(b, "titer_quic_flows_active{listener=\"");
        prom_label(b, ls[i].listener);
        sbuf_printf(b, "\"} %llu\n", (unsigned long long)ls[i].active);
    }
}

/* The same for /stats: "quic":{"bytes":{"quic":{"up","down"},"udp":{...}},"flows":[{"listener",
 * "active","total":{result: count...}}]}; an empty list without a quic listener. */
static void json_quic(sbuf *b)
{
    quic_listener_stats ls[CFG_MAX_LISTENERS];
    size_t n = quic_stats(ls, CFG_MAX_LISTENERS);
    uint64_t up[2], down[2];
    quic_bytes(up, down);
    sbuf_printf(b, ",\"quic\":{\"bytes\":{\"quic\":{\"up\":%llu,\"down\":%llu},\"udp\":{\"up\":%llu,\"down\":%llu}},\"flows\":[",
                (unsigned long long)up[0], (unsigned long long)down[0], (unsigned long long)up[1], (unsigned long long)down[1]);
    for (size_t i = 0; i < n; i++) {
        sbuf_printf(b, "%s{\"listener\":\"", i ? "," : "");
        sbuf_json_str(b, ls[i].listener);
        sbuf_printf(b, "\",\"active\":%llu,\"total\":{", (unsigned long long)ls[i].active);
        for (int r = 0; r < QR_COUNT; r++)
            sbuf_printf(b, "%s\"%s\":%llu", r ? "," : "", quic_result_name[r], (unsigned long long)ls[i].total[r]);
        sbuf_add(b, "}}", 2);
    }
    sbuf_add(b, "]}", 2);
}

/* The connections the kernel carries (nothing without a handover listener) */
static void prom_handover(sbuf *b)
{
    handover_stats h;
    handover_get_stats(&h);
    if (!h.on)
        return;
    sbuf_printf(b, "titer_bytes_total{direction=\"up\",proto=\"handover\"} %llu\n"
                   "titer_bytes_total{direction=\"down\",proto=\"handover\"} %llu\n", (unsigned long long)h.up,
                (unsigned long long)h.down);
    prom_head(b, "titer_handover_active", "gauge", "Connections the kernel carries now.");
    sbuf_printf(b, "titer_handover_active %llu\n", (unsigned long long)h.active);
    prom_head(b, "titer_handover_pending", "gauge", "Connections the kernel is to carry, not decided or not acknowledged yet.");
    sbuf_printf(b, "titer_handover_pending %llu\n", (unsigned long long)h.pending);
    prom_head(b, "titer_handover_relayed_total", "counter",
              "Connections of a handover listener left to its relay: a rule may need it, or no room.");
    sbuf_printf(b, "titer_handover_relayed_total %llu\n", (unsigned long long)h.relayed);
    prom_head(b, "titer_handover_ended_total", "counter", "Connections the kernel carried or was to carry, ended, per result.");
    for (int r = 0; r < HR_COUNT; r++)
        sbuf_printf(b, "titer_handover_ended_total{result=\"%s\"} %llu\n", handover_result_name[r],
                    (unsigned long long)h.total[r]);
}

/* The same for /stats: "handover":{"active","pending","relayed","up","down","total":{result: count...}}; null without a
 * handover listener. */
static void json_handover(sbuf *b)
{
    handover_stats h;
    handover_get_stats(&h);
    if (!h.on) {
        sbuf_printf(b, ",\"handover\":null");
        return;
    }
    sbuf_printf(b, ",\"handover\":{\"active\":%llu,\"pending\":%llu,\"relayed\":%llu,\"up\":%llu,\"down\":%llu,\"total\":{",
                (unsigned long long)h.active, (unsigned long long)h.pending, (unsigned long long)h.relayed,
                (unsigned long long)h.up, (unsigned long long)h.down);
    for (int r = 0; r < HR_COUNT; r++)
        sbuf_printf(b, "%s\"%s\":%llu", r ? "," : "", handover_result_name[r], (unsigned long long)h.total[r]);
    sbuf_add(b, "}}", 2);
}

void metrics_prometheus(sbuf *b)
{
    proxy_stats s;
    events_stats_t e;
    proxy_get_stats(&s);
    events_stats(&e);
    prom_head(b, "titer_build_info", "gauge", "Version of titer, the commit, the package and its release revision.");
    sbuf_printf(b, "titer_build_info{version=\"%s\",commit=\"%s\",package=\"%s\",revision=\"%d\"} 1\n", TITER_VERSION,
                titer_build_commit, titer_build_package, titer_build_revision());
    prom_head(b, "titer_uptime_seconds", "gauge", "Seconds since titer started.");
    sbuf_printf(b, "titer_uptime_seconds %llu\n", (unsigned long long)uptime());
    prom_head(b, "titer_connections_accepted_total", "counter", "Connections accepted.");
    sbuf_printf(b, "titer_connections_accepted_total %llu\n", (unsigned long long)s.accepted);
    prom_head(b, "titer_connections_active", "gauge", "Connections open now.");
    sbuf_printf(b, "titer_connections_active %llu\n", (unsigned long long)s.active);
    prom_head(b, "titer_connections_closed_total", "counter", "Connections finished.");
    sbuf_printf(b, "titer_connections_closed_total %llu\n", (unsigned long long)s.closed);
    prom_head(b, "titer_connections_denied_total", "counter", "Connections denied by a rule or the default.");
    sbuf_printf(b, "titer_connections_denied_total %llu\n", (unsigned long long)s.denied);
    prom_head(b, "titer_deny_answers_total", "counter",
              "Denied connections by their answer: page (plain HTTP, CONNECT), alert, close, reset, reply (a SOCKS "
              "reply code).");
    static const char *const da[DA_N] = { "page", "alert", "close", "reset", "reply" };
    for (int i = 0; i < DA_N; i++)
        sbuf_printf(b, "titer_deny_answers_total{answer=\"%s\"} %llu\n", da[i], (unsigned long long)s.deny_answer[i]);
    prom_head(b, "titer_error_answers_total", "counter",
              "Connections that failed before the relay by their answer: page (HTTP, CONNECT), alert, reply (a "
              "SOCKS reply code).");
    static const char *const ea[EA_N] = { "page", "alert", "reply" };
    for (int i = 0; i < EA_N; i++)
        sbuf_printf(b, "titer_error_answers_total{answer=\"%s\"} %llu\n", ea[i], (unsigned long long)s.error_answer[i]);
    prom_head(b, "titer_internal_pages_total", "counter",
              "Answers of the router's own hosts by page and scheme, before any rule.");
    for (int i = 0; i < PG_N; i++)
        for (int t = 0; t < 2; t++)
            sbuf_printf(b, "titer_internal_pages_total{page=\"%s\",scheme=\"%s\"} %llu\n", PAGES_NAME[i],
                        t ? "https" : "http", (unsigned long long)s.ipages[i][t]);
    prom_head(b, "titer_internal_page_failures_total", "counter",
              "The router's own hosts asked for over TLS without a session of titer's: the alert unrecognized_name.");
    static const char *const ipf[DPF_N] = { "unable", "limit", "refused", "timeout", "failed" };
    for (int i = 0; i < DPF_N; i++)
        sbuf_printf(b, "titer_internal_page_failures_total{reason=\"%s\"} %llu\n", ipf[i],
                    (unsigned long long)s.ipage_fail[i]);
    prom_head(b, "titer_connections_refused_total", "counter", "Connections refused before any rule.");
    sbuf_printf(b, "titer_connections_refused_total{reason=\"limit\"} %llu\ntiter_connections_refused_total{reason=\"loop\"} %llu\n",
                (unsigned long long)s.refused_limit, (unsigned long long)s.refused_loop);
    if (FEAT_socks) {
        prom_head(b, "titer_socks_requests_total", "counter", "SOCKS requests served (CONNECT, UDP ASSOCIATE), by version.");
        static const char *const sv[3] = { "4", "4a", "5" };
        for (int i = 0; i < 3; i++)
            sbuf_printf(b, "titer_socks_requests_total{version=\"%s\"} %llu\n", sv[i], (unsigned long long)s.socks[i]);
    }
    connstats_prometheus(b);
    prom_head(b, "titer_bytes_total", "counter", "Bytes relayed: up (client to server) and down.");
    sbuf_printf(b, "titer_bytes_total{direction=\"up\"} %llu\ntiter_bytes_total{direction=\"down\"} %llu\n",
                (unsigned long long)s.bytes_up, (unsigned long long)s.bytes_down);
    prom_quic(b);
    prom_handover(b);
#if FEAT_firewall
    fwlog_prometheus(b);
#endif
    prom_head(b, "titer_rules", "gauge", "Rules in use.");
    sbuf_printf(b, "titer_rules %zu\n", rule_count());
    static const char *const BE_HELP[] = { "1 when an upstream is up (health checks and connections).",
                                            "Connections open to an upstream." };
    for (int f = 0; f < 2; f++) {
        prom_ctx x = { b, f };
        prom_head(b, f ? "titer_backend_active" : "titer_backend_up", "gauge", BE_HELP[f]);
        lb_each(prom_backend, &x);
    }
    static const char *const HOST_HELP[] = {
        "Finished connections per host name (the " METRICS_HOSTS_TEXT " host names with the most bytes).",
        "Denied connections per host name (the " METRICS_HOSTS_TEXT " host names with the most denials).", "Bytes from the client per host name.", "Bytes to the client per host name." };
    /* the largest rows only: with account_max up to 1000000 the families would not fit the 64 MiB
     * an answer may have, and every scrape would fail; /stats and titerctl top show the others. The
     * denied family takes the hosts with the most denials (a denied host moves no bytes: among the
     * hosts with the most bytes it would be missing), the others those with the most bytes */
    size_t cap = account_enabled() ? account_rows(ACC_HOSTS) + ACC_FIXED_ROWS : 0;
    cap = cap > METRICS_HOSTS_MAX ? METRICS_HOSTS_MAX : cap;
    acc_row *rows = cap ? malloc(cap * sizeof *rows) : NULL;
    if (cap && !rows)
        b->failed = true;
    size_t nh = rows ? account_top(ACC_HOSTS, ACC_BY_BYTES, rows, cap) : 0;
    for (int f = 0; rows && f < 4; f++) {
        if (f == 1)
            continue;
        prom_ctx x = { b, f };
        prom_head(b, HOST_METRIC[f], "counter", HOST_HELP[f]);
        for (size_t i = 0; i < nh; i++)
            prom_host(&rows[i], &x);
    }
    nh = rows ? account_top(ACC_HOSTS, ACC_BY_DENIED, rows, cap) : 0;
    if (rows) {
        prom_ctx x = { b, 1 };
        prom_head(b, HOST_METRIC[1], "counter", HOST_HELP[1]);
        for (size_t i = 0; i < nh && rows[i].denied; i++)
            prom_host(&rows[i], &x);
    }
    free(rows);
    prom_head(b, "titer_events_total", "counter", "Deny events: queued, dropped (queue full), sent and failed (per sink).");
    sbuf_printf(b, "titer_events_total{result=\"queued\"} %llu\ntiter_events_total{result=\"dropped\"} %llu\n"
                "titer_events_total{result=\"sent\"} %llu\ntiter_events_total{result=\"failed\"} %llu\n",
                (unsigned long long)e.queued, (unsigned long long)e.dropped, (unsigned long long)e.sent,
                (unsigned long long)e.failed);
    prom_head(b, "titer_account_pushes_total", "counter", "Pushes of the counters to account_redis.");
    sbuf_printf(b, "titer_account_pushes_total{result=\"ok\"} %llu\ntiter_account_pushes_total{result=\"failed\"} %llu\n",
                (unsigned long long)e.account_pushes, (unsigned long long)e.account_failures);
    prom_dns(b);
    admin_stats a;
    admin_get_stats(&a);
    prom_head(b, "titer_admin_refused_total", "counter", "Requests to the admin endpoint refused, by reason.");
    for (int i = 0; i < ADMIN_REFUSED_KINDS; i++)
        sbuf_printf(b, "titer_admin_refused_total{reason=\"%s\"} %llu\n", admin_refused_name[i],
                    (unsigned long long)a.refused[i]);
    prom_head(b, "titer_admin_renders_total", "counter", "Bodies rendered for the admin endpoint (each at most once a second).");
    sbuf_printf(b, "titer_admin_renders_total{body=\"metrics\"} %llu\ntiter_admin_renders_total{body=\"stats\"} %llu\n",
                (unsigned long long)a.renders_metrics, (unsigned long long)a.renders_stats);
}

static void json_rows(sbuf *b, enum acc_table t, const char *name, size_t top)
{
    sbuf_printf(b, ",\"%s\":[", name);
    acc_row *r = top ? malloc(top * sizeof *r) : NULL;
    size_t n = r ? account_top(t, ACC_BY_BYTES, r, top) : 0;
    if (top && !r)
        b->failed = true;
    for (size_t i = 0; i < n; i++) {
        sbuf_printf(b, "%s{\"%s\":\"", i ? "," : "", t == ACC_HOSTS ? "host" : "client");
        sbuf_json_str(b, r[i].key);
        sbuf_printf(b, "\",\"conns\":%llu,\"denied\":%llu,\"up\":%llu,\"down\":%llu", (unsigned long long)r[i].conns,
                    (unsigned long long)r[i].denied, (unsigned long long)r[i].up, (unsigned long long)r[i].down);
        sbuf_add(b, "}", 1);
    }
    sbuf_add(b, "]", 1);
    free(r);
}

typedef struct {
    sbuf *b;
    bool  first;
} be_ctx;

static void json_backend(const backend *be, void *arg)
{
    be_ctx *x = arg;
    char a[64];
    sockaddr_format(&be->addr, a, sizeof a);
    sbuf_printf(x->b, "%s{\"addr\":\"%s\",\"up\":%s,\"active\":%llu}", x->first ? "" : ",", a,
                atomic_load(&be->down) ? "false" : "true", (unsigned long long)atomic_load(&be->active));
    x->first = false;
}

void metrics_json(sbuf *b, size_t top)
{
    proxy_stats s;
    events_stats_t e;
    proxy_get_stats(&s);
    events_stats(&e);
    sbuf_printf(b, "{\"version\":\"%s\",\"commit\":\"%s\",\"package\":\"%s\",\"revision\":%d,\"uptime\":%llu,\"rules\":%zu",
                TITER_VERSION, titer_build_commit, titer_build_package, titer_build_revision(), (unsigned long long)uptime(), rule_count());
    const char *roles[PROXY_ROLES];
    size_t nr;
    proxy_roles(roles, &nr);
    sbuf_printf(b, ",\"proxy_name\":\"%s\",\"roles\":[", proxy_self_name());   /* a token: nothing to escape */
    for (size_t i = 0; i < nr; i++)
        sbuf_printf(b, "%s\"%s\"", i ? "," : "", roles[i]);
    sbuf_add(b, "]", 1);
    sbuf_printf(b, ",\"connections\":{\"accepted\":%llu,\"active\":%llu,\"closed\":%llu,\"denied\":%llu,"
                "\"refused_limit\":%llu,\"refused_loop\":%llu}", (unsigned long long)s.accepted,
                (unsigned long long)s.active, (unsigned long long)s.closed, (unsigned long long)s.denied,
                (unsigned long long)s.refused_limit, (unsigned long long)s.refused_loop);
    sbuf_printf(b, ",\"bytes\":{\"up\":%llu,\"down\":%llu}", (unsigned long long)s.bytes_up,
                (unsigned long long)s.bytes_down);
#if FEAT_firewall
    fwlog_json(b);
#endif
    json_quic(b);
    json_handover(b);
    sbuf_printf(b, ",\"accounting\":%s,\"account_clients\":%s", account_enabled() ? "true" : "false",
                account_clients_enabled() ? "true" : "false");
    json_rows(b, ACC_HOSTS, "hosts", top);
    json_rows(b, ACC_CLIENTS, "clients", top);
    sbuf_add(b, ",\"backends\":[", 13);
    be_ctx x = { b, true };
    lb_each(json_backend, &x);
    sbuf_printf(b, "],\"events\":{\"queued\":%llu,\"dropped\":%llu,\"sent\":%llu,\"failed\":%llu},"
                "\"account_pushes\":{\"ok\":%llu,\"failed\":%llu}", (unsigned long long)e.queued,
                (unsigned long long)e.dropped, (unsigned long long)e.sent, (unsigned long long)e.failed,
                (unsigned long long)e.account_pushes, (unsigned long long)e.account_failures);
    admin_stats a;
    admin_get_stats(&a);
    sbuf_printf(b, ",\"admin\":{\"refused\":{");
    for (int i = 0; i < ADMIN_REFUSED_KINDS; i++)
        sbuf_printf(b, "%s\"%s\":%llu", i ? "," : "", admin_refused_name[i], (unsigned long long)a.refused[i]);
    sbuf_printf(b, "},\"renders\":{\"metrics\":%llu,\"stats\":%llu}}}\n", (unsigned long long)a.renders_metrics,
                (unsigned long long)a.renders_stats);
}
