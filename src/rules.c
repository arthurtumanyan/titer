/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Rule parsing, the host index, matching, and the shared snapshot.
 */
#include <fnmatch.h>
#include <regex.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>

#ifdef __FreeBSD__
#include <sys/types.h>
#include <sys/sysctl.h>
#endif
#ifdef __OpenBSD__
#include <sys/socket.h>                         /* RT_TABLEID_MAX */
#endif
#include "feature.h"
#include "rules.h"
#include "headers.h"
#include "log.h"
#include "util.h"

/* ---------------------------------------------------------------------------
 * Host index: one open-addressing table. Keys are the normalized pattern with a
 * one-byte class prefix: '=' exact, '*' subdomains only, '.' name and subdomains.
 * Each entry holds the ascending list of rule indexes using that pattern.
 * ------------------------------------------------------------------------- */
typedef struct {
    char     *key;
    uint32_t *ids;
    uint32_t  n, cap;
} hentry;

#define RULES_MAX_FILES 64

struct ruleset {
    rule_t   *rules;
    uint32_t  n, cap;
    char     *origins[RULES_MAX_FILES];
    char     *texts[RULES_MAX_FILES];   /* each origin's text as read, for rules_show */
    uint16_t  n_origins;
    hentry   *tab;
    size_t    tab_size;         /* power of two */
    uint32_t *nohost_ids;       /* rules without a host condition, in order */
    uint32_t  n_nohost;
    uint32_t *anyhost_ids;      /* rules with "host *" */
    uint32_t  n_anyhost;
    uint64_t  version;
    atomic_uint refs;
    rule_rt  *rt;               /* runtime blocks of the rules that need one */
    uint32_t  n_rt;
    char      list_name[RULES_MAX_HOSTLISTS][RULE_NAME_MAX];
    hostset  *list_set[RULES_MAX_HOSTLISTS];
    uint32_t  n_lists;
    uint32_t  n_dst_rules;      /* connection rules with a 'dst' condition */
    uint32_t  n_cm_rules;       /* connection rules with a connect_mismatch condition */
    uint32_t  first_host_allow; /* the first connection rule with a host condition that may allow; n: none
                                 * (rules_match_early without a host) */
    uint32_t *relay_ids;        /* rules only a relayed connection can follow (rule_needs_relay), in order */
    uint32_t  n_relay;
};

static uint64_t fnv1a(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    for (; *s; s++)
        h = (h ^ (uint8_t)*s) * 1099511628211ULL;
    return h;
}

static hentry *tab_find(const ruleset *rs, const char *key)
{
    if (!rs->tab_size)
        return NULL;
    size_t mask = rs->tab_size - 1;
    for (size_t i = fnv1a(key) & mask;; i = (i + 1) & mask) {
        hentry *e = &rs->tab[i];
        if (!e->key)
            return NULL;
        if (!strcmp(e->key, key))
            return e;
    }
}

static bool push_id(uint32_t **arr, uint32_t *n, uint32_t *cap, uint32_t id)
{
    if (*n && (*arr)[*n - 1] == id)
        return true;                    /* the same rule lists one pattern twice */
    if (*n == *cap) {
        uint32_t nc = *cap ? *cap * 2 : 4;
        uint32_t *na = realloc(*arr, nc * sizeof *na);
        if (!na)
            return false;
        *arr = na;
        *cap = nc;
    }
    (*arr)[(*n)++] = id;
    return true;
}

static bool tab_add(ruleset *rs, const char *key, uint32_t id)
{
    size_t mask = rs->tab_size - 1;
    for (size_t i = fnv1a(key) & mask;; i = (i + 1) & mask) {
        hentry *e = &rs->tab[i];
        if (!e->key) {
            if (!(e->key = xstrdup(key)))
                return false;
        } else if (strcmp(e->key, key)) {
            continue;
        }
        return push_id(&e->ids, &e->n, &e->cap, id);
    }
}

/* ---------------------------------------------------------------------------
 * Parsing
 * ------------------------------------------------------------------------- */
#define MAX_TOKENS 64

__attribute__((format(printf, 3, 4)))
static bool fail(char *err, size_t errlen, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
    return false;
}

/* Split a comma list into at most RULE_MAX_LIST non-empty items (in place). */
static int split_list(char *s, char **items)
{
    int n = 0;
    for (char *p = s;;) {
        char *c = strchr(p, ',');
        if (c)
            *c = '\0';
        if (!*p || n == RULE_MAX_LIST)
            return -1;
        items[n++] = p;
        if (!c)
            return n;
        p = c + 1;
    }
}

static bool parse_host_pat(const char *s, host_pat *hp, char *err, size_t errlen)
{
    const char *name = s;
    char norm[TITER_HOST_MAX + 1];
    if (!strcmp(s, "*")) {
        hp->kind = HOST_ANY;
        hp->pattern = NULL;
        return true;
    }
    if (!strncmp(s, "*.", 2)) {
        hp->kind = HOST_SUB;
        name = s + 2;
    } else if (s[0] == '.') {
        hp->kind = HOST_DOMAIN;
        name = s + 1;
    } else {
        hp->kind = HOST_EXACT;
    }
    if (strchr(name, '*'))
        return fail(err, errlen, "host pattern '%.64s': '*' is only allowed as '*' or a leading '*.'", s);
    if (hostname_normalize((const uint8_t *)name, strlen(name), norm) < 0)
        return fail(err, errlen, "host pattern '%.64s' is not a valid hostname", s);
    if (!(hp->pattern = xstrdup(norm)))
        return fail(err, errlen, "out of memory");
    return true;
}

static const char *const DAYS[7] = { "mon", "tue", "wed", "thu", "fri", "sat", "sun" };

static int day_index(const char *s, size_t n)
{
    for (int i = 0; i < 7; i++)
        if (n == 3 && !strncmp(s, DAYS[i], 3))
            return i;
    return -1;
}

static bool parse_hhmm(const char *s, size_t n, uint16_t *min, bool allow_24)
{
    if (n != 5 || s[2] != ':')
        return false;
    for (int i = 0; i < 5; i++)
        if (i != 2 && (s[i] < '0' || s[i] > '9'))
            return false;
    unsigned h = (unsigned)(s[0] - '0') * 10 + (unsigned)(s[1] - '0');
    unsigned m = (unsigned)(s[3] - '0') * 10 + (unsigned)(s[4] - '0');
    if (m > 59 || h > 24 || (h == 24 && (m != 0 || !allow_24)))
        return false;
    *min = (uint16_t)(h * 60 + m);
    return true;
}

bool rule_parse_sched(const char *days, const char *window, sched_t *s)
{
    memset(s, 0, sizeof *s);
    if (!strcmp(days, "*")) {
        s->days = 0x7f;
    } else {
        for (const char *p = days;;) {
            const char *c = strchr(p, ',');
            size_t n = c ? (size_t)(c - p) : strlen(p);
            const char *dash = memchr(p, '-', n);
            int a, b;
            if (dash) {
                a = day_index(p, (size_t)(dash - p));
                b = day_index(dash + 1, n - (size_t)(dash - p) - 1);
            } else {
                a = b = day_index(p, n);
            }
            if (a < 0 || b < 0)
                return false;
            for (int d = a;; d = (d + 1) % 7) {   /* "sat-mon" wraps through Sunday */
                s->days |= (uint8_t)(1u << d);
                if (d == b)
                    break;
            }
            if (!c)
                break;
            p = c + 1;
        }
    }
    const char *dash = strchr(window, '-');
    if (!dash || !parse_hhmm(window, (size_t)(dash - window), &s->start, false) ||
        !parse_hhmm(dash + 1, strlen(dash + 1), &s->end, true))
        return false;
    return s->start != s->end;        /* empty window; use 00:00-24:00 for a whole day */
}

bool sched_match(const sched_t *s, uint16_t mow)
{
    unsigned day = mow / 1440, min = mow % 1440;
    unsigned prev = (day + 6) % 7;
    if (day > 6)
        return false;
    if (s->start < s->end)
        return (s->days >> day & 1) && min >= s->start && min < s->end;
    /* wraps past midnight: evening part on a listed day, morning part on the day after */
    return ((s->days >> day & 1) && min >= s->start) || ((s->days >> prev & 1) && min < s->end);
}

static bool parse_tls_ver(const char *s, uint16_t *v)
{
    static const struct { const char *n; uint16_t v; } T[] = {
        { "1.0", 0x0301 }, { "1.1", 0x0302 }, { "1.2", 0x0303 }, { "1.3", 0x0304 } };
    for (size_t i = 0; i < 4; i++)
        if (!strcmp(s, T[i].n)) {
            *v = T[i].v;
            return true;
        }
    return false;
}

static bool parse_upstream(const char *s, upstream_t *u)
{
    char buf[TITER_HOST_MAX + 16];
    if (strlen(s) >= sizeof buf)
        return false;
    str_copy(buf, s);
    u->weight = 1;
    char *at = strchr(buf, '@');
    if (at) {
        uint64_t w = 0;
        *at = '\0';
        if (!parse_uint(at + 1, 1000, &w) || w == 0 || at[1] == '0')
            return false;
        u->weight = (uint16_t)w;
    }
    char *host = buf, *colon;
    if (buf[0] == '[') {
        char *rb = strchr(buf, ']');
        if (!rb || rb[1] != ':')
            return false;
        *rb = '\0';
        host = buf + 1;
        colon = rb + 1;
        struct sockaddr_storage ss;
        socklen_t l;
        if (!parse_ip(host, &ss, &l) || ss.ss_family != AF_INET6)
            return false;
        str_copy(u->host, host);
    } else {
        colon = strrchr(buf, ':');
        if (!colon || colon == buf)
            return false;
        *colon = '\0';
        struct sockaddr_storage ss;
        socklen_t l;
        if (parse_ip(host, &ss, &l)) {
            if (ss.ss_family != AF_INET)
                return false;              /* IPv6 needs brackets */
            str_copy(u->host, host);
        } else if (hostname_normalize((const uint8_t *)host, strlen(host), u->host) < 0) {
            return false;
        }
    }
    uint64_t p = 0;
    if (!parse_uint(colon + 1, 65535, &p) || p == 0 || colon[1] == '0')
        return false;
    u->port = (uint16_t)p;
    socklen_t l;
    u->is_ip = parse_ip(u->host, &u->addr, &l);
    if (u->is_ip) {
        if (u->addr.ss_family == AF_INET)
            ((struct sockaddr_in *)&u->addr)->sin_port = htons(u->port);
        else
            ((struct sockaddr_in6 *)&u->addr)->sin6_port = htons(u->port);
    }
    return true;
}

static bool parse_via(const char *s, rule_t *r)
{
    const char *rest;
    if (!strncmp(s, "socks5://", 9)) {
        rest = s + 9;
        r->via_kind = VIA_SOCKS5;
    } else if (!strncmp(s, "http://", 7)) {
        rest = s + 7;
        r->via_kind = VIA_HTTP;
    } else {
        return false;
    }
    return !strchr(rest, '@') && !strchr(rest, '/') && parse_upstream(rest, r->via_proxy);
}

void rule_clear(rule_t *r)
{
    for (int i = 0; i < r->n_hosts; i++)
        free(r->hosts[i].pattern);
    free(r->hosts);
    free(r->hostlists);
    free(r->hostlist_sets);
    free(r->cidrs);
    free(r->dsts);
    free(r->listeners);
    free(r->alpn);
    free(r->bind);
    free(r->upstreams);
    free(r->via_proxy);
    free(r->ja4);
    free(r->via);
    hdr_policy_free(r->hdr);
    memset(r, 0, sizeof *r);
}

/* An array for the m items of one list condition or action. */
#define ALLOC_LIST(field, m) do { if (!((field) = calloc((size_t)(m), sizeof *(field)))) \
    return fail(err, errlen, "out of memory"); } while (0)

#define NEED_ARG() do { if (i + 1 >= n) return fail(err, errlen, "'%.64s' needs a value", k); v = tok[++i]; } while (0)
#define ONCE(flag) do { if (flag) return fail(err, errlen, "'%.64s' given twice", k); flag = true; } while (0)

/* The feature a rule word needs, when this titer was built without it; else NULL. */
static const char *absent(const char *k)
{
    static const struct { const char *word; bool built; const char *feature; } W[] = {
        { "hostlist", FEAT_lists, "lists" }, { "ja4", FEAT_ja4, "ja4" }, { "via", FEAT_via, "via" },
        { "ratelimit", FEAT_ratelimit, "ratelimit" }, { "proxy_protocol", FEAT_proxyproto, "proxyproto" },
        { "lb", FEAT_balance, "balance" },
        { "header", FEAT_headers, "headers" }, { "response", FEAT_headers, "headers" },
    };
    for (size_t i = 0; i < sizeof W / sizeof W[0]; i++)
        if (!W[i].built && !strcmp(k, W[i].word))
            return W[i].feature;
    return NULL;
}

#define NOT_BUILT(word, feature) \
    fail(err, errlen, "'%s': this titer was built without %s (make FEATURES=...)", word, feature)

static bool parse_match(char **tok, int n, rule_t *r, char *err, size_t errlen)
{
    bool seen_host = false, seen_client = false, seen_dst = false, seen_udp_port = false, seen_listener = false, seen_proto = false, seen_alpn = false,
         seen_ja4 = false, seen_ech = false, seen_min = false, seen_max = false, seen_time = false, seen_nohost = false,
         seen_hostlist = false, seen_cm = false;
    char *items[RULE_MAX_LIST];
    if (n == 1 && !strcmp(tok[0], "*"))
        return true;
    if (n == 0)
        return fail(err, errlen, "no match conditions before '->' (use '*' to match everything)");
    for (int i = 0; i < n; i++) {
        const char *k = tok[i];
        char *v;
        int m;
        if (absent(k))
            return NOT_BUILT(k, absent(k));
        if (!strcmp(k, "host")) {
            ONCE(seen_host); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "host: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->hosts, m);
            for (int j = 0; j < m; j++) {
                if (!parse_host_pat(items[j], &r->hosts[r->n_hosts], err, errlen))
                    return false;
                r->n_hosts++;
            }
        } else if (!strcmp(k, "hostlist")) {
            ONCE(seen_hostlist); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "hostlist: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->hostlists, m);
            for (int j = 0; j < m; j++) {
                if (strlen(items[j]) >= RULE_NAME_MAX)
                    return fail(err, errlen, "list name '%.64s' longer than %d", items[j], RULE_NAME_MAX - 1);
                str_copy(r->hostlists[r->n_hostlists++], items[j]);
            }
        } else if (!strcmp(k, "nohost")) {
            ONCE(seen_nohost);
            r->nohost = true;
        } else if (!strcmp(k, "client")) {
            ONCE(seen_client); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "client: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->cidrs, m);
            for (int j = 0; j < m; j++)
                if (!parse_cidr(items[j], &r->cidrs[r->n_cidrs++]))
                    return fail(err, errlen, "client '%.64s' is not an address or network (host bits must be 0)", items[j]);
        } else if (!strcmp(k, "udp_port")) {
            ONCE(seen_udp_port); NEED_ARG();
            uint64_t port;
            if (!parse_uint(v, 65535, &port) || !port)
                return fail(err, errlen, "udp_port: expected 1 to 65535");
            r->udp_port = (uint16_t)port;
        } else if (!strcmp(k, "dst")) {
            ONCE(seen_dst); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "dst: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->dsts, m);
            for (int j = 0; j < m; j++)
                if (!parse_cidr(items[j], &r->dsts[r->n_dsts++]))
                    return fail(err, errlen, "dst '%.64s' is not an address or network (host bits must be 0)", items[j]);
        } else if (!strcmp(k, "listener")) {
            ONCE(seen_listener); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "listener: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->listeners, m);
            for (int j = 0; j < m; j++) {
                if (strlen(items[j]) >= RULE_NAME_MAX)
                    return fail(err, errlen, "listener name '%.64s' longer than %d", items[j], RULE_NAME_MAX - 1);
                str_copy(r->listeners[r->n_listeners++], items[j]);
            }
        } else if (!strcmp(k, "proto")) {
            ONCE(seen_proto); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "proto: empty item");
            for (int j = 0; j < m; j++) {
                if (!strcmp(items[j], "tls")) r->protos |= P_TLS;
                else if (!strcmp(items[j], "http")) r->protos |= P_HTTP;
                else if (!strcmp(items[j], "quic")) r->protos |= P_QUIC;
                else if (!strcmp(items[j], "udp")) r->protos |= P_UDP;
                else return fail(err, errlen, "proto '%.64s': expected tls, http, quic or udp", items[j]);
            }
        } else if (!strcmp(k, "alpn")) {
            ONCE(seen_alpn); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "alpn: empty item or more than %d items", RULE_MAX_LIST);
            ALLOC_LIST(r->alpn, m);
            for (int j = 0; j < m; j++) {
                if (strlen(items[j]) >= sizeof r->alpn[0])
                    return fail(err, errlen, "alpn '%.64s' too long", items[j]);
                str_copy(r->alpn[r->n_alpn++], items[j]);
            }
        } else if (!strcmp(k, "ja4")) {
            ONCE(seen_ja4); NEED_ARG();
            if (strlen(v) > 64 || strspn(v, "abcdefghijklmnopqrstuvwxyz0123456789_*?[]-") != strlen(v))
                return fail(err, errlen, "ja4 pattern '%.64s': only a-z 0-9 _ and the wildcards * ? [ ] are allowed", v);
            if (!(r->ja4 = xstrdup(v)))
                return fail(err, errlen, "out of memory");
        } else if (!strcmp(k, "ech")) {
            ONCE(seen_ech); NEED_ARG();
            if (!strcmp(v, "yes")) r->ech = 1;
            else if (!strcmp(v, "no")) r->ech = 0;
            else return fail(err, errlen, "ech: expected yes or no");
        } else if (!strcmp(k, "connect_mismatch")) {
            ONCE(seen_cm); NEED_ARG();
            if (!strcmp(v, "yes")) r->cmismatch = 1;
            else if (!strcmp(v, "no")) r->cmismatch = 0;
            else return fail(err, errlen, "connect_mismatch: expected yes or no");
        } else if (!strcmp(k, "tls_min") || !strcmp(k, "tls_max")) {
            bool mn = k[4] == 'm' && k[5] == 'i';
            if (mn) ONCE(seen_min); else ONCE(seen_max);
            NEED_ARG();
            if (!parse_tls_ver(v, mn ? &r->tls_min : &r->tls_max))
                return fail(err, errlen, "%s: expected 1.0, 1.1, 1.2 or 1.3", k);
        } else if (!strcmp(k, "time")) {
            ONCE(seen_time);
            if (i + 2 >= n)
                return fail(err, errlen, "time needs DAYS and HH:MM-HH:MM");
            if (!rule_parse_sched(tok[i + 1], tok[i + 2], &r->sched))
                return fail(err, errlen, "time '%s %s': expected e.g. 'mon-fri 09:00-18:00'", tok[i + 1], tok[i + 2]);
            r->has_sched = true;
            i += 2;
        } else {
            return fail(err, errlen, "unknown match condition '%.64s'", k);
        }
    }
    if (r->tls_min && r->tls_max && r->tls_min > r->tls_max)
        return fail(err, errlen, "tls_min is above tls_max");
    if (r->nohost && r->n_hosts)
        return fail(err, errlen, "'nohost' and 'host' exclude each other");
    if (r->n_hostlists && (r->n_hosts || r->nohost))
        return fail(err, errlen, "'hostlist' cannot be combined with 'host' or 'nohost' (use two rules)");
    return true;
}

static bool parse_action(char **tok, int n, rule_t *r, char *err, size_t errlen)
{
    bool seen_verdict = false, seen_bind = false, seen_dev = false, seen_mark = false, seen_up = false,
         seen_lb = false, seen_via = false, seen_pp = false, seen_rl = false, seen_log = false;
    char *items[RULE_MAX_LIST];
    if (n == 0)
        return fail(err, errlen, "no action after '->'");
    for (int i = 0; i < n; i++) {
        const char *k = tok[i];
        char *v;
        int m;
        if (absent(k))
            return NOT_BUILT(k, absent(k));
        if (!strcmp(k, "allow")) {
            ONCE(seen_verdict);
            r->verdict = V_ALLOW;
        } else if (!strcmp(k, "deny")) {
            ONCE(seen_verdict);
            r->verdict = V_DENY;
            r->deny_mode = DENY_DEFAULT;
            if (i + 1 < n) {
                if (!strcmp(tok[i + 1], "reset")) { r->deny_mode = DENY_RESET; i++; }
                else if (!strcmp(tok[i + 1], "close")) { r->deny_mode = DENY_CLOSE; i++; }
                else if (!strcmp(tok[i + 1], "alert")) { r->deny_mode = DENY_ALERT; i++; }
            }
        } else if (!strcmp(k, "bind")) {
            ONCE(seen_bind); NEED_ARG();
            if (!strcmp(v, "classifier")) {
                if (!FEAT_classifier)
                    return NOT_BUILT("bind classifier", "classifier");
                r->bind_classifier = true;
                continue;
            }
            socklen_t l;
            ALLOC_LIST(r->bind, 1);
            if (!parse_ip(v, r->bind, &l))
                return fail(err, errlen, "bind '%.64s' is not an IP address", v);
            r->has_bind = true;
        } else if (!strcmp(k, "dev")) {
            ONCE(seen_dev); NEED_ARG();
            if (!valid_ifname(v))
                return fail(err, errlen, "dev '%.64s' is not a valid interface name", v);
#if !defined(__linux__) && !defined(__FreeBSD__) && !defined(__OpenBSD__)
            return fail(err, errlen, "dev: binding a connection to an interface (SO_BINDTODEVICE) is Linux-only; "
                        "'bind' to an address of that interface instead");
#endif
            str_copy(r->dev, v);
        } else if (!strcmp(k, "mark")) {
            ONCE(seen_mark); NEED_ARG();
            uint64_t mk;
            if (!parse_uint(v, UINT32_MAX, &mk))
                return fail(err, errlen, "mark '%.64s': expected a number up to 0xffffffff", v);
#if defined(__FreeBSD__)
            /* FreeBSD: the routing table (FIB) of the connection, SO_SETFIB (setfib(1)); 0 to net.fibs - 1 */
            int fibs = 1;
            size_t fl = sizeof fibs;
            if (sysctlbyname("net.fibs", &fibs, &fl, NULL, 0) != 0)
                fibs = 1;
            if (mk >= (uint64_t)fibs)
                return fail(err, errlen, "mark %llu: on FreeBSD mark is the routing table (FIB) of the connection, and "
                            "this system has %d (net.fibs; 0 to %d)", (unsigned long long)mk, fibs, fibs - 1);
#elif defined(__OpenBSD__)
            /* OpenBSD: the routing table of the connection, SO_RTABLE (route -T, rdomain(4)); 0 to RT_TABLEID_MAX.
             * Whether it exists and the pledge allows it: src/proxy.c */
            if (mk > RT_TABLEID_MAX)
                return fail(err, errlen, "mark %llu: on OpenBSD mark is the routing table of the connection, 0 to %d",
                            (unsigned long long)mk, RT_TABLEID_MAX);
#elif !defined(__linux__)
            return fail(err, errlen, "mark: the packet mark (SO_MARK) is Linux-only; pf rules can match by "
                        "'bind' address instead");
#endif
            r->mark = (uint32_t)mk;
            r->has_mark = true;
        } else if (!strcmp(k, "upstream")) {
            ONCE(seen_up); NEED_ARG();
            if ((m = split_list(v, items)) < 0)
                return fail(err, errlen, "upstream: empty item or more than %d items", RULE_MAX_LIST);
            if (m > 1 && !FEAT_balance)
                return NOT_BUILT("upstream with several addresses", "balance");
            ALLOC_LIST(r->upstreams, m);
            for (int j = 0; j < m; j++)
                if (!parse_upstream(items[j], &r->upstreams[r->n_upstreams++]))
                    return fail(err, errlen, "upstream '%.64s': expected HOST:PORT, [IPv6]:PORT, optional @WEIGHT (1-1000)", items[j]);
        } else if (!strcmp(k, "lb")) {
            ONCE(seen_lb); NEED_ARG();
            if (!strcmp(v, "rr")) r->lb = LB_RR;
            else if (!strcmp(v, "weighted")) r->lb = LB_WEIGHTED;
            else if (!strcmp(v, "hash")) r->lb = LB_HASH;
            else if (!strcmp(v, "leastconn")) r->lb = LB_LEASTCONN;
            else return fail(err, errlen, "lb '%.64s': expected rr, weighted, hash or leastconn", v);
        } else if (!strcmp(k, "via")) {
            ONCE(seen_via); NEED_ARG();
            ALLOC_LIST(r->via_proxy, 1);
            if (!parse_via(v, r)) {
                /* a login in the URL (not taken: titer sends none) is not repeated in the message */
                const char *at = strchr(v, '@'), *sl = strstr(v, "://");
                if (at && sl && at > sl)
                    return fail(err, errlen, "via '%.*s://...@%.40s': no login in the URL; expected socks5://HOST:PORT "
                                "or http://HOST:PORT", (int)(sl - v < 8 ? sl - v : 8), v, at + 1);
                return fail(err, errlen, "via '%.64s': expected socks5://HOST:PORT or http://HOST:PORT", v);
            }
            if (!(r->via = xstrdup(v)))
                return fail(err, errlen, "out of memory");
        } else if (!strcmp(k, "proxy_protocol")) {
            ONCE(seen_pp); NEED_ARG();
            if (!strcmp(v, "v1")) r->proxy_protocol = 1;
            else if (!strcmp(v, "v2")) r->proxy_protocol = 2;
            else return fail(err, errlen, "proxy_protocol: expected v1 or v2");
        } else if (!strcmp(k, "ratelimit")) {
            ONCE(seen_rl); NEED_ARG();
            if (!parse_rate(v, &r->ratelimit))
                return fail(err, errlen, "ratelimit '%.64s': expected e.g. 10mbit, 500kbit, 2MB", v);
            r->rl_scope = RL_CONN;
            if (i + 2 < n && !strcmp(tok[i + 1], "per")) {
                const char *sc = tok[i + 2];
                if (!strcmp(sc, "conn")) r->rl_scope = RL_CONN;
                else if (!strcmp(sc, "client")) r->rl_scope = RL_CLIENT;
                else if (!strcmp(sc, "rule")) r->rl_scope = RL_RULE;
                else return fail(err, errlen, "ratelimit per '%.64s': expected conn, client or rule", sc);
                i += 2;
            } else if (i + 1 < n && !strcmp(tok[i + 1], "per")) {
                return fail(err, errlen, "ratelimit per: expected conn, client or rule");
            }
        } else if (!strcmp(k, "header") || !strcmp(k, "response")) {
            NEED_ARG();
            const char *sub = v, *arg = NULL;
            if (strcmp(sub, "anonymous") && i + 1 < n)
                arg = tok[++i];
            if (!hdr_policy_add(&r->hdr, k[0] == 'r', sub, arg, err, errlen))
                return false;
        } else if (!strcmp(k, "log")) {
            ONCE(seen_log);
            r->log = true;
        } else {
            return fail(err, errlen, "unknown action '%.64s'", k);
        }
    }
#ifdef __FreeBSD__
    /* FreeBSD: dev takes the routing table (FIB) of the interface, mark names one (src/egress.c): one of them */
    if (seen_dev && seen_mark)
        return fail(err, errlen, "dev and mark: on FreeBSD both choose the routing table (FIB) of the connection, "
                    "dev the one of the interface; a rule takes one of them");
#elif defined(__OpenBSD__)
    /* OpenBSD: dev takes the routing table of the interface's rdomain, mark names one (src/egress.c): one of them */
    if (seen_dev && seen_mark)
        return fail(err, errlen, "dev and mark: on OpenBSD both choose the routing table of the connection, dev the "
                    "one of the interface's rdomain; a rule takes one of them");
#endif
    /* udp_port is the original port of a flow decided as plain UDP: with another or no proto it would match QUIC
     * flows as well, or nothing (proto tls): refused in every build */
    if (r->udp_port && r->protos != P_UDP)
        return fail(err, errlen, "udp_port requires proto udp on a connection rule");
    if (r->verdict == V_DENY && (seen_bind || seen_dev || seen_mark || seen_up || seen_lb || seen_via || seen_pp || seen_rl ||
                                 r->hdr))
        return fail(err, errlen, "'deny' cannot be combined with routing actions");
    if (r->protos == P_UDP && (seen_up || seen_via || seen_pp || seen_rl || r->bind_classifier || r->hdr))
        return fail(err, errlen, "upstream, via, proxy_protocol, ratelimit, bind classifier and header do not apply "
                    "to proto udp");
    if (seen_lb && r->n_upstreams < 2)
        return fail(err, errlen, "'lb' needs an upstream list with at least two entries");
    if (r->lb != LB_WEIGHTED)
        for (int j = 0; j < r->n_upstreams; j++)
            if (r->upstreams[j].weight != 1)
                return fail(err, errlen, "upstream weights (@N) need 'lb weighted'");
    return true;
}

bool rule_parse_line(const char *line, rule_t *r, char *err, size_t errlen)
{
    char buf[4096];
    char *tok[MAX_TOKENS];
    int n = 0, arrow = -1;
    memset(r, 0, sizeof *r);
    r->ech = -1;
    r->cmismatch = -1;
    if (strlen(line) >= sizeof buf)
        return fail(err, errlen, "line longer than %zu bytes", sizeof buf - 1);
    str_copy(buf, line);
    for (char *p = buf;;) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p || *p == '#' || *p == '\n' || *p == '\r')
            break;
        if (n == MAX_TOKENS)
            return fail(err, errlen, "more than %d words", MAX_TOKENS);
        tok[n++] = p;
        while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r')
            p++;
        if (*p)
            *p++ = '\0';
        if (!strcmp(tok[n - 1], "->")) {
            if (arrow >= 0)
                return fail(err, errlen, "more than one '->'");
            arrow = n - 1;
        }
    }
    for (int i = 0; i < n; i++)
        for (const char *c = tok[i]; *c; c++)
            if ((unsigned char)*c < 0x21 || (unsigned char)*c > 0x7e)
                return fail(err, errlen, "non-printable or non-ASCII byte in rule");
    if (arrow < 0)
        return fail(err, errlen, "missing '->' between conditions and actions");
    if (!parse_match(tok, arrow, r, err, errlen) ||
        !parse_action(tok + arrow + 1, n - arrow - 1, r, err, errlen)) {
        rule_clear(r);
        return false;
    }
    return true;
}

static bool blank_line(const char *s)
{
    while (*s == ' ' || *s == '\t' || *s == '\r')
        s++;
    return !*s || *s == '#';
}

void rules_free(ruleset *rs)
{
    if (!rs)
        return;
    for (uint32_t i = 0; i < rs->n; i++)
        rule_clear(&rs->rules[i]);
    free(rs->rules);
    for (size_t i = 0; i < rs->tab_size; i++) {
        free(rs->tab[i].key);
        free(rs->tab[i].ids);
    }
    free(rs->tab);
    free(rs->nohost_ids);
    free(rs->anyhost_ids);
    free(rs->relay_ids);
    for (uint32_t i = 0; rs->rt && i < rs->n_rt; i++)
        free(rs->rt[i].wsched);
    for (uint32_t i = 0; i < rs->n_lists; i++)
        hostset_free(rs->list_set[i]);
    free(rs->rt);
    for (uint16_t i = 0; i < rs->n_origins; i++) {
        free(rs->origins[i]);
        free(rs->texts[i]);
    }
    free(rs);
}

static bool build_index(ruleset *rs)
{
    size_t keys = 0;
    for (uint32_t i = 0; i < rs->n; i++)
        keys += rs->rules[i].n_hosts;
    size_t size = 16;
    while (size < keys * 2)
        size *= 2;
    /* set tab_size only once the table exists: rules_free walks tab[0..tab_size) */
    if (!(rs->tab = calloc(size, sizeof *rs->tab)))
        return false;
    rs->tab_size = size;
    uint32_t cap_no = 0, cap_any = 0;
    char key[TITER_HOST_MAX + 2];
    for (uint32_t i = 0; i < rs->n; i++) {
        const rule_t *r = &rs->rules[i];
        if (r->n_hosts == 0) {
            if (!push_id(&rs->nohost_ids, &rs->n_nohost, &cap_no, i))
                return false;
            continue;
        }
        for (int j = 0; j < r->n_hosts; j++) {
            const host_pat *hp = &r->hosts[j];
            if (hp->kind == HOST_ANY) {
                if (!push_id(&rs->anyhost_ids, &rs->n_anyhost, &cap_any, i))
                    return false;
                continue;
            }
            key[0] = hp->kind == HOST_EXACT ? '=' : hp->kind == HOST_SUB ? '*' : '.';
            str_copy(key + 1, hp->pattern);
            if (!tab_add(rs, key, i))
                return false;
        }
    }
    return true;
}

ruleset *rules_new(void)
{
    ruleset *rs = calloc(1, sizeof *rs);
    if (!rs)
        return NULL;
    atomic_init(&rs->refs, 1);
    return rs;
}

bool rules_add_text(ruleset *rs, const char *text, const char *origin, char *err, size_t errlen)
{
    uint32_t lineno = 0;
    char line[4097];
    if (rs->n_origins == RULES_MAX_FILES)
        return fail(err, errlen, "%s: more than %d rule sources", origin, RULES_MAX_FILES);
    if (!(rs->origins[rs->n_origins] = xstrdup(origin)))
        return fail(err, errlen, "%s: out of memory", origin);
    if (!(rs->texts[rs->n_origins] = xstrdup(text))) {
        free(rs->origins[rs->n_origins]);
        return fail(err, errlen, "%s: out of memory", origin);
    }
    uint16_t file = rs->n_origins++;
    for (const char *p = text; *p;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        lineno++;
        if (len >= sizeof line)
            return fail(err, errlen, "%s:%u: line longer than %zu bytes", origin, lineno, sizeof line - 2);
        memcpy(line, p, len);
        line[len] = '\0';
        p = nl ? nl + 1 : p + len;
        if (blank_line(line))
            continue;
        if (rs->n == rs->cap) {
            if (rs->cap >= RULES_MAX)
                return fail(err, errlen, "%s:%u: more than %u rules", origin, lineno, RULES_MAX);
            uint32_t nc = rs->cap ? rs->cap * 2 : 16;
            rule_t *nr = realloc(rs->rules, nc * sizeof *nr);
            if (!nr)
                return fail(err, errlen, "%s: out of memory", origin);
            rs->rules = nr;
            rs->cap = nc;
        }
        char msg[256];
        if (!rule_parse_line(line, &rs->rules[rs->n], msg, sizeof msg))
            return fail(err, errlen, "%s:%u: %s", origin, lineno, msg);
        rs->rules[rs->n].file = file;
        rs->rules[rs->n++].line = lineno;
    }
    return true;
}

static uint32_t gcd32(uint32_t a, uint32_t b)
{
    while (b) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

/* Smooth weighted round robin (as in nginx): each slot goes to the upstream with the
 * largest running credit, which then pays the total. Every upstream gets exactly its
 * weight's share of the slots, spread out instead of in blocks. */
static bool weighted_schedule(const rule_t *r, rule_rt *rt)
{
    uint32_t g = 0, total = 0;
    int64_t cur[RULE_MAX_LIST] = { 0 };
    for (int i = 0; i < r->n_upstreams; i++)
        g = gcd32(g, r->upstreams[i].weight);
    for (int i = 0; i < r->n_upstreams; i++)
        total += r->upstreams[i].weight / g;
    if (!(rt->wsched = malloc(total)))
        return false;
    for (uint32_t k = 0; k < total; k++) {
        int best = 0;
        for (int i = 0; i < r->n_upstreams; i++) {
            cur[i] += r->upstreams[i].weight / g;
            if (cur[i] > cur[best])
                best = i;
        }
        cur[best] -= total;
        rt->wsched[k] = (uint8_t)best;
    }
    rt->wlen = total;
    return true;
}

bool rules_add_list(ruleset *rs, const char *name, hostset *set, char *err, size_t errlen)
{
    if (rs->n_lists == RULES_MAX_HOSTLISTS || strlen(name) >= RULE_NAME_MAX) {
        hostset_free(set);
        return fail(err, errlen, "list '%.64s': more than %d lists, or the name is too long", name, RULES_MAX_HOSTLISTS);
    }
    str_copy(rs->list_name[rs->n_lists], name);
    rs->list_set[rs->n_lists++] = set;
    return true;
}

size_t rules_list_count(const ruleset *rs) { return rs->n_lists; }

size_t rules_list_names(const ruleset *rs)
{
    size_t n = 0;
    for (uint32_t i = 0; i < rs->n_lists; i++)
        n += hostset_count(rs->list_set[i]);
    return n;
}

/* Each rule's 'hostlist' names, found among the rule set's lists. */
static bool resolve_lists(ruleset *rs, char *err, size_t errlen)
{
    for (uint32_t i = 0; i < rs->n; i++) {
        rule_t *r = &rs->rules[i];
        if (!r->n_hostlists)
            continue;
        if (!(r->hostlist_sets = calloc(r->n_hostlists, sizeof *r->hostlist_sets)))
            return fail(err, errlen, "out of memory");
        for (int j = 0; j < r->n_hostlists; j++) {
            for (uint32_t k = 0; k < rs->n_lists && !r->hostlist_sets[j]; k++)
                if (!strcmp(rs->list_name[k], r->hostlists[j]))
                    r->hostlist_sets[j] = rs->list_set[k];
            if (!r->hostlist_sets[j])
                return fail(err, errlen, "%s: unknown list '%s' (lists are defined with 'list' in titer.conf)",
                            rules_origin(rs, r), r->hostlists[j]);
        }
    }
    return true;
}

static bool needs_rt(const rule_t *r)
{
    return r->n_upstreams > 1 || (r->ratelimit && r->rl_scope == RL_RULE);
}

bool rule_needs_relay(const rule_t *r)
{
    return r->verdict == V_ALLOW && (r->n_upstreams || r->via_kind || r->has_bind || r->bind_classifier || r->has_mark ||
                                     r->dev[0] || r->proxy_protocol || r->ratelimit || r->hdr);
}

bool rules_finish(ruleset *rs, char *err, size_t errlen)
{
    /* nothing is added after this: give back the growth slack (up to half the array) */
    if (rs->n && rs->n < rs->cap) {
        rule_t *nr = realloc(rs->rules, rs->n * sizeof *nr);
        if (!nr)                            /* an error like any other: no failure is ever ignored */
            return fail(err, errlen, "out of memory");
        rs->rules = nr;
        rs->cap = rs->n;
    }
    if (!resolve_lists(rs, err, errlen))
        return false;
    if (!build_index(rs))
        return fail(err, errlen, "out of memory while indexing rules");
    uint32_t k = 0, cap_relay = 0;
    rs->n_dst_rules = 0;
    rs->n_cm_rules = 0;
    rs->first_host_allow = rs->n;
    for (uint32_t i = 0; i < rs->n; i++) {
        const rule_t *r = &rs->rules[i];
        if (r->n_hosts && r->verdict == V_ALLOW && rs->first_host_allow == rs->n)
            rs->first_host_allow = i;
        k += needs_rt(&rs->rules[i]);
        rs->n_dst_rules += rs->rules[i].n_dsts > 0;
        rs->n_cm_rules += rs->rules[i].cmismatch >= 0;
        if (rule_needs_relay(r) && !push_id(&rs->relay_ids, &rs->n_relay, &cap_relay, i))
            return fail(err, errlen, "out of memory");
    }
    if (k) {
        if (!(rs->rt = calloc(k, sizeof *rs->rt)))
            return fail(err, errlen, "out of memory");
        rs->n_rt = k;                   /* all of them freed by rules_free, also after a failure */
        k = 0;
        for (uint32_t i = 0; i < rs->n; i++)
            if (needs_rt(&rs->rules[i])) {
                rule_t *r = &rs->rules[i];
                r->rt = &rs->rt[k++];
                if (r->lb == LB_WEIGHTED && !weighted_schedule(r, r->rt))
                    return fail(err, errlen, "out of memory");
            }
    }
    return true;
}

ruleset *rules_parse(const char *text, const char *origin, char *err, size_t errlen)
{
    ruleset *rs = rules_new();
    if (!rs) {
        fail(err, errlen, "%s: out of memory", origin);
        return NULL;
    }
    if (!rules_add_text(rs, text, origin, err, errlen) || !rules_finish(rs, err, errlen)) {
        rules_free(rs);
        return NULL;
    }
    return rs;
}

/* ---------------------------------------------------------------------------
 * Matching
 * ------------------------------------------------------------------------- */
static bool alpn_offered(const conn_facts *f, const char *p)
{
    size_t pl = strlen(p), pos = 0;
    if (!f->alpn)
        return false;
    while (pos < f->alpn_len) {
        size_t n = f->alpn[pos];
        if (pos + 1 + n > f->alpn_len)
            return false;
        if (n == pl && !memcmp(f->alpn + pos + 1, p, n))
            return true;
        pos += 1 + n;
    }
    return false;
}

/* 1: matches, 0: does not, -1: would match if the destination address held (it is not known) or by
 * connect_mismatch, which needs a lookup (cm_unknown), -2 (only with
 * f->early): would match or not by the facts of the first bytes, which are not known yet */
static int rest_matches(const rule_t *r, const conn_facts *f)
{
    bool later = false;                                 /* a condition on facts not known yet (f->early) */
    bool check = false;                                 /* connect_mismatch needs a lookup (f->cm_unknown) */
    if (r->nohost && f->host)
        return false;
    if (r->nohost && f->early)
        later = true;                                   /* a name may still come with the hello */
    if (r->n_hostlists) {
        bool ok = false;
        if (!r->hostlist_sets)                          /* no lists outside a rule set */
            return false;
        if (!f->host && f->early)
            later = true;
        else if (!f->host)
            return false;
        for (int i = 0; f->host && i < r->n_hostlists && !ok; i++)
            ok = hostset_match(r->hostlist_sets[i], f->host);
        if (f->host && !ok)
            return false;
    }
    if (r->n_cidrs) {
        bool ok = false;
        for (int i = 0; i < r->n_cidrs && !ok; i++)
            ok = cidr_contains(&r->cidrs[i], f->family, f->client);
        if (!ok)
            return false;
    }
    if (f->named_only && !r->n_listeners)
        return false;
    if (r->n_listeners) {
        bool ok = false;
        for (int i = 0; i < r->n_listeners && !ok; i++)
            ok = f->listener && !strcmp(r->listeners[i], f->listener);
        if (!ok)
            return false;
    }
    if (f->early && (r->protos || r->n_alpn || r->ja4 || r->cmismatch >= 0 || r->ech >= 0 || r->tls_min ||
                     r->tls_max)) {
        later = true;                                   /* facts of the hello */
    } else {
        if (r->udp_port && r->udp_port != f->udp_port)
            return false;
        if (r->protos && !(r->protos & f->proto))
            return false;
        if (r->n_alpn) {
            bool ok = false;
            for (int i = 0; i < r->n_alpn && !ok; i++)
                ok = alpn_offered(f, r->alpn[i]);
            if (!ok)
                return false;
        }
        if (r->ja4 && (!f->ja4 || fnmatch(r->ja4, f->ja4, 0) != 0))
            return false;
        if (r->cmismatch >= 0 && f->cm_unknown)
            check = true;                               /* the destination address against host's: a lookup */
        else if (r->cmismatch >= 0 && (bool)r->cmismatch != f->connect_mismatch)
            return false;
        if (r->ech >= 0 && (bool)r->ech != f->ech)
            return false;
        if ((r->tls_min || r->tls_max) && !f->tls_version)
            return false;
        if (r->tls_min && f->tls_version < r->tls_min)
            return false;
        if (r->tls_max && f->tls_version > r->tls_max)
            return false;
    }
    if (r->has_sched && !sched_match(&r->sched, f->minute_of_week))
        return false;
    if (r->n_dsts) {                                    /* last: only here may a lookup be needed */
        if (f->dst_state == DST_UNKNOWN)
            return later ? -2 : -1;
        bool ok = false;
        for (int i = 0; f->dst_state == DST_KNOWN && i < r->n_dsts && !ok; i++)
            ok = cidr_contains(&r->dsts[i], f->dst_family, f->dst);
        if (!ok)
            return false;
    }
    return later ? -2 : check ? -1 : true;
}

#define MAX_CAND_LISTS (2 * 128 + 4)

const rule_t *rules_match(const ruleset *rs, const conn_facts *f)
{
    return rules_match_dst(rs, f, NULL);
}

bool rules_have_dst(const ruleset *rs)
{
    return rs && rs->n_dst_rules;
}

bool rules_have_cmismatch(const ruleset *rs)
{
    return rs && rs->n_cm_rules;
}

void facts_set_dst(conn_facts *f, const struct sockaddr_storage *ss)
{
    if (!ss || !ss->ss_family) {
        f->dst_state = DST_ABSENT;
        return;
    }
    uint8_t a[16];
    sockaddr_to16(ss, a);
    f->dst_state = DST_KNOWN;
    if (IN6_IS_ADDR_V4MAPPED((struct in6_addr *)a)) {
        f->dst_family = AF_INET;
        memset(f->dst, 0, sizeof f->dst);
        memcpy(f->dst, a + 12, 4);
    } else {
        f->dst_family = AF_INET6;
        memcpy(f->dst, a, 16);
    }
}

static const rule_t *match(const ruleset *rs, const conn_facts *f, bool *need_dst, bool *need_hello)
{
    if (need_dst)
        *need_dst = false;
    if (need_hello)
        *need_hello = false;
    const uint32_t *lists[MAX_CAND_LISTS];
    uint32_t lens[MAX_CAND_LISTS], pos[MAX_CAND_LISTS];
    int nl = 0;
    char key[TITER_HOST_MAX + 2];

#define ADD_LIST(ids, n) do { if ((n) && nl < MAX_CAND_LISTS) { lists[nl] = (ids); lens[nl] = (n); pos[nl] = 0; nl++; } } while (0)
    ADD_LIST(rs->nohost_ids, rs->n_nohost);
    if (f->host) {
        const hentry *e;
        size_t hl = strlen(f->host);
        ADD_LIST(rs->anyhost_ids, rs->n_anyhost);
        key[0] = '=';
        memcpy(key + 1, f->host, hl + 1);
        if ((e = tab_find(rs, key)))
            ADD_LIST(e->ids, e->n);
        key[0] = '.';
        if ((e = tab_find(rs, key)))
            ADD_LIST(e->ids, e->n);
        /* every parent domain: "*.parent" and ".parent" */
        for (const char *d = strchr(f->host, '.'); d; d = strchr(d + 1, '.')) {
            size_t sl = strlen(d + 1);
            memcpy(key + 1, d + 1, sl + 1);
            key[0] = '*';
            if ((e = tab_find(rs, key)))
                ADD_LIST(e->ids, e->n);
            key[0] = '.';
            if ((e = tab_find(rs, key)))
                ADD_LIST(e->ids, e->n);
        }
    }
#undef ADD_LIST
    /* merge the ascending lists, testing rules in file order */
    for (;;) {
        int best = -1;
        for (int i = 0; i < nl; i++)
            if (pos[i] < lens[i] && (best < 0 || lists[i][pos[i]] < lists[best][pos[best]]))
                best = i;
        if (best < 0) {
            /* no rule: the default verdict, unless a rule with a host that may allow comes before it */
            if (f->early && !f->host && rs->first_host_allow < rs->n && need_hello)
                *need_hello = true;
            return NULL;
        }
        uint32_t id = lists[best][pos[best]];
        for (int i = 0; i < nl; i++)          /* skip the same rule in other lists */
            while (pos[i] < lens[i] && lists[i][pos[i]] == id)
                pos[i]++;
        const rule_t *r = &rs->rules[id];
        if (f->early && !f->host && id > rs->first_host_allow) {
            /* without a name yet, the hello's may reach a rule with a host before this one */
            if (need_hello)
                *need_hello = true;
            return NULL;
        }
        int m = rest_matches(r, f);
        if (m == -2 && r->verdict == V_DENY)
            continue;               /* the hello may make it deny: the answer of the rules after it is no final allow */
        if (m == -2) {
            if (need_hello)         /* the hello decides */
                *need_hello = true;
            return NULL;
        }
        if (m > 0)
            return r;
        if (m < 0 && need_dst) {
            *need_dst = true;
            return NULL;
        }
    }
}

const rule_t *rules_match_dst(const ruleset *rs, const conn_facts *f, bool *need_dst)
{
    return match(rs, f, need_dst, NULL);
}

const rule_t *rules_match_early(const ruleset *rs, const conn_facts *f, bool *need_dst, bool *need_hello)
{
    return match(rs, f, need_dst, need_hello);
}

const rule_t *rules_may_relay(const ruleset *rs, const conn_facts *f, uint8_t protos)
{
    if (!rs->n_relay)
        return NULL;
    uint32_t last = rs->n;              /* the first rule that matches whatever the hello says: none after it can */
    for (uint32_t i = 0; i < rs->n_nohost && rs->nohost_ids[i] < last; i++)
        if (rest_matches(&rs->rules[rs->nohost_ids[i]], f) > 0)
            last = rs->nohost_ids[i];
    for (uint32_t i = 0; i < rs->n_relay && rs->relay_ids[i] <= last; i++) {
        const rule_t *r = &rs->rules[rs->relay_ids[i]];
        if ((!r->protos || (r->protos & protos)) && rest_matches(r, f))
            return r;
    }
    return NULL;
}

size_t rules_count(const ruleset *rs) { return rs->n; }

const char *rules_origin(const ruleset *rs, const rule_t *r)
{
    static _Thread_local char buf[CFG_ORIGIN_MAX];
    snprintf(buf, sizeof buf, "%s:%u", rs->origins[r->file], r->line);
    return buf;
}

uint32_t rules_position(const ruleset *rs, const rule_t *r)
{
    if (r < rs->rules || r >= rs->rules + rs->n)
        return 0;                       /* not a rule of the set */
    return (uint32_t)(r - rs->rules) + 1;
}

/* Append formatted text; output is truncated, never overflowed. */
__attribute__((format(printf, 3, 4)))
static void app(char *out, size_t outlen, const char *fmt, ...)
{
    size_t l = strlen(out);
    if (l + 1 >= outlen)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out + l, outlen - l, fmt, ap);
    va_end(ap);
}

/* Worst case: 16 upstreams of "[" 253 "]:65535@1000," plus the other actions. */
#define DESCRIBE_MAX (RULE_MAX_LIST * (TITER_HOST_MAX + 16) + 512)

static void describe_full(const rule_t *r, char *out, size_t outlen)
{
    static const char *const deny_modes[] = { "", " close", " reset", " alert" };
    static const char *const lbs[] = { "rr", "weighted", "hash", "leastconn" };
    static const char *const scopes[] = { "conn", "client", "rule" };
    out[0] = '\0';
    size_t at = 0;
    if (r->verdict == V_DENY) {
        app(out, outlen, "deny%s", r->deny_mode == DENY_CLOSE ? deny_modes[1] :
                                   r->deny_mode == DENY_RESET ? deny_modes[2] :
                                   r->deny_mode == DENY_ALERT ? deny_modes[3] : deny_modes[0]);
    } else {
        if (r->has_bind) {
            char ip[64];
            const void *a = r->bind->ss_family == AF_INET ? (const void *)&((const struct sockaddr_in *)r->bind)->sin_addr
                                                          : (const void *)&((const struct sockaddr_in6 *)r->bind)->sin6_addr;
            inet_ntop(r->bind->ss_family, a, ip, sizeof ip);
            app(out, outlen, " bind %s", ip);
        }
        if (r->bind_classifier)
            app(out, outlen, " bind classifier");
        if (r->dev[0])
            app(out, outlen, " dev %s", r->dev);
        if (r->has_mark)
            app(out, outlen, " mark 0x%x", r->mark);
        for (int i = 0; i < r->n_upstreams; i++) {
            const upstream_t *u = &r->upstreams[i];
            app(out, outlen, "%s%s%s%s:%u", i ? "," : " upstream ", strchr(u->host, ':') ? "[" : "", u->host,
                strchr(u->host, ':') ? "]" : "", u->port);
            if (r->lb == LB_WEIGHTED)
                app(out, outlen, "@%u", u->weight);
        }
        if (r->n_upstreams > 1)
            app(out, outlen, " lb %s", lbs[r->lb]);
        if (r->via)
            app(out, outlen, " via %s", r->via);
        if (r->proxy_protocol)
            app(out, outlen, " proxy_protocol v%u", r->proxy_protocol);
        if (r->ratelimit)
            app(out, outlen, " ratelimit %lluB per %s", (unsigned long long)r->ratelimit, scopes[r->rl_scope]);
        hdr_policy_describe(r->hdr, out + strlen(out), outlen - strlen(out));
        if (!out[at])
            app(out, outlen, " allow");
        memmove(out, out + 1, strlen(out));      /* drop the leading space */
    }
    if (r->log)
        app(out, outlen, " log");
}

void rule_describe_actions(const rule_t *r, char *out, size_t outlen)
{
    /* Build the whole text first, then copy: a truncated result is always a prefix. */
    static _Thread_local char full[DESCRIBE_MAX];
    describe_full(r, full, sizeof full);
    if (outlen)
        snprintf(out, outlen, "%s", full);
}

uint16_t minute_of_week_now(void)
{
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    return (uint16_t)(((tm.tm_wday + 6) % 7) * 1440 + tm.tm_hour * 60 + tm.tm_min);
}

bool facts_parse(const char *text, uint16_t now_mow, facts_buf *fb, char *err, size_t errlen)
{
    char buf[1024];
    char *tok[64];
    int n = 0;
    memset(fb, 0, sizeof *fb);
    conn_facts *f = &fb->f;
    f->family = AF_INET;
    inet_pton(AF_INET, "192.0.2.1", f->client);
    f->proto = P_TLS;
    f->tls_version = 0x0304;
    f->minute_of_week = now_mow;
    f->dst_state = DST_ABSENT;
    if (strlen(text) >= sizeof buf)
        return fail(err, errlen, "facts longer than %zu bytes", sizeof buf - 1);
    str_copy(buf, text);
    for (char *p = strtok(buf, " \t"); p; p = strtok(NULL, " \t")) {
        if (n == 64)
            return fail(err, errlen, "too many words");
        tok[n++] = p;
    }
    bool seen_tls = false;
    for (int i = 0; i < n; i++) {
        const char *k = tok[i];
        if (i + 1 >= n)
            return fail(err, errlen, "'%.64s' needs a value", k);
        const char *v = tok[++i];
        if (!strcmp(k, "host")) {
            if (hostname_normalize((const uint8_t *)v, strlen(v), fb->host) < 0)
                return fail(err, errlen, "host '%.64s' is not a valid hostname", v);
            f->host = fb->host;
        } else if (!strcmp(k, "client")) {
            if (ip_pton(AF_INET, v, f->client) == 1) {
                f->family = AF_INET;
            } else if (ip_pton(AF_INET6, v, f->client) == 1) {
                f->family = AF_INET6;
            } else {
                return fail(err, errlen, "client '%.64s' is not an IP address", v);
            }
        } else if (!strcmp(k, "udp_port")) {
            uint64_t port;
            if (!parse_uint(v, 65535, &port) || !port)
                return fail(err, errlen, "udp_port: expected 1 to 65535");
            f->udp_port = (uint16_t)port;
        } else if (!strcmp(k, "dst")) {
            struct sockaddr_storage ss = { 0 };
            if (ip_pton(AF_INET, v, &((struct sockaddr_in *)&ss)->sin_addr) == 1)
                ss.ss_family = AF_INET;
            else if (ip_pton(AF_INET6, v, &((struct sockaddr_in6 *)&ss)->sin6_addr) == 1)
                ss.ss_family = AF_INET6;
            else
                return fail(err, errlen, "dst '%.64s' is not an IP address", v);
            facts_set_dst(f, &ss);
        } else if (!strcmp(k, "listener")) {
            if (strlen(v) >= sizeof fb->listener)
                return fail(err, errlen, "listener name too long");
            str_copy(fb->listener, v);
            f->listener = fb->listener;
        } else if (!strcmp(k, "proto")) {
            if (!strcmp(v, "tls")) f->proto = P_TLS;
            else if (!strcmp(v, "http")) f->proto = P_HTTP;
            else if (!strcmp(v, "quic")) f->proto = P_QUIC;
            else if (!strcmp(v, "udp")) f->proto = P_UDP;
            else return fail(err, errlen, "proto: expected tls, http, quic or udp");
        } else if (!strcmp(k, "alpn")) {
            size_t o = 0;
            for (const char *p = v; *p;) {
                size_t l = strcspn(p, ",");
                if (l == 0 || l > 255 || o + 1 + l > sizeof fb->alpn)
                    return fail(err, errlen, "alpn: empty or too long protocol name");
                fb->alpn[o++] = (uint8_t)l;
                memcpy(fb->alpn + o, p, l);
                o += l;
                p += l;
                if (*p)
                    p++;
            }
            f->alpn = fb->alpn;
            f->alpn_len = (uint16_t)o;
        } else if (!strcmp(k, "ja4")) {
            if (strlen(v) >= sizeof fb->ja4)
                return fail(err, errlen, "ja4 too long");
            str_copy(fb->ja4, v);
            f->ja4 = fb->ja4;
        } else if (!strcmp(k, "ech")) {
            if (!strcmp(v, "yes")) f->ech = true;
            else if (!strcmp(v, "no")) f->ech = false;
            else return fail(err, errlen, "ech: expected yes or no");
        } else if (!strcmp(k, "connect_mismatch")) {
            if (!strcmp(v, "yes")) f->connect_mismatch = true;
            else if (!strcmp(v, "no")) f->connect_mismatch = false;
            else return fail(err, errlen, "connect_mismatch: expected yes or no");
        } else if (!strcmp(k, "tls")) {
            if (!parse_tls_ver(v, &f->tls_version))
                return fail(err, errlen, "tls: expected 1.0, 1.1, 1.2 or 1.3");
            seen_tls = true;
        } else if (!strcmp(k, "time")) {
            if (i + 1 >= n)
                return fail(err, errlen, "time needs DAY HH:MM");
            int d = day_index(v, strlen(v));
            uint16_t m;
            if (d < 0 || !parse_hhmm(tok[i + 1], strlen(tok[i + 1]), &m, false))
                return fail(err, errlen, "time: expected e.g. 'wed 10:00'");
            f->minute_of_week = (uint16_t)(d * 1440 + m);
            i++;
        } else {
            return fail(err, errlen, "unknown fact '%.64s'", k);
        }
    }
    if (f->proto != P_TLS && f->proto != P_QUIC && !seen_tls)
        f->tls_version = 0;                  /* plain HTTP has no TLS version */
    return true;
}
uint64_t rules_version(const ruleset *rs) { return rs->version; }

/* ---------------------------------------------------------------------------
 * Shared snapshot
 * ------------------------------------------------------------------------- */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static ruleset *g_current;
static atomic_uint_fast64_t g_version;

void rules_release(ruleset *rs)
{
    if (rs && atomic_fetch_sub(&rs->refs, 1) == 1)
        rules_free(rs);
}

void rules_publish(ruleset *rs)
{
    pthread_mutex_lock(&g_lock);
    ruleset *old = g_current;
    rs->version = atomic_load(&g_version) + 1;
    g_current = rs;
    atomic_store(&g_version, rs->version);
    pthread_mutex_unlock(&g_lock);
    rules_release(old);
}

ruleset *rules_retain(ruleset *rs)
{
    if (rs)
        atomic_fetch_add(&rs->refs, 1);
    return rs;
}

const rule_t *rules_get(const ruleset *rs, size_t i)
{
    return &rs->rules[i];
}

ruleset *rules_acquire(void)
{
    pthread_mutex_lock(&g_lock);
    ruleset *rs = g_current;
    if (rs)
        atomic_fetch_add(&rs->refs, 1);
    pthread_mutex_unlock(&g_lock);
    return rs;
}

uint64_t rules_current_version(void) { return atomic_load(&g_version); }

void rules_shutdown(void)
{
    pthread_mutex_lock(&g_lock);
    ruleset *old = g_current;
    g_current = NULL;
    pthread_mutex_unlock(&g_lock);
    rules_release(old);
}

void rules_show(const ruleset *rs, sbuf *b)
{
    /* the rules of one origin come together and in line order: one pass over each text */
    const char *p = NULL;
    uint32_t at = 0;
    int file = -1;
    for (uint32_t i = 0; i < rs->n; i++) {
        const rule_t *r = &rs->rules[i];
        if (r->file != file) {
            file = r->file;
            p = rs->texts[file];
            at = 1;
        }
        while (at < r->line && *p) {
            const char *nl = strchr(p, '\n');
            p = nl ? nl + 1 : p + strlen(p);
            at++;
        }
        size_t len = strcspn(p, "\n");
        if (len && p[len - 1] == '\r')
            len--;
        sbuf_printf(b, "%u %s:%u: ", i + 1, rs->origins[file], r->line);
        /* control bytes as \xHH: the text may come from a network source, and a comment may hold
         * a carriage return or a terminal escape that would show another rule than the one in
         * force (C1 controls in UTF-8, U+0080..U+009F, as well) */
        for (size_t k = 0; k < len; k++) {
            unsigned char ch = (unsigned char)p[k];
            if (ch == 0xc2 && k + 1 < len && (unsigned char)p[k + 1] >= 0x80 && (unsigned char)p[k + 1] <= 0x9f) {
                sbuf_printf(b, "\\x%02x\\x%02x", ch, (unsigned char)p[k + 1]);
                k++;
            } else if ((ch < 0x20 && ch != '\t') || ch == 0x7f) {
                sbuf_printf(b, "\\x%02x", ch);
            } else {
                sbuf_add(b, p + k, 1);
            }
        }
        sbuf_add(b, "\n", 1);
    }
}

void rules_explain(ruleset *rs, facts_buf *fb, bool dns, int default_verdict, sbuf *out)
{
    fb->f.named_only = dns;
    const rule_t *r = rules_match(rs, &fb->f);
    char act[DESCRIBE_MAX];
    if (r) {
        rule_describe_actions(r, act, sizeof act);
        sbuf_printf(out, "rule %u (%s): %s\n", rules_position(rs, r), rules_origin(rs, r), act);
    } else if (dns) {
        sbuf_printf(out, "no rule of dns listener %s matched: forwarded to dns_upstream\n", fb->f.listener);
    } else {
        sbuf_printf(out, "no rule matched: default %s\n", default_verdict == V_DENY ? "deny" : "allow");
    }
}
