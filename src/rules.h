/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Rules: "MATCH... -> ACTION..." lines, first match wins. A ruleset is
 * immutable once built; workers share it through rules_acquire/rules_release.
 */
#ifndef TITER_RULES_H
#define TITER_RULES_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "hostname.h"
#include "hostset.h"
#include "sbuf.h"
#include "util.h"

#define RULE_MAX_LIST    16    /* entries in one comma list (hosts, cidrs, alpn, upstreams, ...) */
#define RULE_NAME_MAX    32
#define RULES_MAX_HOSTLISTS 64  /* named host lists in one rule set */
#define CFG_ORIGIN_MAX   (256 + 16)  /* "path:line" */

enum host_kind { HOST_EXACT, HOST_SUB, HOST_DOMAIN, HOST_ANY };   /* a.b | *.a.b | .a.b | * */
enum verdict { V_ALLOW, V_DENY };
/* default ('deny' alone): plain HTTP gets the 403 page, TLS an access_denied alert, the rest a close */
enum deny_mode { DENY_DEFAULT, DENY_CLOSE, DENY_RESET, DENY_ALERT };
enum lb_policy { LB_RR, LB_WEIGHTED, LB_HASH, LB_LEASTCONN };
enum rl_scope { RL_CONN, RL_CLIENT, RL_RULE };
enum via_kind { VIA_NONE, VIA_SOCKS5, VIA_HTTP };
enum proto_mask { P_TLS = 1, P_HTTP = 2, P_QUIC = 4, P_UDP = 8 };   /* udp: SOCKS5 UDP ASSOCIATE */

typedef struct {
    char    *pattern;           /* normalized, without "*." or leading "." */
    uint8_t  kind;              /* enum host_kind */
} host_pat;

typedef struct {
    uint8_t  days;              /* bit 0 = Monday ... bit 6 = Sunday */
    uint16_t start, end;        /* minutes after midnight; end < start wraps past midnight */
} sched_t;

typedef struct {
    char     host[TITER_HOST_MAX + 1];
    uint16_t port;
    uint16_t weight;
    bool     is_ip;                 /* host is an IP literal; addr holds it with the port */
    struct sockaddr_storage addr;
} upstream_t;

/* The only state of a rule that changes while it is in use: shared by all workers, allocated
 * by rules_finish for rules with an upstream list or a 'ratelimit ... per rule'. */
typedef struct {
    atomic_uint_fast32_t lb_seq;    /* connections balanced so far (rr, weighted, tie breaks) */
    atomic_uint_fast64_t rl_tat[2]; /* 'per rule' rate limit, by direction: see ratelimit.h */
    uint8_t *wsched;                /* lb weighted: upstream index per slot, smooth order */
    uint32_t wlen;                  /* slots: sum of the weights divided by their gcd */
} rule_rt;

/* A rule holds only what it uses: lists are arrays of exactly their length, allocated by the
 * parser and freed by rule_clear (so a rule set of many rules stays small; see test_rules). */
typedef struct rule {
    /* --- match --- */
    host_pat *hosts;            /* n_hosts entries */
    char   (*hostlists)[RULE_NAME_MAX];   /* 'hostlist' names ... */
    const hostset **hostlist_sets;        /* ... and the lists, found by rules_finish */
    cidr_t  *cidrs;             /* n_cidrs entries */
    cidr_t  *dsts;              /* 'dst': n_dsts networks of the destination address */
    char   (*listeners)[RULE_NAME_MAX];   /* n_listeners names */
    char   (*alpn)[64];         /* n_alpn names */
    char    *ja4;               /* fnmatch pattern or NULL */
    /* --- action --- */
    struct sockaddr_storage *bind;     /* when has_bind */
    upstream_t *upstreams;      /* n_upstreams entries */
    char    *via;               /* "socks5://h:p" or "http://h:p", validated */
    upstream_t *via_proxy;      /* with via: the proxy's address (is_ip false: a host name) */
    struct hdr_policy *hdr;     /* 'header' and 'response': plain HTTP heads rewritten; NULL = none */
    rule_rt *rt;                /* NULL unless needed (see rule_rt) */
    uint64_t ratelimit;         /* bytes/s, 0 = none */
    uint32_t line;              /* source line, for logs and errors */
    uint32_t mark;
    char     dev[16];
    uint16_t file;              /* index into the ruleset's origin names */
    uint16_t tls_min, tls_max;  /* 0 = no bound; else 0x0301..0x0304 */
    sched_t  sched;
    /* the small fields together: no padding between them (test_rules keeps a rule small) */
    uint8_t  n_hosts, n_dsts, n_hostlists, n_cidrs, n_listeners, n_alpn, n_upstreams;
    bool     nohost;            /* matches only when no usable hostname was sent */
    uint16_t udp_port;          /* original destination on a quic listener, zero for any */
    uint8_t  protos;            /* enum proto_mask bits, 0 = any */
    int8_t   ech;               /* -1 any, 0 absent, 1 present */
    int8_t   cmismatch;         /* connect_mismatch: -1 any, 0 no, 1 yes */
    bool     has_sched;
    uint8_t  verdict;           /* enum verdict */
    uint8_t  deny_mode;
    bool     has_bind;
    bool     bind_classifier;   /* 'bind classifier': the source address comes from the classifier */
    bool     has_mark;
    uint8_t  lb;
    uint8_t  via_kind;          /* enum via_kind */
    uint8_t  proxy_protocol;    /* 0, 1, 2 */
    uint8_t  rl_scope;
    bool     log;
} rule_t;

/* What is known of a connection's destination address (the 'dst' condition). */
enum dst_state {
    DST_UNKNOWN,                /* a name not looked up yet: a 'dst' rule needs the lookup first */
    DST_KNOWN,                  /* dst_family and dst hold it */
    DST_ABSENT                    /* there is none (a reverse or dns listener, a failed lookup) */
};

/* Facts about one connection, as seen before deciding. */
typedef struct {
    const char *host;           /* normalized hostname or NULL */
    int         family;         /* AF_INET / AF_INET6 */
    uint8_t     client[16];
    const char *listener;
    uint8_t     proto;          /* one enum proto_mask bit */
    const uint8_t *alpn;        /* ALPN list in wire form (<len><bytes>...) or NULL */
    uint16_t    alpn_len;
    const char *ja4;            /* or NULL */
    bool        ech;
    bool        connect_mismatch;   /* the name (TLS SNI or HTTP Host) differs from the CONNECT host name, or the
                                     * destination address is not among the name's addresses (cm_unknown) */
    uint16_t    tls_version;    /* best offered version, 0 for non-TLS */
    uint16_t    minute_of_week; /* (weekday Mon=0) * 1440 + minute, local time */
    bool        named_only;     /* a dns query: only rules with a 'listener' condition can match */
    uint8_t     dst_state;      /* enum dst_state; 0 = unknown */
    uint16_t    udp_port;       /* zero outside redirected datagrams */
    int         dst_family;     /* AF_INET / AF_INET6, with DST_KNOWN */
    uint8_t     dst[16];        /* AF_INET: the first 4 bytes */
    bool        cm_unknown;     /* the destination is an address and connect_mismatch needs a lookup of host
                                 * first (rules_match_dst; never with early or DST_UNKNOWN) */
    bool        early;          /* a CONNECT before its answer (rules_match_early): the tunnel's first bytes
                                 * are not read yet, host is the name asked for (NULL: an address) */
} conn_facts;

typedef struct ruleset ruleset;

#ifndef RULES_MAX
#define RULES_MAX (1u << 24)   /* rules in one ruleset; tests build with a small value */
#endif

/* Incremental building: rules_new, any number of rules_add_list and rules_add_text, then
 * rules_finish (finds each rule's host lists, builds the host index). On error the ruleset
 * must be freed with rules_free. */
ruleset *rules_new(void);
/* A named host list for 'hostlist NAME'; the rule set owns it from now on (also on failure). */
bool rules_add_list(ruleset *rs, const char *name, hostset *set, char *err, size_t errlen);
size_t rules_list_count(const ruleset *rs);
size_t rules_list_names(const ruleset *rs);          /* names in all lists together */
bool rules_add_text(ruleset *rs, const char *text, const char *origin, char *err, size_t errlen);
bool rules_finish(ruleset *rs, char *err, size_t errlen);

/* Parse rule text (a whole file). On error returns NULL and writes "file:line: message" into err. */
ruleset *rules_parse(const char *text, const char *origin, char *err, size_t errlen);

/* Parse one rule line into r (no index). Returns false with a message in err. r is
 * overwritten: it must be empty or cleared. */
bool rule_parse_line(const char *line, rule_t *r, char *err, size_t errlen);

/* Free what a parsed rule holds and zero it. */
void rule_clear(rule_t *r);

/* First matching rule, or NULL if none. A destination that is not known (DST_UNKNOWN) counts as
 * none: rules with 'dst' do not match. */
const rule_t *rules_match(const ruleset *rs, const conn_facts *f);

/* The same, but with DST_UNKNOWN the first rule whose other conditions hold and that has a 'dst'
 * condition stops the matching: NULL is returned and *need_dst set, so that the caller looks the
 * name up and matches again with the address. Rules before it do not match whatever the address.
 * With cm_unknown a rule with connect_mismatch whose other conditions hold stops it the same way: the
 * caller looks host up, sets connect_mismatch and matches again. */
const rule_t *rules_match_dst(const ruleset *rs, const conn_facts *f, bool *need_dst);

/* The decision of a proxy's CONNECT before it is answered (f->early; f->host: the name asked for, NULL for
 * an address): as rules_match_dst, but conditions on what only the tunnel's first bytes tell (proto, alpn, ja4,
 * ech, tls_min/tls_max, connect_mismatch; without a host also host, hostlist and nohost) are not known. A rule
 * that would match or not by them is passed over when it denies (the hello may make it deny: the rule found
 * after it is then no final allow, which the hello's own decision confirms), and stops the matching when it
 * allows: NULL with *need_hello set. A deny found (a rule's, or the default verdict's with NULL) is final; an
 * allow is confirmed by the decision on the tunnel's first bytes. */
const rule_t *rules_match_early(const ruleset *rs, const conn_facts *f, bool *need_dst, bool *need_hello);

/* Can only a connection titer relays follow the rule? True for an allow that chooses the way to the server or its
 * socket (upstream, via, bind, mark, dev), sends a PROXY header, limits the rate or rewrites heads. */
bool rule_needs_relay(const rule_t *r);
/* The first such rule that may match a connection of which only the SYN is known (f->early, f->host NULL, the
 * destination known), whatever its first bytes will say; protos: the kinds of connection it can turn out to be (enum
 * proto_mask bits). NULL: none can, by this rule set and at this time. */
const rule_t *rules_may_relay(const ruleset *rs, const conn_facts *f, uint8_t protos);

/* Does the ruleset have a rule with a 'dst' condition? */
bool rules_have_dst(const ruleset *rs);
/* Does the ruleset have a rule with a connect_mismatch condition? */
bool rules_have_cmismatch(const ruleset *rs);

/* Fills the facts' destination from ss (IPv4-mapped IPv6 as IPv4); NULL or no family: DST_ABSENT. */
void facts_set_dst(conn_facts *f, const struct sockaddr_storage *ss);

size_t rules_count(const ruleset *rs);
uint64_t rules_version(const ruleset *rs);
void rules_free(ruleset *rs);

/* Shared current ruleset. rules_publish takes ownership and assigns the next version. */
void rules_publish(ruleset *rs);
ruleset *rules_acquire(void);           /* never NULL after the first publish; caller must release */
void rules_release(ruleset *rs);
ruleset *rules_retain(ruleset *rs);    /* another reference; NULL stays NULL */
const rule_t *rules_get(const ruleset *rs, size_t i);   /* i < rules_count() */
uint64_t rules_current_version(void);   /* cheap check whether to re-acquire */
void rules_shutdown(void);              /* drops the current ruleset (tests, exit) */

/* Where a rule came from: "file:line", and its 1-based position in the ruleset. */
const char *rules_origin(const ruleset *rs, const rule_t *r);

/* Every rule as written, in order: "N ORIGIN:LINE: TEXT" per line (titerctl rules show). */
void rules_show(const ruleset *rs, sbuf *b);
uint32_t rules_position(const ruleset *rs, const rule_t *r);

/* The rule's actions in canonical rule syntax, e.g. "upstream a:1,b:2 lb hash". */
void rule_describe_actions(const rule_t *r, char *out, size_t outlen);

/* Connection facts written like rule conditions, for `titer --match`:
 * host NAME, client IP, dst IP, listener NAME, proto tls|http|quic|udp, alpn P1,P2, ja4 FP,
 * ech yes|no, tls 1.0..1.3, time DAY HH:MM. Absent facts: no hostname, client
 * 192.0.2.1, no destination address, no listener, proto tls, no ALPN/JA4, ech no, tls 1.3,
 * time = now_mow. */
typedef struct {
    conn_facts f;
    char       host[TITER_HOST_MAX + 1];
    char       listener[RULE_NAME_MAX];
    uint8_t    alpn[512];
    char       ja4[65];
} facts_buf;
bool facts_parse(const char *text, uint16_t now_mow, facts_buf *fb, char *err, size_t errlen);

/* What decides a connection with these facts (titer --match): "rule N (ORIGIN): ACTIONS", or why none does.
 * dns: the listener named is a dns listener (only its own rules); default_verdict: titer.conf default. */
void rules_explain(ruleset *rs, facts_buf *fb, bool dns, int default_verdict, sbuf *out);

/* Current local time as minute of the week, Monday 00:00 = 0. */
uint16_t minute_of_week_now(void);

/* Matching helpers, exposed for tests. */
bool sched_match(const sched_t *s, uint16_t minute_of_week);
bool rule_parse_sched(const char *days, const char *window, sched_t *s);

#endif
