/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Rule language: every documented condition and action, every documented error,
 * first-match order, and a differential test of the host index against a
 * linear-scan reference matcher written here from the documented semantics.
 */
#include <arpa/inet.h>
#include <pthread.h>
#include <stdatomic.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdlib.h>
#include <time.h>
/* FreeBSD: mark is the routing table (FIB) of a connection, checked against net.fibs when the rules are read (2 on
 * the test hosts), and dev is not combined with mark there; OpenBSD: mark and dev both choose the routing table as
 * well, and a rule takes one of them */
#if defined(__FreeBSD__) || defined(__OpenBSD__)
#define A_ACT "bind 203.0.113.7 dev wg0 log"
#define A_HAS_MARK false
#define A_MARK 0u
#define MARK_SMALL "mark 0x1"
#define MARK_UDP "mark 1"
#else
#define A_ACT "bind 203.0.113.7 dev wg0 mark 0x10 log"
#define A_HAS_MARK true
#define A_MARK 16u
#define MARK_SMALL "mark 0x2"
#define MARK_UDP "mark 7"
#endif
#include "t.h"
#include "rules.h"
#include "util.h"

static char err[512];

/* every search of a name in a list of the rules under test (linked with --wrap=hostset_match) */
static unsigned g_searches;
bool __real_hostset_match(const hostset *s, const char *host);
bool __wrap_hostset_match(const hostset *s, const char *host);
bool __wrap_hostset_match(const hostset *s, const char *host)
{
    g_searches++;
    return __real_hostset_match(s, host);
}

/* Parse rules that must be valid: a parse failure is a failed check (never silently
 * skipped by an "if (rs)" in the caller). */
static ruleset *R(const char *text)
{
    ruleset *rs = rules_parse(text, "t", err, sizeof err);
    t_total++;
    if (!rs) {
        t_fail++;
        fprintf(stderr, "  unexpected parse error: %s\n", err);
    }
    return rs;
}

/* expect a parse error whose message contains want */
static void BAD(const char *text, const char *want)
{
    ruleset *rs = rules_parse(text, "t", err, sizeof err);
    t_total++;
    if (rs || !strstr(err, want)) {
        t_fail++;
        fprintf(stderr, "  rule '%s': got %s '%s', want error containing '%s'\n",
                text, rs ? "success" : "error", rs ? "" : err, want);
    }
    rules_free(rs);
}

static conn_facts F(const char *host)
{
    conn_facts f = { .host = host, .family = AF_INET, .proto = P_TLS, .tls_version = 0x0304 };
    inet_pton(AF_INET, "192.0.2.10", f.client);
    return f;
}

static int line_of(const ruleset *rs, const conn_facts *f)
{
    const rule_t *r = rules_match(rs, f);
    return r ? (int)r->line : 0;
}

static void errors(void)
{
    /* proves: F-RULE-ERRORS */
    BAD("host a.com", "missing '->'");
    BAD("host a.com -> allow -> deny", "more than one '->'");
    BAD("-> allow", "no match conditions");
    BAD("host a.com ->", "no action");
    BAD("host -> allow", "needs a value");
    BAD("hots a.com -> allow", "unknown match condition 'hots'");
    BAD("host a.com -> alow", "unknown action 'alow'");
    BAD("host a.com host b.com -> allow", "given twice");
    BAD("host a..com -> allow", "not a valid hostname");
    BAD("host a.*.com -> allow", "only allowed as");
    BAD("host **.a.com -> allow", "only allowed as");
    BAD("host a.com, -> allow", "empty item");
    BAD("host a,,b -> allow", "empty item");
    BAD("host a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q -> allow", "more than 16");
    BAD("client 10.0.0.1/8 -> allow", "host bits");
    BAD("client 300.0.0.0/8 -> allow", "not an address");
    BAD("proto smtp -> allow", "expected tls, http, quic or udp");
    BAD("proto udp -> upstream 10.0.0.1:53", "do not apply to proto udp");
    BAD("proto udp -> via socks5://10.0.0.1:1080", "do not apply to proto udp");
    BAD("proto udp -> ratelimit 1mbit", "do not apply to proto udp");
    BAD("proto udp -> bind classifier", "do not apply to proto udp");
    BAD("ech maybe -> allow", "expected yes or no");
    BAD("tls_min 1.4 -> allow", "expected 1.0");
    BAD("tls_min 1.3 tls_max 1.2 -> allow", "above tls_max");
    BAD("ja4 T13* -> allow", "only a-z");
    BAD("time mon-fri -> allow", "time needs");
    BAD("time mon-fry 09:00-18:00 -> allow", "expected e.g.");
    BAD("time mon 09:00-09:00 -> allow", "expected e.g.");
    BAD("time mon 25:00-26:00 -> allow", "expected e.g.");
    BAD("time mon 24:00-01:00 -> allow", "expected e.g.");
    BAD("time mon 9:00-18:00 -> allow", "expected e.g.");
    BAD("nohost host a.com -> allow", "exclude each other");
    BAD("* -> allow deny", "given twice");
    BAD("* -> deny bind 10.0.0.1", "cannot be combined");
    BAD("* -> deny upstream a:1", "cannot be combined");
    BAD("* -> bind example.com", "not an IP address");
    BAD("* -> dev this-name-is-too-long", "not a valid interface name");
    BAD("* -> mark 0x100000000", "up to 0xffffffff");
    BAD("* -> upstream a", "expected HOST:PORT");
    BAD("* -> upstream a:0", "expected HOST:PORT");
    BAD("* -> upstream a:65536", "expected HOST:PORT");
    BAD("* -> upstream ::1:443", "expected HOST:PORT");
    BAD("* -> upstream a:1@0 lb weighted", "expected HOST:PORT");
    BAD("* -> upstream a:1@1001,b:2 lb weighted", "expected HOST:PORT");
    BAD("* -> upstream a:1@2,b:2", "need 'lb weighted'");
    BAD("* -> upstream a:1 lb rr", "at least two");
    BAD("* -> upstream a:1,b:1 lb random", "expected rr");
    BAD("* -> via socks4://a:1", "expected socks5://");
    BAD("* -> via socks5://user@a:1", "expected socks5://");
    BAD("* -> via http://a:1/path", "expected socks5://");
    BAD("* -> proxy_protocol v3", "expected v1 or v2");
    BAD("* -> ratelimit fast", "expected e.g.");
    BAD("* -> ratelimit 1mbit per user", "expected conn");
    BAD("* -> ratelimit 1mbit per", "expected conn");
    BAD("* -> allow\x01", "non-printable");
    BAD("host caf\xc3\xa9.com -> allow", "non-printable or non-ASCII");
    BAD("ok.com -> allow", "unknown match condition 'ok.com'");
    /* the error names the origin and the line */
    ruleset *rs = rules_parse("* -> allow\n\n# c\nbad -> allow\n", "rules.conf", err, sizeof err);
    CHECK(rs == NULL);
    CHECK_STR(err, "rules.conf:4: unknown match condition 'bad'");
    char longline[5000];
    memset(longline, 'a', sizeof longline - 1);
    longline[sizeof longline - 1] = '\0';
    BAD(longline, "longer than");
}

static void host_patterns(void)
{
    /* proves: F-RULE-HOST F-RULE-ORDER */
    ruleset *rs = R(
        "host example.com -> allow\n"         /* line 1: exact */
        "host *.example.com -> deny\n"        /* line 2: subdomains only */
        "host .example.org -> allow\n"        /* line 3: domain and subdomains */
        "host * -> deny reset\n");            /* line 4: any hostname */
    CHECK(rs != NULL);
    if (!rs) return;
    conn_facts f;
    f = F("example.com");        CHECK_EQ(line_of(rs, &f), 1);
    f = F("www.example.com");    CHECK_EQ(line_of(rs, &f), 2);
    f = F("a.b.example.com");    CHECK_EQ(line_of(rs, &f), 2);
    f = F("example.org");        CHECK_EQ(line_of(rs, &f), 3);
    f = F("x.y.example.org");    CHECK_EQ(line_of(rs, &f), 3);
    f = F("notexample.com");     CHECK_EQ(line_of(rs, &f), 4);   /* suffix match is per label */
    f = F("example.com.evil");   CHECK_EQ(line_of(rs, &f), 4);
    f = F("com");                CHECK_EQ(line_of(rs, &f), 4);
    f = F(NULL);                 CHECK_EQ(line_of(rs, &f), 0);   /* "host *" needs a hostname */
    const rule_t *r = rules_match(rs, &(conn_facts){ .host = "z", .family = AF_INET });
    CHECK(r && r->verdict == V_DENY && r->deny_mode == DENY_RESET);
    rules_free(rs);

    /* patterns normalized like client names */
    rs = R("host WWW.Example.COM. -> allow\n");
    f = F("www.example.com"); CHECK_EQ(line_of(rs, &f), 1);
    rules_free(rs);

    /* first match wins even when a later rule is more specific */
    rs = R("host .example.com -> deny\nhost www.example.com -> allow\n");
    f = F("www.example.com"); CHECK_EQ(line_of(rs, &f), 1);
    rules_free(rs);
    /* a rule without host condition before a host rule wins */
    rs = R("client 192.0.2.0/24 -> deny\nhost a.com -> allow\n* -> allow\n");
    f = F("a.com"); CHECK_EQ(line_of(rs, &f), 1);
    inet_pton(AF_INET, "198.51.100.1", f.client); CHECK_EQ(line_of(rs, &f), 2);
    f.host = "b.com"; CHECK_EQ(line_of(rs, &f), 3);
    rules_free(rs);
    /* same pattern in several rules, and in one rule twice */
    rs = R("host a.com,a.com client 10.0.0.0/8 -> deny\nhost a.com -> allow\n");
    f = F("a.com"); CHECK_EQ(line_of(rs, &f), 2);
    rules_free(rs);
    /* empty rule set and comment-only text */
    rs = R("# nothing\n\n   \n\t# indented comment\n");
    CHECK(rs && rules_count(rs) == 0);
    f = F("a.com"); CHECK_EQ(line_of(rs, &f), 0);
    rules_free(rs);
    /* trailing comment, CRLF line ends, no final newline */
    rs = R("host a.com -> allow # comment\r\nhost b.com -> deny");
    CHECK(rs && rules_count(rs) == 2);
    f = F("b.com"); CHECK_EQ(line_of(rs, &f), 2);
    rules_free(rs);
}

static void conditions(void)
{
    /* proves: F-RULE-CLIENT F-RULE-LISTENER F-RULE-PROTO F-RULE-ALPN F-RULE-JA4 F-RULE-ECH F-RULE-TLSVER F-RULE-NOHOST */
    ruleset *rs = R(
        "client 10.0.0.0/8,2001:db8::/32 -> deny\n"           /* 1 */
        "listener lan,guest proto http -> deny\n"            /* 2 */
        "alpn h2,acme-tls/1 -> deny close\n"                 /* 3 */
        "ja4 t13d15*_8daaf6152771_* -> deny\n"               /* 4 */
        "ech yes tls_min 1.3 -> deny\n"                      /* 5 */
        "tls_max 1.1 -> deny\n"                              /* 6 */
        "nohost proto tls -> deny\n"                         /* 7 */
        "* -> allow\n");                                     /* 8 */
    CHECK(rs != NULL);
    if (!rs) return;
    conn_facts f = F("a.com");
    CHECK_EQ(line_of(rs, &f), 8);
    inet_pton(AF_INET, "10.255.0.1", f.client);      CHECK_EQ(line_of(rs, &f), 1);
    inet_pton(AF_INET, "11.0.0.1", f.client);        CHECK_EQ(line_of(rs, &f), 8);
    f.family = AF_INET6; inet_pton(AF_INET6, "2001:db8:1::5", f.client); CHECK_EQ(line_of(rs, &f), 1);
    inet_pton(AF_INET6, "::ffff:10.1.1.1", f.client); CHECK_EQ(line_of(rs, &f), 1);
    inet_pton(AF_INET6, "2001:db9::5", f.client);    CHECK_EQ(line_of(rs, &f), 8);

    f = F("a.com"); f.listener = "lan"; CHECK_EQ(line_of(rs, &f), 8);   /* proto tls */
    f.proto = P_HTTP;                    CHECK_EQ(line_of(rs, &f), 2);
    f.listener = "guest";                CHECK_EQ(line_of(rs, &f), 2);
    f.listener = "wan";                  CHECK_EQ(line_of(rs, &f), 8);
    f.listener = NULL;                   CHECK_EQ(line_of(rs, &f), 8);

    static const uint8_t alpn1[] = { 8, 'h','t','t','p','/','1','.','1', 2, 'h','2' };
    static const uint8_t alpn2[] = { 2, 'h','3', 3, 'h','2','c' };
    static const uint8_t alpn3[] = { 10, 'a','c','m','e','-','t','l','s','/','1' };
    static const uint8_t bad[]   = { 9, 'h','2' };                    /* truncated entry */
    f = F("a.com"); f.alpn = alpn1; f.alpn_len = sizeof alpn1; CHECK_EQ(line_of(rs, &f), 3);
    f.alpn = alpn2; f.alpn_len = sizeof alpn2; CHECK_EQ(line_of(rs, &f), 8);  /* h2c is not h2 */
    f.alpn = alpn3; f.alpn_len = sizeof alpn3; CHECK_EQ(line_of(rs, &f), 3);
    f.alpn = bad; f.alpn_len = sizeof bad;     CHECK_EQ(line_of(rs, &f), 8);
    f.alpn = alpn1; f.alpn_len = 9;            CHECK_EQ(line_of(rs, &f), 8);  /* only the first entry */

    f = F("a.com"); f.ja4 = "t13d1517h2_8daaf6152771_cb7bf5808d99"; CHECK_EQ(line_of(rs, &f), 4);
    f.ja4 = "t13d1617h2_8daaf6152771_cb7bf5808d99";                  CHECK_EQ(line_of(rs, &f), 8);
    f.ja4 = NULL;                                                    CHECK_EQ(line_of(rs, &f), 8);

    f = F("a.com"); f.ech = true;              CHECK_EQ(line_of(rs, &f), 5);
    f.tls_version = 0x0303;                    CHECK_EQ(line_of(rs, &f), 8);
    f.tls_version = 0;                         CHECK_EQ(line_of(rs, &f), 8);  /* not TLS: version rules skip */
    f = F("a.com"); f.tls_version = 0x0302;    CHECK_EQ(line_of(rs, &f), 6);
    f.tls_version = 0x0301;                    CHECK_EQ(line_of(rs, &f), 6);
    f.tls_version = 0x0303;                    CHECK_EQ(line_of(rs, &f), 8);

    f = F(NULL);                               CHECK_EQ(line_of(rs, &f), 7);
    f.proto = P_HTTP;                          CHECK_EQ(line_of(rs, &f), 8);
    f = F("a.com");                            CHECK_EQ(line_of(rs, &f), 8);
    rules_free(rs);

    rs = R("ech no -> deny\n* -> allow\n");
    f = F("a"); CHECK_EQ(line_of(rs, &f), 1);
    f.ech = true; CHECK_EQ(line_of(rs, &f), 2);
    rules_free(rs);
}

static void set_dst(conn_facts *f, const char *ip)
{
    struct sockaddr_storage ss = { 0 };
    if (inet_pton(AF_INET, ip, &((struct sockaddr_in *)&ss)->sin_addr) == 1)
        ss.ss_family = AF_INET;
    else if (inet_pton(AF_INET6, ip, &((struct sockaddr_in6 *)&ss)->sin6_addr) == 1)
        ss.ss_family = AF_INET6;
    facts_set_dst(f, &ss);
}

/* 'dst': the destination address, known, unknown (a name not looked up yet) or none */
static void dst_condition(void)
{
    /* proves: F-RULE-DST */
    ruleset *rs = R("host a.com -> allow\n"                                   /* 1 */
                    "dst 127.0.0.0/8,::1/128,169.254.0.0/16 -> deny\n"        /* 2 */
                    "host b.com dst 10.0.0.0/8 -> allow\n"                    /* 3 */
                    "host b.com -> deny\n"                                    /* 4 */
                    "* -> allow\n");                                          /* 5 */
    CHECK(rs != NULL);
    if (!rs) return;
    CHECK(rules_have_dst(rs));
    conn_facts f = F("x.com");
    bool need = true;
    /* a rule before the first 'dst' rule decides without the address: no lookup */
    f = F("a.com"); f.dst_state = DST_UNKNOWN;
    CHECK_EQ(line_of(rs, &f), 1);
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 0) && !need);
    /* reaching a 'dst' rule without the address: the caller is told to look it up */
    f = F("x.com"); f.dst_state = DST_UNKNOWN;
    CHECK(rules_match_dst(rs, &f, &need) == NULL && need);
    CHECK_EQ(line_of(rs, &f), 5);                       /* rules_match: unknown counts as none */
    /* with the address */
    set_dst(&f, "127.0.0.1");              CHECK_EQ(line_of(rs, &f), 2);
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 1) && !need);
    set_dst(&f, "127.255.1.2");            CHECK_EQ(line_of(rs, &f), 2);
    set_dst(&f, "::1");                    CHECK_EQ(line_of(rs, &f), 2);
    set_dst(&f, "::ffff:127.0.0.1");       CHECK_EQ(line_of(rs, &f), 2);   /* IPv4-mapped as IPv4 */
    set_dst(&f, "169.254.169.254");        CHECK_EQ(line_of(rs, &f), 2);
    set_dst(&f, "128.0.0.1");              CHECK_EQ(line_of(rs, &f), 5);
    set_dst(&f, "::2");                    CHECK_EQ(line_of(rs, &f), 5);
    f.dst_state = DST_ABSENT;                CHECK_EQ(line_of(rs, &f), 5);   /* none: 'dst' rules do not match */
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 4) && !need);
    /* 'dst' with other conditions: the address is needed only when they hold */
    f = F("b.com"); set_dst(&f, "10.1.2.3"); CHECK_EQ(line_of(rs, &f), 3);
    set_dst(&f, "11.1.2.3");               CHECK_EQ(line_of(rs, &f), 4);
    f.dst_state = DST_ABSENT;                CHECK_EQ(line_of(rs, &f), 4);
    f = F("c.com"); set_dst(&f, "10.1.2.3"); CHECK_EQ(line_of(rs, &f), 5);
    /* the client address is not the destination */
    f = F("x.com"); inet_pton(AF_INET, "127.0.0.1", f.client); set_dst(&f, "8.8.8.8");
    CHECK_EQ(line_of(rs, &f), 5);
    rules_free(rs);

    rs = R("host a.com -> deny\n* -> allow\n");
    CHECK(rs && !rules_have_dst(rs));
    if (rs) {
        f = F("b.com"); f.dst_state = DST_UNKNOWN;
        CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 1) && !need);
    }
    rules_free(rs);

    rs = R("listener lanquic proto udp udp_port 443 -> deny\n* -> allow\n");
    CHECK(rs != NULL);
    if (rs) {
        f = F("x.com");
        f.listener = "lanquic";
        f.proto = P_UDP;
        CHECK_EQ(line_of(rs, &f), 2);
        f.udp_port = 443;
        CHECK_EQ(line_of(rs, &f), 1);
        f.proto = P_QUIC;
        CHECK_EQ(line_of(rs, &f), 2);
        f.proto = P_UDP;
        f.udp_port = 32100;
        CHECK_EQ(line_of(rs, &f), 2);
        rules_free(rs);
    }
    BAD("proto udp udp_port 0 -> deny", "udp_port");
    BAD("proto udp udp_port 65536 -> deny", "udp_port");
    BAD("proto tcp udp_port 443 -> deny", "proto");
    BAD("udp_port 443 -> deny", "proto udp");
    /* the free build took these, so that a QUIC flow was matched as well or the rule matched nothing */
    BAD("proto quic udp_port 443 -> deny", "proto udp");
    BAD("proto udp,quic udp_port 443 -> deny", "proto udp");
    BAD("proto tls udp_port 443 -> deny", "proto udp");
    BAD("proto http udp_port 443 -> deny", "proto udp");
    BAD("dst -> deny", "needs");
    BAD("dst 10.0.0.1/8 -> deny", "dst '10.0.0.1/8' is not an address or network");
    BAD("dst example.com -> deny", "is not an address or network");
    BAD("dst 10.0.0.0/8 dst 11.0.0.0/8 -> deny", "dst");

    facts_buf fb;
    CHECK(facts_parse("host a.com", 0, &fb, err, sizeof err) && fb.f.dst_state == DST_ABSENT);
    CHECK(facts_parse("dst 10.1.2.3", 0, &fb, err, sizeof err) && fb.f.dst_state == DST_KNOWN &&
          fb.f.dst_family == AF_INET && fb.f.dst[0] == 10 && fb.f.dst[3] == 3);
    CHECK(facts_parse("dst 2001:db8::1", 0, &fb, err, sizeof err) && fb.f.dst_family == AF_INET6);
    CHECK(!facts_parse("dst a.com", 0, &fb, err, sizeof err) && strstr(err, "dst 'a.com' is not an IP address"));
}

static void schedules(void)
{
    /* proves: F-RULE-TIME */
    sched_t s;
#define MOW(day, h, m) ((uint16_t)((day) * 1440 + (h) * 60 + (m)))
    CHECK(rule_parse_sched("mon-fri", "09:00-18:00", &s));
    CHECK(sched_match(&s, MOW(0, 9, 0)));
    CHECK(sched_match(&s, MOW(4, 17, 59)));
    CHECK(!sched_match(&s, MOW(4, 18, 0)));
    CHECK(!sched_match(&s, MOW(0, 8, 59)));
    CHECK(!sched_match(&s, MOW(5, 12, 0)));
    CHECK(!sched_match(&s, MOW(6, 12, 0)));
    CHECK(rule_parse_sched("fri", "22:00-06:00", &s));          /* wraps midnight */
    CHECK(sched_match(&s, MOW(4, 22, 0)));
    CHECK(sched_match(&s, MOW(4, 23, 59)));
    CHECK(sched_match(&s, MOW(5, 0, 0)));                       /* Saturday morning belongs to Friday */
    CHECK(sched_match(&s, MOW(5, 5, 59)));
    CHECK(!sched_match(&s, MOW(5, 6, 0)));
    CHECK(!sched_match(&s, MOW(4, 5, 0)));                      /* Friday morning: Thursday not listed */
    CHECK(!sched_match(&s, MOW(5, 22, 0)));
    CHECK(rule_parse_sched("sun", "23:00-01:00", &s));          /* Sunday night wraps to Monday */
    CHECK(sched_match(&s, MOW(0, 0, 30)));
    CHECK(!sched_match(&s, MOW(1, 0, 30)));
    CHECK(rule_parse_sched("sat-mon", "00:00-24:00", &s));      /* day range wraps the week */
    CHECK(sched_match(&s, MOW(5, 0, 0)) && sched_match(&s, MOW(6, 23, 59)) && sched_match(&s, MOW(0, 12, 0)));
    CHECK(!sched_match(&s, MOW(1, 12, 0)));
    CHECK(rule_parse_sched("*", "12:00-12:01", &s));
    for (int d = 0; d < 7; d++)
        CHECK(sched_match(&s, MOW(d, 12, 0)) && !sched_match(&s, MOW(d, 12, 1)));
    CHECK(rule_parse_sched("tue,thu", "00:00-00:01", &s));
    CHECK(sched_match(&s, MOW(1, 0, 0)) && sched_match(&s, MOW(3, 0, 0)) && !sched_match(&s, MOW(2, 0, 0)));
    CHECK(!sched_match(&s, 7 * 1440));                           /* out of range input */
    CHECK(!rule_parse_sched("mon,", "00:00-01:00", &s));
    CHECK(!rule_parse_sched("monday", "00:00-01:00", &s));
    CHECK(!rule_parse_sched("mon", "00:00-24:01", &s));
    CHECK(!rule_parse_sched("mon", "00:60-01:00", &s));
    CHECK(!rule_parse_sched("mon", "0000-0100", &s));
    CHECK(!rule_parse_sched("mon", "00:00-01:00x", &s));
    ruleset *rs = R("host a.com time mon-fri 09:00-18:00 -> deny\n* -> allow\n");
    conn_facts f = F("a.com");
    f.minute_of_week = MOW(2, 10, 0); CHECK_EQ(line_of(rs, &f), 1);
    f.minute_of_week = MOW(2, 20, 0); CHECK_EQ(line_of(rs, &f), 2);
    f.minute_of_week = MOW(6, 10, 0); CHECK_EQ(line_of(rs, &f), 2);
    rules_free(rs);
#undef MOW
}

static void actions(void)
{
    /* proves: F-RULE-ACTIONS */
    ruleset *rs = R(
        "host a.com -> " A_ACT "\n"
        "host b.com -> upstream 10.0.0.5:443@3,[2001:db8::1]:8443@1,backend.local:443 lb weighted proxy_protocol v2\n"
        "host c.com -> via socks5://127.0.0.1:1080 ratelimit 10mbit per client\n"
        "host d.com -> via http://proxy.corp:3910 ratelimit 64KB\n"
        "host e.com -> deny alert\n"
        "host f.com -> deny log\n"
        "host g.com -> upstream a:1,b:2 lb hash proxy_protocol v1\n"
        "host h.com -> deny close\n");
    CHECK(rs != NULL);
    if (!rs) return;
    conn_facts f = F("a.com");
    const rule_t *r = rules_match(rs, &f);
    CHECK(r && r->verdict == V_ALLOW && r->has_bind && r->bind->ss_family == AF_INET);
    CHECK(r && !strcmp(r->dev, "wg0") && r->has_mark == A_HAS_MARK && r->mark == A_MARK && r->log);
    f.host = "b.com"; r = rules_match(rs, &f);
    CHECK(r && r->n_upstreams == 3 && r->lb == LB_WEIGHTED && r->proxy_protocol == 2);
    CHECK(r && !strcmp(r->upstreams[0].host, "10.0.0.5") && r->upstreams[0].port == 443 && r->upstreams[0].weight == 3);
    CHECK(r && !strcmp(r->upstreams[1].host, "2001:db8::1") && r->upstreams[1].port == 8443);
    CHECK(r && !strcmp(r->upstreams[2].host, "backend.local") && r->upstreams[2].weight == 1);
    /* IP literals are resolved at load time, with their port; names are not */
    CHECK(r && r->upstreams[0].is_ip && r->upstreams[0].addr.ss_family == AF_INET &&
          ntohs(((const struct sockaddr_in *)&r->upstreams[0].addr)->sin_port) == 443);
    CHECK(r && r->upstreams[1].is_ip && r->upstreams[1].addr.ss_family == AF_INET6 &&
          ntohs(((const struct sockaddr_in6 *)&r->upstreams[1].addr)->sin6_port) == 8443);
    CHECK(r && !r->upstreams[2].is_ip);
    f.host = "c.com"; r = rules_match(rs, &f);
    CHECK(r && r->via && !strcmp(r->via, "socks5://127.0.0.1:1080") && r->ratelimit == 1250000 && r->rl_scope == RL_CLIENT);
    f.host = "d.com"; r = rules_match(rs, &f);
    CHECK(r && r->ratelimit == 65536 && r->rl_scope == RL_CONN);
    f.host = "e.com"; r = rules_match(rs, &f);
    CHECK(r && r->verdict == V_DENY && r->deny_mode == DENY_ALERT);
    f.host = "f.com"; r = rules_match(rs, &f);
    CHECK(r && r->verdict == V_DENY && r->deny_mode == DENY_DEFAULT && r->log);   /* page, alert or close */
    f.host = "g.com"; r = rules_match(rs, &f);
    CHECK(r && r->lb == LB_HASH && r->proxy_protocol == 1);
    f.host = "h.com"; r = rules_match(rs, &f);
    CHECK(r && r->verdict == V_DENY && r->deny_mode == DENY_CLOSE);       /* asked for: never a page or an alert */
    rules_free(rs);
}

/* ---- differential test of the host index ---------------------------------
 * Reference semantics, written from docs/ADMIN.md:
 *   "name"   matches exactly name
 *   "*.name" matches hosts ending in ".name" (at least one more label)
 *   ".name"  matches name and hosts ending in ".name"
 *   "*"      matches any hostname
 * First rule in file order whose host list matches wins; rules without a host
 * condition match every connection. */
static bool ends_with_label(const char *h, const char *suffix)
{
    size_t hl = strlen(h), sl = strlen(suffix);
    return hl > sl + 1 && h[hl - sl - 1] == '.' && !strcmp(h + hl - sl, suffix);
}

static bool ref_pat(const char *pat, const char *h)
{
    if (!strcmp(pat, "*")) return h != NULL;
    if (!h) return false;
    if (!strncmp(pat, "*.", 2)) return ends_with_label(h, pat + 2);
    if (pat[0] == '.') return !strcmp(h, pat + 1) || ends_with_label(h, pat + 1);
    return !strcmp(h, pat);
}

static uint64_t rng = 88172645463325252ULL;
static uint32_t rnd(uint32_t n) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return (uint32_t)(rng % n); }

static const char *LBL[] = { "a", "b", "c", "com", "net", "x-y", "_s", "www" };

static void rand_name(char *out, int max_labels)
{
    int n = 1 + (int)rnd((uint32_t)max_labels);
    out[0] = '\0';
    for (int i = 0; i < n; i++) {
        if (i) strcat(out, ".");
        strcat(out, LBL[rnd(8)]);
    }
}

static void differential(void)
{
    /* proves: F-RULE-HOST F-RULE-ORDER */
    enum { RULES = 300, HOSTS = 3000, ROUNDS = 40 };
    static char pats[RULES][4][80];
    static int npat[RULES];
    static char text[RULES * 400];
    int mismatches = 0;
    for (int round = 0; round < ROUNDS; round++) {
        text[0] = '\0';
        for (int i = 0; i < RULES; i++) {
            npat[i] = (int)rnd(5);            /* 0 = no host condition */
            if (npat[i] == 0 && rnd(4)) npat[i] = 1;
            char line[400] = "";
            if (npat[i]) strcat(line, "host ");
            for (int j = 0; j < npat[i]; j++) {
                char name[64];
                uint32_t k = rnd(10);
                rand_name(name, 3);
                if (k == 0) str_copy(pats[i][j], "*");
                else if (k < 4) snprintf(pats[i][j], 80, "*.%s", name);
                else if (k < 6) snprintf(pats[i][j], 80, ".%s", name);
                else snprintf(pats[i][j], 80, "%s", name);
                if (j) strcat(line, ",");
                strcat(line, pats[i][j]);
            }
            if (!npat[i]) strcat(line, "client 192.0.2.0/24");
            strcat(line, " -> allow\n");
            if (npat[i] == 0 && rnd(2)) { /* some host-less rules that never match */
                line[0] = '\0';
                strcat(line, "client 198.51.100.0/24 -> allow\n");
                npat[i] = -1;
            }
            strcat(text, line);
        }
        ruleset *rs = R(text);
        CHECK(rs != NULL);
        if (!rs) return;
        for (int q = 0; q < HOSTS; q++) {
            char host[64];
            rand_name(host, 5);
            conn_facts f = F(rnd(50) ? host : NULL);
            int want = 0;
            for (int i = 0; i < RULES && !want; i++) {
                if (npat[i] == -1) continue;
                if (npat[i] == 0) { want = i + 1; break; }
                for (int j = 0; j < npat[i]; j++)
                    if (ref_pat(pats[i][j], f.host)) { want = i + 1; break; }
            }
            int got = line_of(rs, &f);
            if (got != want && mismatches++ < 5)
                fprintf(stderr, "  host %s: index says line %d, reference %d\n", f.host ? f.host : "(none)", got, want);
        }
        rules_free(rs);
    }
    CHECK_EQ(mismatches, 0);
}

/* ---- snapshot under concurrency (meaningful under TSan) ------------------ */
static atomic_bool stop;
static atomic_long reads, inconsistent;
static uint64_t v_base;

/* Readers check every snapshot they see: versions v_base + k with odd k were published with
 * "deny", even k with "allow". A verdict that does not fit its version is a torn snapshot. */
static void *reader(void *arg)
{
    (void)arg;
    while (!atomic_load(&stop)) {
        ruleset *rs = rules_acquire();
        if (rs) {
            conn_facts f = F("x.example.com");
            const rule_t *r = rules_match(rs, &f);
            uint64_t k = rules_version(rs) - v_base;
            int want = (k % 2) ? V_DENY : V_ALLOW;
            if (!r || r->line != 1 || r->verdict != want)
                atomic_fetch_add(&inconsistent, 1);
            atomic_fetch_add(&reads, 1);
            rules_release(rs);
        }
    }
    return NULL;
}

static void snapshot(void)
{
    /* proves: F-RULE-SWAP */
    pthread_t th[4];
    atomic_store(&stop, false);
    atomic_store(&reads, 0);
    atomic_store(&inconsistent, 0);
    rules_publish(R("host .example.com -> allow\n"));
    v_base = rules_current_version();
    for (int i = 0; i < 4; i++)
        pthread_create(&th[i], NULL, reader, NULL);
    /* publish at least 2000 times, and keep publishing until the readers have really read
     * during the swaps. Under valgrind threads run one at a time, and on a loaded machine the
     * readers may hardly be scheduled: after the first 2000 swaps the publisher pauses 50 us
     * between swaps, so they get the CPU (at most 30 s, so the test always ends) */
    int published = 0;
    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while (published < 2000 || atomic_load(&reads) < 2000) {
        rules_publish(R(published % 2 ? "host .example.com -> allow\n" : "host .example.com -> deny\n"));
        if (published++ >= 2000) {              /* counted before the time limit can end the loop */
            nanosleep(&(struct timespec){ 0, 50000 }, NULL);
            clock_gettime(CLOCK_MONOTONIC, &now);
            if (now.tv_sec - t0.tv_sec > 30)
                break;
        }
    }
    atomic_store(&stop, true);
    for (int i = 0; i < 4; i++)
        pthread_join(th[i], NULL);
    CHECK(atomic_load(&reads) >= 2000);
    CHECK_EQ(atomic_load(&inconsistent), 0);
    CHECK_EQ(rules_current_version(), v_base + (uint64_t)published);
    ruleset *rs = rules_acquire();
    CHECK(rs && rules_version(rs) == v_base + (uint64_t)published);
    /* a held snapshot survives a publish */
    rules_publish(R("* -> allow\n"));
    conn_facts f = F("x.example.com");
    CHECK_EQ(line_of(rs, &f), 1);
    rules_release(rs);
    rules_shutdown();
    CHECK(rules_acquire() == NULL);
}

static void limits(void)
{
    /* proves: F-RULE-ERRORS F-RULE-HOST F-RULE-LISTENER F-RULE-ALPN */
    char line[6000], nm[300];
    ruleset *rs;
    /* 253-character host pattern (the longest hostname) */
    for (int i = 0; i < 253; i++) nm[i] = (i % 60 == 59) ? '.' : 'h';
    nm[253] = '\0';
    snprintf(line, sizeof line, "host *.%s -> allow\n", nm);
    rs = R(line); CHECK(rs != NULL);
    conn_facts f;
    rules_free(rs);
    snprintf(line, sizeof line, "host %s -> allow\n", nm);
    rs = R(line);
    f = F(nm);
    if (rs) CHECK_EQ(line_of(rs, &f), 1);
    rules_free(rs);
    snprintf(line, sizeof line, "host %sh -> allow\n", nm);
    BAD(line, "not a valid hostname");          /* the reason survives a long echoed value */
    /* listener names: 31 characters fit, 32 do not */
    BAD("listener abcdefghijklmnopqrstuvwxyz012345 -> allow", "longer than 31");
    rs = R("listener abcdefghijklmnopqrstuvwxyz01234 -> allow"); CHECK(rs != NULL); rules_free(rs);
    /* ALPN names: 63 fit, 64 do not */
    memset(nm, 'a', 64); nm[64] = '\0';
    snprintf(line, sizeof line, "alpn %s -> allow", nm);
    BAD(line, "too long");
    nm[63] = '\0';
    snprintf(line, sizeof line, "alpn %s -> allow", nm);
    rs = R(line); CHECK(rs != NULL); rules_free(rs);
    /* JA4 pattern: 64 characters fit, 65 do not */
    memset(nm, 'a', 65); nm[65] = '\0';
    snprintf(line, sizeof line, "ja4 %s -> allow", nm);
    BAD(line, "only a-z");
    nm[64] = '\0';
    snprintf(line, sizeof line, "ja4 %s -> allow", nm);
    rs = R(line); CHECK(rs != NULL); rules_free(rs);
    /* rule line: 4095 bytes accepted, 4096 refused */
    memset(line, ' ', sizeof line);
    memcpy(line, "* -> allow", 10);
    line[4095] = '\0';
    rs = R(line); CHECK(rs != NULL); rules_free(rs);
    line[4095] = ' '; line[4096] = '\0';
    BAD(line, "longer than 4095");
    /* 64 words accepted, 65 refused */
    str_copy(line, "*");
    strcat(line, " ->");
    for (int i = 0; i < 31; i++) strcat(line, " log");       /* 'log' twice is an error, so use pairs below */
    rs = rules_parse(line, "t", err, sizeof err);
    CHECK(rs == NULL); CHECK(strstr(err, "given twice") != NULL);
    rules_free(rs);
    str_copy(line, "client 10.0.0.0/8");
    for (int i = 0; i < 30; i++) strcat(line, " time * 00:00-01:00");   /* 'time' twice: error once parsed */
    strcat(line, " -> allow");
    rs = rules_parse(line, "t", err, sizeof err);
    CHECK(rs == NULL); CHECK(strstr(err, "more than 64 words") != NULL);
    rules_free(rs);
    /* upstream text longer than the buffer */
    memset(nm, 'u', 280); nm[280] = '\0';
    snprintf(line, sizeof line, "* -> upstream %s:1", nm);
    BAD(line, "expected HOST:PORT");
    /* upstream text of exactly the internal buffer size (253 + 16 = 269 bytes) is refused,
     * one byte shorter is parsed (and then rejected as a value) */
    memset(nm, 'u', 269); nm[269] = '\0';
    snprintf(line, sizeof line, "* -> upstream %s", nm);
    BAD(line, "expected HOST:PORT");
    nm[268] = '\0';
    snprintf(line, sizeof line, "* -> upstream %s", nm);
    BAD(line, "expected HOST:PORT");
    /* a rule line of 4096 and 4097 bytes inside a file: refused with the right line number */
    {
        static char big[5000];
        memset(big, ' ', sizeof big);
        memcpy(big, "* -> allow\n", 11);
        memcpy(big + 11, "*", 1);
        memcpy(big + 11 + 4096 - 9, "-> allow", 8);   /* line 2 is 4096 bytes long */
        big[11 + 4096] = '\0';
        ruleset *x = rules_parse(big, "f", err, sizeof err);
        CHECK(x == NULL); CHECK(strstr(err, "f:2: line longer than 4095") != NULL);
        rules_free(x);
        memset(big + 11, ' ', sizeof big - 11);
        memcpy(big + 11, "*", 1);
        memcpy(big + 11 + 4097 - 9, "-> allow", 8);   /* 4097 bytes */
        big[11 + 4097] = '\0';
        x = rules_parse(big, "f", err, sizeof err);
        CHECK(x == NULL); CHECK(strstr(err, "f:2: line longer than 4095") != NULL);
        rules_free(x);
    }
    /* 16 host patterns together with a client network: freeing must touch exactly 16 patterns */
    rs = R("host a1,a2,a3,a4,a5,a6,a7,a8,a9,a10,a11,a12,a13,a14,a15,a16 client 10.0.0.0/8 -> allow\n");
    CHECK(rs != NULL);
    rules_free(rs);
    /* a 253-character upstream host with port and weight fits */
    for (int i = 0; i < 253; i++) nm[i] = (i % 60 == 59) ? '.' : 'u';
    nm[253] = '\0';
    snprintf(line, sizeof line, "* -> upstream %s:65535@1000,b:1 lb weighted", nm);
    rs = R(line); CHECK(rs != NULL); rules_free(rs);
    /* rules over RULE_MAX_LIST in one list */
    BAD("client 1.0.0.0/8,2.0.0.0/8,3.0.0.0/8,4.0.0.0/8,5.0.0.0/8,6.0.0.0/8,7.0.0.0/8,8.0.0.0/8,9.0.0.0/8,"
        "10.0.0.0/8,11.0.0.0/8,12.0.0.0/8,13.0.0.0/8,14.0.0.0/8,15.0.0.0/8,16.0.0.0/8,17.0.0.0/8 -> allow", "more than 16");
    BAD("listener a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q -> allow", "more than 16");
    BAD("alpn a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q -> allow", "more than 16");
    BAD("* -> upstream a:1,b:1,c:1,d:1,e:1,f:1,g:1,h:1,i:1,j:1,k:1,l:1,m:1,n:1,o:1,p:1,q:1 lb rr", "more than 16");
    BAD("proto tls,,http -> allow", "empty item");
    /* a full listener list must not match an unnamed listener */
    rs = R("listener a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p -> deny\n* -> allow\n");
    f = F("x"); f.listener = "";
    if (rs) CHECK_EQ(line_of(rs, &f), 2);
    f.listener = "p";
    if (rs) CHECK_EQ(line_of(rs, &f), 1);
    rules_free(rs);
}

/* Host lists in rules: 'hostlist' finds its lists when the set is finished; it needs a
 * host name; several lists are any of them; it excludes 'host' and 'nohost'. */
static void hostlists(void)
{
    /* proves: F-LIST-RULES */
    hostset *ads = hostset_new(), *mal = hostset_new();
    CHECK(hostset_add(ads, "ads.example", HS_DOMAIN) && hostset_add(mal, "evil.example", HS_EXACT));
    ruleset *rs = rules_new();
    CHECK(rules_add_list(rs, "ads", ads, err, sizeof err) && rules_add_list(rs, "malware", mal, err, sizeof err));
    CHECK(rules_add_text(rs, "hostlist ads,malware client 10.0.0.0/8 -> deny\n"
                             "hostlist malware -> deny reset\n"
                             "* -> allow\n", "t", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    CHECK_EQ(rules_list_count(rs), 2);
    CHECK_EQ(rules_list_names(rs), 2);
    conn_facts f = { .host = "x.ads.example", .family = AF_INET, .client = { 10, 1, 2, 3 } };
    const rule_t *r = rules_match(rs, &f);
    CHECK(r && r->line == 1);
    f.client[0] = 192;                                       /* outside 10/8: the list alone is not enough */
    r = rules_match(rs, &f);
    CHECK(r && r->line == 3);
    f.host = "evil.example";
    r = rules_match(rs, &f);
    CHECK(r && r->line == 2);
    f.host = "x.evil.example";                               /* an exact entry */
    r = rules_match(rs, &f);
    CHECK(r && r->line == 3);
    f.host = NULL;                                           /* no host name: a host list never matches */
    f.client[0] = 10;
    r = rules_match(rs, &f);
    CHECK(r && r->line == 3);
    rules_free(rs);

    rs = rules_new();
    CHECK(rules_add_text(rs, "hostlist nothere -> deny\n", "t", err, sizeof err));
    CHECK(!rules_finish(rs, err, sizeof err));
    CHECK(strstr(err, "t:1: unknown list 'nothere'") != NULL);
    rules_free(rs);
    {
        /* proves: F-CLASSIFIER */
        rule_t cr = { 0 };
        char act[256];
        CHECK(rule_parse_line("host a.example -> bind classifier " MARK_SMALL, &cr, err, sizeof err));
        CHECK(cr.bind_classifier && !cr.has_bind && !cr.bind);
        rule_describe_actions(&cr, act, sizeof act);
        CHECK(strstr(act, "bind classifier") != NULL);
        rule_clear(&cr);
        BAD("* -> bind classifier bind 10.0.0.1", "given twice");
        BAD("* -> deny bind classifier", "cannot be combined");
    }
    BAD("hostlist a host b.example -> deny", "cannot be combined with 'host'");
    BAD("nohost hostlist a -> deny", "cannot be combined with 'host' or 'nohost'");
    BAD("hostlist a hostlist b -> deny", "given twice");
    BAD("hostlist -> deny", "needs a value");
    BAD("hostlist a,,b -> deny", "empty item");
    /* a rule outside a rule set has no lists: it never matches */
    rule_t one = { 0 };
    CHECK(rule_parse_line("hostlist ads -> deny", &one, err, sizeof err));
    CHECK_EQ(one.n_hostlists, 1);
    CHECK_STR(one.hostlists[0], "ads");
    rule_clear(&one);
    BAD("hostlist abcdefghijklmnopqrstuvwxyz012345 -> deny", "longer than 31");        /* 32 */
    CHECK(rule_parse_line("hostlist abcdefghijklmnopqrstuvwxyz01234 -> deny", &one, err, sizeof err));   /* 31 */
    rule_clear(&one);
    rs = rules_new();
    CHECK(!rules_add_list(rs, "abcdefghijklmnopqrstuvwxyz012345", hostset_new(), err, sizeof err));     /* 32 */
    CHECK(rules_add_list(rs, "abcdefghijklmnopqrstuvwxyz01234", hostset_new(), err, sizeof err));       /* 31 */
    CHECK(rules_add_text(rs, "hostlist abcdefghijklmnopqrstuvwxyz01234 -> deny\n", "t", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    rules_free(rs);
    /* a rule set without rules (only lists, or an empty file) is fine */
    rs = rules_parse("", "empty", err, sizeof err);
    CHECK(rs && rules_count(rs) == 0);
    rules_free(rs);
    rs = rules_parse("# only a comment\n\n", "empty", err, sizeof err);
    CHECK(rs && rules_count(rs) == 0);
    rules_free(rs);
    /* 64 lists at most */
    rs = rules_new();
    bool ok = true;
    for (int i = 0; i < 64 && ok; i++) {
        char n[16];
        snprintf(n, sizeof n, "l%d", i);
        ok = rules_add_list(rs, n, hostset_new(), err, sizeof err);
    }
    CHECK(ok);
    CHECK(!rules_add_list(rs, "one-more", hostset_new(), err, sizeof err));
    CHECK(strstr(err, "more than 64 lists") != NULL);
    rules_free(rs);
}

static void more_errors(void)
{
    /* proves: F-RULE-ERRORS F-RULE-ACTIONS F-RULE-TIME F-RULE-TLSVER */
    BAD("-> allow -> deny", "more than one '->'");
    BAD("* -> deny dev wg0", "cannot be combined");
    BAD("* -> deny mark 1", "cannot be combined");
    BAD("* -> deny lb rr", "cannot be combined");
    BAD("* -> deny via socks5://a:1", "cannot be combined");
    BAD("* -> deny proxy_protocol v2", "cannot be combined");
    BAD("* -> deny ratelimit 1mbit", "cannot be combined");
    BAD("* -> upstream [::1]x:1", "expected HOST:PORT");
    BAD("* -> upstream [1.2.3.4]:1", "expected HOST:PORT");
    BAD("* -> upstream [::1:1", "expected HOST:PORT");
    BAD("* -> upstream [fe80::zz]:1", "expected HOST:PORT");
    BAD("* -> upstream a..b:1", "expected HOST:PORT");
    BAD("* -> upstream :1", "expected HOST:PORT");
    BAD("* -> upstream a:01", "expected HOST:PORT");
    BAD("* -> upstream a:1@01,b:1 lb weighted", "expected HOST:PORT");
    BAD("* -> upstream a:1@x,b:1 lb weighted", "expected HOST:PORT");
    BAD("* -> via http://a:1@5", "expected socks5://");
    BAD("* -> via socks5://a", "expected socks5://");
    BAD("* -> via socks5://a:0", "expected socks5://");
    BAD("time mon 0a:00-01:00 -> allow", "expected e.g.");
    BAD("time mon 00:0a-01:00 -> allow", "expected e.g.");
    BAD("time mon 00:00-0a:00 -> allow", "expected e.g.");
    BAD("time mon 00:00-01:0/ -> allow", "expected e.g.");
    BAD("time mon :00-01:00 -> allow", "expected e.g.");
    BAD("time mon-xyz 00:00-01:00 -> allow", "expected e.g.");
    BAD("time xyz-mon 00:00-01:00 -> allow", "expected e.g.");
    ruleset *rs;
    rs = R("time mon 00:59-23:59 -> allow"); CHECK(rs != NULL); rules_free(rs);
    rs = R("time mon 23:00-24:00 -> allow"); CHECK(rs != NULL); rules_free(rs);
    BAD("time mon 00:00-24:01 -> allow", "expected e.g.");
    rs = R("tls_min 1.2 tls_max 1.2 -> allow"); CHECK(rs != NULL); rules_free(rs);
    BAD("tls_min 1.3 tls_min 1.2 -> allow", "given twice");
    BAD("tls_max 1.3 tls_max 1.2 -> allow", "given twice");
    BAD("tls_max 1.5 -> allow", "expected 1.0");
    rs = R("tls_min 1.0 tls_max 1.1 -> allow\n"); CHECK(rs != NULL);
    conn_facts f = F("a");
    f.tls_version = 0x0301; if (rs) CHECK_EQ(line_of(rs, &f), 1);
    f.tls_version = 0x0302; if (rs) CHECK_EQ(line_of(rs, &f), 1);
    f.tls_version = 0x0303; if (rs) CHECK_EQ(line_of(rs, &f), 0);
    rules_free(rs);
    /* printable ASCII bounds: '!' and '~' are ordinary (unknown) words, DEL is not printable */
    BAD("! -> allow", "unknown match condition '!'");
    BAD("~ -> allow", "unknown match condition '~'");
    BAD("\x7f -> allow", "non-printable");
    BAD("\x20\x1f -> allow", "non-printable");
    /* a CR that begins a word (after a space) is a separator, not a token */
    rs = R("host a.com -> deny \r\n");
    { conn_facts g = F("a.com"); if (rs) CHECK_EQ(line_of(rs, &g), 1); }
    rules_free(rs);
    /* tab-separated rule, CR before the newline */
    rs = R("host\ta.com\t->\tdeny\r\n");
    f = F("a.com");
    if (rs) CHECK_EQ(line_of(rs, &f), 1);
    rules_free(rs);
}

static void alpn_overrun(void)
{
    /* proves: F-RULE-ALPN */
    /* An ALPN entry that claims one byte more than the list holds must never be read
     * (heap block of exactly the list's size, so ASan sees any overrun). */
    ruleset *rs = R("alpn h2c -> deny\n* -> allow\n");
    uint8_t *a = malloc(3);
    a[0] = 3; a[1] = 'h'; a[2] = '2';
    conn_facts f = F("x");
    f.alpn = a; f.alpn_len = 3;
    if (rs) CHECK_EQ(line_of(rs, &f), 2);
    free(a);
    a = malloc(4);
    a[0] = 3; a[1] = 'h'; a[2] = '2'; a[3] = 'c';
    f.alpn = a; f.alpn_len = 4;
    if (rs) CHECK_EQ(line_of(rs, &f), 1);
    free(a);
    rules_free(rs);
}

static void describe_and_origin(void)
{
    /* proves: F-MATCH */
    ruleset *rs = rules_new();
    CHECK(rs != NULL);
    CHECK(rules_add_text(rs, "* -> allow\n", "first.rules", err, sizeof err));
    CHECK(rules_add_text(rs, "\n# c\nhost a.com -> " A_ACT "\n"
                             "host b.com -> upstream 10.0.0.5:443@3,[2001:db8::1]:8443@1 lb weighted proxy_protocol v2\n"
                             "host c.com -> via socks5://127.0.0.1:1080 ratelimit 10mbit per client\n"
                             "host d.com -> deny reset log\n"
                             "host e.com -> deny alert\n"
                             "host f.com -> deny\n"
                             "host g.com -> upstream a:1,b:2 lb hash\n"
                             "host h.com -> upstream a:1 ratelimit 1MB per rule\n"
                             "host i.com -> bind 2001:db8::7 log\n"
                             "host j.com -> allow\n"
                             "host k.com -> ratelimit 8bit\n", "second.rules", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    const struct { const char *host; const char *desc; const char *origin; uint32_t pos; } W[] = {
        { "a.com", A_ACT, "second.rules:3", 2 },
        { "b.com", "upstream 10.0.0.5:443@3,[2001:db8::1]:8443@1 lb weighted proxy_protocol v2", "second.rules:4", 3 },
        { "c.com", "via socks5://127.0.0.1:1080 ratelimit 1250000B per client", "second.rules:5", 4 },
        { "d.com", "deny reset log", "second.rules:6", 5 },
        { "e.com", "deny alert", "second.rules:7", 6 },
        { "f.com", "deny", "second.rules:8", 7 },
        { "g.com", "upstream a:1,b:2 lb hash", "second.rules:9", 8 },
        { "h.com", "upstream a:1 ratelimit 1048576B per rule", "second.rules:10", 9 },
        { "i.com", "bind 2001:db8::7 log", "second.rules:11", 10 },
        { "j.com", "allow", "second.rules:12", 11 },
        { "k.com", "ratelimit 1B per conn", "second.rules:13", 12 },
    };
    /* the first rule ("* -> allow") would win; query without it by skipping: use a set without it */
    ruleset *rs2 = rules_new();
    CHECK(rules_add_text(rs2, "# placeholder\n", "first.rules", err, sizeof err));
    char *text = NULL;
    (void)text;
    rules_free(rs2);
    for (size_t i = 0; i < sizeof W / sizeof W[0]; i++) {
        /* find the rule by walking candidates: rule at position W[i].pos */
        conn_facts f = F(W[i].host);
        const rule_t *r = rules_match(rs, &f);
        CHECK(r != NULL);
        CHECK_EQ(rules_position(rs, r), 1);                   /* "* -> allow" comes first */
        CHECK_STR(rules_origin(rs, r), "first.rules:1");
    }
    rules_free(rs);
    /* same rules without the catch-all: each host reaches its own rule */
    rs = rules_new();
    CHECK(rules_add_text(rs, "\n", "first.rules", err, sizeof err));
    CHECK(rules_add_text(rs, "\n# c\nhost a.com -> " A_ACT "\n"
                             "host b.com -> upstream 10.0.0.5:443@3,[2001:db8::1]:8443@1 lb weighted proxy_protocol v2\n"
                             "host c.com -> via socks5://127.0.0.1:1080 ratelimit 10mbit per client\n"
                             "host d.com -> deny reset log\n"
                             "host e.com -> deny alert\n"
                             "host f.com -> deny\n"
                             "host g.com -> upstream a:1,b:2 lb hash\n"
                             "host h.com -> upstream a:1 ratelimit 1MB per rule\n"
                             "host i.com -> bind 2001:db8::7 log\n"
                             "host j.com -> allow\n"
                             "host k.com -> ratelimit 8bit\n", "second.rules", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    for (size_t i = 0; i < sizeof W / sizeof W[0]; i++) {
        conn_facts f = F(W[i].host);
        const rule_t *r = rules_match(rs, &f);
        CHECK(r != NULL);
        if (!r) continue;
        char d[512];
        rule_describe_actions(r, d, sizeof d);
        CHECK_STR(d, W[i].desc);
        CHECK_STR(rules_origin(rs, r), W[i].origin);
        CHECK_EQ(rules_position(rs, r), W[i].pos - 1);
        /* a small output buffer truncates, never overflows */
        char small[8];
        memset(small, 'Z', sizeof small);
        rule_describe_actions(r, small, sizeof small);
        CHECK(memchr(small, '\0', sizeof small) != NULL);
        CHECK(strncmp(small, W[i].desc, strlen(small)) == 0);
    }
    rules_free(rs);
}

static void facts(void)
{
    /* proves: F-MATCH */
    facts_buf fb;
    CHECK(facts_parse("", 77, &fb, err, sizeof err));
    CHECK(fb.f.host == NULL && fb.f.family == AF_INET && fb.f.proto == P_TLS && fb.f.tls_version == 0x0304);
    CHECK(fb.f.minute_of_week == 77 && !fb.f.ech && fb.f.alpn == NULL && fb.f.ja4 == NULL && fb.f.listener == NULL);
    uint8_t def[4];
    inet_pton(AF_INET, "192.0.2.1", def);
    CHECK(memcmp(fb.f.client, def, 4) == 0);
    CHECK(facts_parse("host WWW.Example.COM. client 2001:db8::5 listener lan proto quic alpn h3,h2 "
                      "ja4 t13d_x ech yes tls 1.2 time sun 23:59", 0, &fb, err, sizeof err));
    CHECK_STR(fb.f.host, "www.example.com");
    CHECK_EQ(fb.f.family, AF_INET6);
    CHECK_STR(fb.f.listener, "lan");
    CHECK_EQ(fb.f.proto, P_QUIC);
    CHECK_EQ(fb.f.alpn_len, 6);
    CHECK(memcmp(fb.f.alpn, "\x02h3\x02h2", 6) == 0);
    CHECK_STR(fb.f.ja4, "t13d_x");
    CHECK(fb.f.ech);
    CHECK_EQ(fb.f.tls_version, 0x0303);
    CHECK_EQ(fb.f.minute_of_week, 6 * 1440 + 23 * 60 + 59);
    CHECK(facts_parse("time mon 00:00 client 10.0.0.1", 500, &fb, err, sizeof err));
    CHECK_EQ(fb.f.minute_of_week, 0);
    CHECK_EQ(fb.f.family, AF_INET);
    /* plain HTTP has no TLS version unless one is given */
    CHECK(facts_parse("proto http", 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.tls_version, 0);
    CHECK(facts_parse("tls 1.1 proto http", 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.tls_version, 0x0302);
    CHECK(facts_parse("proto quic", 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.tls_version, 0x0304);
    CHECK(facts_parse("proto tls", 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.proto, P_TLS);
    CHECK(facts_parse("proto udp", 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.proto, P_UDP); CHECK_EQ(fb.f.tls_version, 0);
    {   /* proves: F-SOCKS-UDP */
        ruleset *rs = rules_parse("proto udp host dns.example -> deny\nproto udp,tls -> " MARK_UDP "\n"
                                  "proto udp -> bind 10.0.0.1\n* -> allow\n", "t", err, sizeof err);
        CHECK(rs != NULL);
        if (rs) {
            conn_facts f = F("dns.example");
            f.proto = P_UDP;
            CHECK_EQ(line_of(rs, &f), 1);
            f.host = "other.example";
            CHECK_EQ(line_of(rs, &f), 2);
            f.host = NULL;
            CHECK_EQ(line_of(rs, &f), 2);
            f = F("dns.example");                     /* TLS: the udp rule does not match */
            CHECK_EQ(line_of(rs, &f), 2);
            f.proto = P_HTTP;
            CHECK_EQ(line_of(rs, &f), 4);
            rules_free(rs);
        }
    }
    CHECK(facts_parse("ech no", 0, &fb, err, sizeof err)); CHECK(!fb.f.ech);
    struct { const char *in, *msg; } B[] = {
        { "host", "needs a value" }, { "host a..b", "not a valid hostname" }, { "client x", "not an IP address" },
        { "proto ftp", "expected tls" }, { "alpn a,,b", "empty" }, { "alpn ,a", "empty" }, { "ech maybe", "yes or no" },
        { "tls 2.0", "expected 1.0" }, { "time mon", "time needs DAY HH:MM" }, { "time mon 10:00x", "expected e.g." },
        { "time xyz 10:00", "expected e.g." }, { "time mon 24:00", "expected e.g." }, { "time 10:00", "needs DAY" },
        { "colour red", "unknown fact 'colour'" },
        { "listener abcdefghijklmnopqrstuvwxyz0123456", "too long" },
    };
    for (size_t i = 0; i < sizeof B / sizeof B[0]; i++) {
        bool ok = facts_parse(B[i].in, 0, &fb, err, sizeof err);
        if (ok || !strstr(err, B[i].msg)) {
            fprintf(stderr, "  facts '%s': got %s '%s', want '%s'\n", B[i].in, ok ? "ok" : "error", ok ? "" : err, B[i].msg);
            CHECK(0);
        } else {
            CHECK(1);
        }
    }
    /* listener fact: 31 characters fit, 32 do not */
    CHECK(facts_parse("listener abcdefghijklmnopqrstuvwxyz01234", 0, &fb, err, sizeof err));
    CHECK(!facts_parse("listener abcdefghijklmnopqrstuvwxyz012345", 0, &fb, err, sizeof err));
    /* ALPN list in wire form: exactly 512 bytes fit, 513 do not */
    {
        char a[700] = "alpn ";
        size_t o = 5;
        memset(a + o, 'x', 255); o += 255; a[o++] = ',';
        memset(a + o, 'y', 255); o += 255; a[o] = '\0';           /* 256 + 256 = 512 */
        CHECK(facts_parse(a, 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.alpn_len, 512);
        o = 5;
        memset(a + o, 'x', 255); o += 255; a[o++] = ',';
        memset(a + o, 'y', 254); o += 254; a[o++] = ',';
        a[o++] = 'z'; a[o] = '\0';                                  /* 256 + 255 + 2 = 513 */
        CHECK(!facts_parse(a, 0, &fb, err, sizeof err));
    }
    char lj[200];
    memset(lj, 'j', sizeof lj); memcpy(lj, "ja4 ", 4); lj[4 + 65] = '\0';
    CHECK(!facts_parse(lj, 0, &fb, err, sizeof err));
    lj[4 + 64] = '\0';
    CHECK(facts_parse(lj, 0, &fb, err, sizeof err));
    char la[700] = "alpn ";
    memset(la + 5, 'a', 255); la[5 + 255] = '\0';
    CHECK(facts_parse(la, 0, &fb, err, sizeof err)); CHECK_EQ(fb.f.alpn_len, 256);
    la[5 + 255] = 'a'; la[5 + 256] = '\0';
    CHECK(!facts_parse(la, 0, &fb, err, sizeof err));
    char lf[1100];
    memset(lf, ' ', sizeof lf); lf[1023] = '\0';
    CHECK(facts_parse(lf, 0, &fb, err, sizeof err));
    lf[1023] = ' '; lf[1024] = '\0';
    CHECK(!facts_parse(lf, 0, &fb, err, sizeof err));
    uint16_t now = minute_of_week_now();
    CHECK(now < 7 * 1440);
}

/* A rule holds only what it uses (rules.h): rule sets of many rules must stay small. */
static void mismatch(void)
{
    /* proves: F-HTTPPROXY */
    ruleset *rs = R("connect_mismatch no host a.example -> bind 192.0.2.1\nconnect_mismatch yes -> deny\n* -> allow\n");
    conn_facts f = F("a.example");
    f.connect_mismatch = true;
    CHECK(rules_match(rs, &f)->line == 2);                /* "no" does not match a mismatch */
    f.connect_mismatch = false;
    CHECK(rules_match(rs, &f)->line == 1);
    f = F("b.example");
    CHECK(rules_match(rs, &f)->line == 3);
    CHECK(rules_have_cmismatch(rs));
    rules_free(rs);

    /* a destination address not checked yet (cm_unknown) stops the matching at the first rule with connect_mismatch
     * whose other conditions hold, for a lookup; rules before it decide without one */
    rs = R("host deny.example -> deny\nhost ok.example connect_mismatch yes -> deny\nhost ok.example -> allow\n"
           "* -> deny\n");
    bool need;
    f = F("deny.example");
    f.cm_unknown = true;
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 0) && !need);
    f = F("other.example");
    f.cm_unknown = true;
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 3) && !need);   /* no rule asks: no lookup */
    f = F("ok.example");
    f.cm_unknown = true;
    CHECK(rules_match_dst(rs, &f, &need) == NULL && need);
    CHECK(rules_match(rs, &f) == rules_get(rs, 2));       /* without the lookup the rule cannot match */
    f.cm_unknown = false;
    f.connect_mismatch = true;
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 1) && !need);
    f.connect_mismatch = false;
    CHECK(rules_match_dst(rs, &f, &need) == rules_get(rs, 2) && !need);
    rules_free(rs);
    rs = R("host ok.example -> allow\n* -> deny\n");
    CHECK(!rules_have_cmismatch(rs));
    rules_free(rs);
}

static void show(void)
{
    /* proves: F-CTL-RULES */
    ruleset *rs = rules_new();
    CHECK(rs && rules_add_text(rs, "# first file\n\nhost a.example -> deny\r\n   \n* -> allow", "one.conf", err, sizeof err));
    CHECK(rules_add_text(rs, "", "empty.conf", err, sizeof err));
    CHECK(rules_add_text(rs, "host b.example -> deny\nhost c.example -> deny\n\n# x\nhost d.example -> deny\n",
                         "two.conf", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    sbuf b;
    sbuf_init(&b, 1 << 20);
    rules_show(rs, &b);
    CHECK_STR(b.p, "1 one.conf:3: host a.example -> deny\n"
                   "2 one.conf:5: * -> allow\n"
                   "3 two.conf:1: host b.example -> deny\n"
                   "4 two.conf:2: host c.example -> deny\n"
                   "5 two.conf:5: host d.example -> deny\n");
    sbuf_free(&b);
    rules_free(rs);
    /* control bytes in a comment (a carriage return, a terminal escape, a C1 control) are shown
     * escaped: from a network source they could hide the rule in force; UTF-8 text stays */
    rs = rules_new();
    CHECK(rs && rules_add_text(rs, "host x.example -> allow #\rhost x.example -> deny\x1b]0;t\x07 \xc2\x9b" "2J\t\xd5\xa9\n",
                               "net", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    sbuf_init(&b, 1 << 20);
    rules_show(rs, &b);
    CHECK_STR(b.p, "1 net:1: host x.example -> allow #\\x0dhost x.example -> deny\\x1b]0;t\\x07 \\xc2\\x9b2J\t\xd5\xa9\n");
    sbuf_free(&b);
    rules_free(rs);
}

static void footprint(void)
{
    /* proves: F-RULE-SCALE */
    CHECK(sizeof(rule_t) <= 256 || (fprintf(stderr, "  sizeof(rule_t) = %zu\n", sizeof(rule_t)), 0));
#ifdef __GLIBC__
    enum { N = 100000 };
    size_t len = (size_t)N * 40;
    char *text = malloc(len), *p = text;
    for (int i = 0; i < N; i++)
        p += sprintf(p, "host h%d.example.com -> deny\n", i);
    char msg[256];
    struct mallinfo2 m0 = mallinfo2();      /* heap in use, and large blocks served by mmap */
    ruleset *rs = rules_parse(text, "big", msg, sizeof msg);
    struct mallinfo2 m1 = mallinfo2();
    size_t used = (m1.uordblks + m1.hblkhd) - (m0.uordblks + m0.hblkhd);
    free(text);
    CHECK(rs && rules_count(rs) == N);
    /* rule, host pattern, its name and the host index: under 512 bytes a rule */
    CHECK(used < (size_t)N * 512 || (fprintf(stderr, "  %zu bytes for %d rules\n", used, N), 0));
    fprintf(stderr, "  100000 host rules: %zu bytes (%zu per rule)\n", used, used / N);
    rules_free(rs);
#endif
}

static void header_actions(void)
{
    /* proves: F-HEADERS */
    rule_t r;
    char d[512];
    CHECK(rule_parse_line("proto http -> header anonymous header remove X-A,x-b-* header set DNT=1 response remove Server "
                          "upstream 10.0.0.1:80 log", &r, err, sizeof err));
    rule_describe_actions(&r, d, sizeof d);
    CHECK_STR(d, "upstream 10.0.0.1:80 header anonymous header remove x-a,x-b-* header set DNT=1 response remove server log");
    rule_t r2;                                  /* the description reads back as the same actions */
    char line[600], d2[512];
    snprintf(line, sizeof line, "* -> %s", d);
    CHECK(rule_parse_line(line, &r2, err, sizeof err));
    rule_describe_actions(&r2, d2, sizeof d2);
    CHECK_STR(d2, d);
    rule_clear(&r);
    rule_clear(&r2);
    CHECK(rule_parse_line("* -> header set User-Agent=a%20b%25", &r, err, sizeof err));
    rule_describe_actions(&r, d, sizeof d);
    CHECK_STR(d, "header set User-Agent=a%20b%25");
    rule_clear(&r);
    static const struct { const char *line, *want; } E[] = {
        { "* -> header", "needs a value" },
        { "* -> header remove", "needs a value" },
        { "* -> header set", "needs a value" },
        { "* -> response", "needs a value" },
        { "* -> header remove Host", "frames or routes" },
        { "* -> header bogus x", "expected anonymous" },
        { "* -> deny header anonymous", "cannot be combined" },
        { "proto udp -> header anonymous", "do not apply to proto udp" },
        { "* -> header anonymous header anonymous", "twice" },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        err[0] = '\0';
        CHECK((!rule_parse_line(E[i].line, &r, err, sizeof err) && strstr(err, E[i].want)) ||
              (fprintf(stderr, "  '%s': '%s'\n", E[i].line, err), 0));
    }
}

/* A CONNECT decided before its answer (rules_match_early): what needs the tunnel's first bytes is not known.
 * A deny that needs them is passed over, an allow that needs them stops the matching. */
static int early_line(const ruleset *rs, const char *host, bool *hello)
{
    conn_facts f = F(host);
    f.proto = 0;
    f.tls_version = 0;
    f.early = true;
    bool nd = false;
    const rule_t *r = rules_match_early(rs, &f, &nd, hello);
    return r ? (int)r->line : nd ? -1 : 0;
}

static void early(void)
{
    /* proves: F-CONNECT-EARLY */
    ruleset *rs = R("host b.com -> deny\n"                               /* 1: by the name asked for */
                    "connect_mismatch yes -> deny\n"                     /* 2: needs the hello, denies */
                    "host a.com alpn h2 -> deny\n"                       /* 3: the same */
                    "proto tls host .late.test -> allow\n"               /* 4: needs the hello, allows */
                    "client 198.51.100.0/24 ja4 t13* -> allow\n"         /* 5: another client: never */
                    "host .up.test -> allow upstream 192.0.2.1:443\n"    /* 6 */
                    "* -> allow\n");                                     /* 7 */
    CHECK(rs != NULL);
    if (!rs) return;
    bool hello = true;
    CHECK_EQ(early_line(rs, "b.com", &hello), 1);          /* a final deny */
    CHECK(!hello);
    CHECK_EQ(early_line(rs, "a.com", &hello), 7);          /* rules 2 and 3 passed over: an allow to confirm */
    CHECK(!hello);
    CHECK_EQ(early_line(rs, "x.up.test", &hello), 6);
    CHECK(!hello);
    CHECK_EQ(early_line(rs, "x.late.test", &hello), 0);    /* rule 4 stops it: the hello decides */
    CHECK(hello);
    /* the same facts with the hello known: rules_match decides on everything */
    conn_facts f = F("x.late.test");
    CHECK_EQ(line_of(rs, &f), 4);
    f.connect_mismatch = true;
    CHECK_EQ(line_of(rs, &f), 2);
    /* without the early flag nothing is passed over: rules_match_dst as before */
    f = F("a.com");
    f.alpn = (const uint8_t *)"\x02h2";
    f.alpn_len = 3;
    bool nd;
    CHECK(rules_match_dst(rs, &f, &nd) == rules_get(rs, 2));
    rules_free(rs);

    /* an address asked for (no name yet): a host rule that may allow comes first, so the hello decides; host
     * rules that deny are passed over; a rule without a host before every host rule that allows decides */
    rs = R("host b.com -> deny\nclient 10.0.0.0/8 -> deny\nhost a.com -> allow\n* -> deny\n");
    CHECK(rs != NULL);
    if (!rs) return;
    conn_facts g = F(NULL);
    g.proto = 0;
    g.early = true;
    hello = false;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && hello);     /* rule 4 comes after rule 3 */
    inet_pton(AF_INET, "10.1.2.3", g.client);
    hello = true;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == rules_get(rs, 1) && !hello);   /* rule 2 before rule 3 */
    rules_free(rs);
    rs = R("host b.com -> deny\n* -> deny\n");             /* no host rule allows: the default of rule 2 */
    CHECK(rs != NULL);
    if (!rs) return;
    inet_pton(AF_INET, "192.0.2.10", g.client);
    CHECK(rules_match_early(rs, &g, &nd, &hello) == rules_get(rs, 1) && !hello);
    rules_free(rs);
    rs = R("host b.com -> deny\n");                         /* nothing matches: the default verdict, final */
    CHECK(rs != NULL);
    if (!rs) return;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && !hello);
    rules_free(rs);
    rs = R("host a.com -> allow\n");                        /* nothing matches, but a.com may come in the hello */
    CHECK(rs != NULL);
    if (!rs) return;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && hello);
    rules_free(rs);
    /* nohost and hostlist without a name: the hello may bring one */
    rs = R("nohost -> allow\n* -> deny\n");
    CHECK(rs != NULL);
    if (!rs) return;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && hello);
    g.host = "a.com";                                         /* with a name: nohost does not match */
    CHECK(rules_match_early(rs, &g, &nd, &hello) == rules_get(rs, 1) && !hello);
    rules_free(rs);
    /* 'dst' before the answer: looked up first, and a dst rule that needs the hello still waits for it */
    rs = R("dst 10.0.0.0/8 proto tls -> allow\ndst 10.0.0.0/8 -> deny\n* -> allow\n");
    CHECK(rs != NULL);
    if (!rs) return;
    g.dst_state = DST_UNKNOWN;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && hello);   /* rule 1 needs the hello whatever the address */
    set_dst(&g, "10.1.1.1");
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && hello);
    set_dst(&g, "11.1.1.1");
    CHECK(rules_match_early(rs, &g, &nd, &hello) == rules_get(rs, 2) && !hello);
    rules_free(rs);
    rs = R("dst 10.0.0.0/8 -> deny\n* -> allow\n");
    CHECK(rs != NULL);
    if (!rs) return;
    g.dst_state = DST_UNKNOWN;
    CHECK(rules_match_early(rs, &g, &nd, &hello) == NULL && nd && !hello);   /* the lookup first */
    rules_free(rs);
}

/* The order in which the conditions of one rule are looked at decides nothing: rule sets that mix rules
 * with 'hostlist' bound to a listener, bound to none and with other conditions against a reference that reads every
 * condition; and the lists of a rule that another condition refuses are not searched. */
static void list_rules_order(void)
{
    /* proves: F-LIST-RULES F-RULE-ORDER F-RULE-LISTENER */
    enum { ROUNDS = 60, RULES = 24, ASKS = 400, LISTS = 3 };
    static const char *const LN[] = { "dns", "web", "socks" }, *const PN[] = { "tls", "http" };
    static const char *const HN[] = { "a.com", "x.a.com", "b.com", "x.b.com", "c.net", "y.c.net", "free.net" };
    static const uint8_t PM[] = { P_TLS, P_HTTP };
    struct { int lists, listeners, proto, client, dst; } want[RULES];     /* bits; -1 and 0: no such condition */
    int wrong = 0, decided = 0, bound = 0;
    for (int round = 0; round < ROUNDS; round++) {
        ruleset *rs = rules_new();
        hostset *l[LISTS] = { hostset_new(), hostset_new(), hostset_new() };
        CHECK(hostset_add(l[0], "a.com", HS_DOMAIN) && hostset_add(l[1], "b.com", HS_EXACT) &&
              hostset_add(l[2], "c.net", HS_SUB) && hostset_add(l[2], "a.com", HS_EXACT));
        CHECK(rules_add_list(rs, "l0", l[0], err, sizeof err) && rules_add_list(rs, "l1", l[1], err, sizeof err) &&
              rules_add_list(rs, "l2", l[2], err, sizeof err));
        static char text[RULES * 160];
        size_t at = 0;
        for (int i = 0; i < RULES; i++) {
            want[i].lists = rnd(5) ? 1 + (int)rnd(7) : 0;
            want[i].listeners = rnd(3) ? 1 + (int)rnd(7) : 0;
            want[i].proto = rnd(3) ? -1 : (int)rnd(2);
            want[i].client = rnd(3) ? 0 : 1 + (int)rnd(2);
            want[i].dst = rnd(3) ? 0 : 1 + (int)rnd(2);
            for (int k = 0; k < 2; k++) {
                int m = k ? want[i].listeners : want[i].lists;
                for (int b = 0, first = 1; b < 3; b++)
                    if (m & 1 << b) {
                        at += (size_t)snprintf(text + at, sizeof text - at, "%s", first ? k ? "listener " : "hostlist " : ",");
                        at += k ? (size_t)snprintf(text + at, sizeof text - at, "%s", LN[b])
                                : (size_t)snprintf(text + at, sizeof text - at, "l%d", b);
                        first = 0;
                    }
                at += (size_t)snprintf(text + at, sizeof text - at, " ");
            }
            if (want[i].proto >= 0)
                at += (size_t)snprintf(text + at, sizeof text - at, "proto %s ", PN[want[i].proto]);
            if (want[i].client || !(want[i].lists | want[i].listeners | want[i].dst | (want[i].proto + 1)))
                at += (size_t)snprintf(text + at, sizeof text - at, "client %s ", want[i].client == 1 ? "192.0.2.0/24" :
                                       want[i].client == 2 ? "198.51.100.0/24" : "0.0.0.0/0");
            if (want[i].dst)
                at += (size_t)snprintf(text + at, sizeof text - at, "dst %s ", want[i].dst == 1 ? "10.0.0.0/8" : "11.0.0.0/8");
            at += (size_t)snprintf(text + at, sizeof text - at, "-> %s\n", rnd(2) ? "deny" : "allow");
        }
        bool ok = rules_add_text(rs, text, "t", err, sizeof err) && rules_finish(rs, err, sizeof err);
        if (!ok)
            fprintf(stderr, "  %s\n%s", err, text);
        CHECK(ok);
        for (int q = 0; ok && q < ASKS; q++) {
            uint32_t h = rnd(8), ln = rnd(3), pr = rnd(2), d = rnd(3);
            conn_facts f = F(h < 7 ? HN[h] : NULL);
            f.listener = LN[ln];
            f.proto = PM[pr];
            f.named_only = ln == 0;
            f.dst_state = d == 2 ? DST_ABSENT : DST_KNOWN;
            if (d < 2)
                set_dst(&f, d ? "11.1.1.1" : "10.1.1.1");
            /* the lists that hold the name, written out: l0 a.com and below, l1 b.com only, l2 below c.net and a.com */
            int in = h == 0 ? 1 | 4 : h == 1 ? 1 : h == 2 ? 2 : h == 5 ? 4 : 0, first = 0;
            for (int i = 0; i < RULES && !first; i++)
                if ((!want[i].lists || want[i].lists & in) &&
                    (want[i].listeners ? want[i].listeners >> ln & 1 : !f.named_only) &&
                    (want[i].proto < 0 || want[i].proto == (int)pr) && want[i].client != 2 &&
                    (!want[i].dst || (d < 2 && want[i].dst == (int)d + 1)))
                    first = i + 1;
            int got = line_of(rs, &f);
            decided += first > 0;
            bound += first > 0 && want[first - 1].lists && want[first - 1].listeners;
            if (got != first && wrong++ < 5)
                fprintf(stderr, "  host %s listener %s: line %d, reference %d\n%s", f.host ? f.host : "(none)", LN[ln], got,
                        first, text);
        }
        rules_free(rs);
    }
    CHECK_EQ(wrong, 0);
    CHECK(decided > ROUNDS * ASKS / 4 && bound > ROUNDS * ASKS / 50);   /* the reference decided by such rules */

    /* a dns query that no rule names: its listener's two lists are searched, those of the other listeners' rules and
     * of the rules without a listener are not; a connection's rules with another false condition neither */
    ruleset *rs = rules_new();
    hostset *a = hostset_new(), *b = hostset_new();
    CHECK(hostset_add(a, "a.com", HS_DOMAIN) && hostset_add(b, "b.com", HS_DOMAIN));
    CHECK(rules_add_list(rs, "a", a, err, sizeof err) && rules_add_list(rs, "b", b, err, sizeof err));
    CHECK(rules_add_text(rs, "listener dns hostlist a,b -> deny\n"
                             "listener router hostlist a,b -> deny\n"
                             "hostlist a -> deny\n"
                             "hostlist b proto http -> deny\n"
                             "hostlist b client 198.51.100.0/24 -> deny\n"
                             "hostlist b time mon 00:00-01:00 -> deny\n", "t", err, sizeof err));
    CHECK(rules_finish(rs, err, sizeof err));
    conn_facts f = F("free.net");
    f.listener = "dns";
    f.named_only = true;
    f.dst_state = DST_ABSENT;
    f.minute_of_week = 3 * 1440;
    g_searches = 0;
    CHECK_EQ(line_of(rs, &f), 0);
    CHECK_EQ(g_searches, 2);
    f.listener = "web";
    f.named_only = false;
    g_searches = 0;
    CHECK_EQ(line_of(rs, &f), 0);
    CHECK_EQ(g_searches, 1);
    f.host = "x.a.com";
    CHECK_EQ(line_of(rs, &f), 3);
    f.host = "b.com";
    f.proto = P_HTTP;
    CHECK_EQ(line_of(rs, &f), 4);
    rules_free(rs);
}

int main(void)
{
    early();
    mismatch();
    show();
    footprint();
    hostlists();
    errors();
    limits();
    more_errors();
    alpn_overrun();
    describe_and_origin();
    header_actions();
    facts();
    host_patterns();
    conditions();
    dst_condition();
    schedules();
    actions();
    differential();
    list_rules_order();
    snapshot();
    return T_DONE();
}
