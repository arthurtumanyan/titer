/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The dns listener's message handling: queries parsed, titer's own answers built byte by byte,
 * replies of the servers matched to their queries, and the rules a query is matched against.
 * proves: F-DNS
 */
#include <arpa/inet.h>
#include <stdlib.h>
#include "t.h"
#include "dns.h"
#include "rules.h"

/* A query for the name in dotted form ("" = the root) with the header words given. */
static size_t mkq(uint8_t *b, uint16_t id, uint16_t flags, uint16_t qd, uint16_t an, uint16_t ns, uint16_t ar,
                  const char *name, uint16_t qtype, uint16_t qclass)
{
    uint16_t h[6] = { id, flags, qd, an, ns, ar };
    for (int i = 0; i < 6; i++) {
        b[2 * i] = (uint8_t)(h[i] >> 8);
        b[2 * i + 1] = (uint8_t)h[i];
    }
    size_t p = 12;
    for (const char *s = name; *s;) {
        const char *dot = strchr(s, '.');
        size_t l = dot ? (size_t)(dot - s) : strlen(s);
        b[p++] = (uint8_t)l;
        memcpy(b + p, s, l);
        p += l;
        s += l + (dot ? 1 : 0);
    }
    b[p++] = 0;
    b[p++] = (uint8_t)(qtype >> 8);
    b[p++] = (uint8_t)qtype;
    b[p++] = (uint8_t)(qclass >> 8);
    b[p++] = (uint8_t)qclass;
    return p;
}

/* dns_parse_query on a copy of exactly n bytes: ASan sees every read past the message */
static int pq(const uint8_t *b, size_t n, dns_question *q)
{
    uint8_t *m = malloc(n ? n : 1);
    memcpy(m, b, n);
    int r = dns_parse_query(m, n, q);
    free(m);
    return r;
}
#define dns_parse_query pq

static void parse(void)
{
    uint8_t b[600];
    dns_question q;
    size_t n = mkq(b, 0x1234, 0x0100, 1, 0, 0, 0, "WWW.Example.COM", DNS_A, DNS_IN);
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_OK);
    CHECK_EQ(q.id, 0x1234);
    CHECK(q.rd && q.name_ok);
    CHECK_STR(q.name, "www.example.com");
    CHECK_EQ(q.qtype, DNS_A);
    CHECK_EQ(q.qclass, DNS_IN);
    CHECK_EQ(q.qend, n);
    n = mkq(b, 7, 0, 1, 0, 0, 1, "a.b", 65, DNS_IN);           /* an OPT record follows: EDNS */
    b[n++] = 0;
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.rd && q.qtype == 65 && q.qend == n - 1 && !strcmp(q.name, "a.b"));
    /* no answer at all */
    CHECK_EQ(dns_parse_query(b, 11, &q), DQ_DROP);
    n = mkq(b, 1, 0x8180, 1, 0, 0, 0, "a.b", DNS_A, DNS_IN);   /* a response */
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_DROP);
    /* answered with an error code */
    n = mkq(b, 0xbeef, 0x1100, 1, 0, 0, 0, "a.b", DNS_A, DNS_IN);   /* opcode 2 (STATUS) */
    CHECK(dns_parse_query(b, n, &q) == DQ_NOTIMP && q.id == 0xbeef && q.rd && !q.qend);
    n = mkq(b, 1, 0x2800, 1, 0, 0, 0, "a.b", DNS_A, DNS_IN);   /* opcode 5 (UPDATE) */
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_NOTIMP);
    CHECK_EQ(dns_parse_query(b, mkq(b, 1, 0, 0, 0, 0, 0, "a.b", 1, 1), &q), DQ_FORMERR);
    CHECK_EQ(dns_parse_query(b, mkq(b, 1, 0, 2, 0, 0, 0, "a.b", 1, 1), &q), DQ_FORMERR);
    CHECK_EQ(dns_parse_query(b, mkq(b, 1, 0, 1, 1, 0, 0, "a.b", 1, 1), &q), DQ_FORMERR);
    CHECK_EQ(dns_parse_query(b, mkq(b, 1, 0, 1, 0, 1, 0, "a.b", 1, 1), &q), DQ_FORMERR);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "a.b", 1, 1);
    CHECK_EQ(dns_parse_query(b, n - 1, &q), DQ_FORMERR);        /* qclass cut */
    CHECK_EQ(dns_parse_query(b, 12 + 5, &q), DQ_FORMERR);       /* name without its end */
    CHECK_EQ(dns_parse_query(b, 12, &q), DQ_FORMERR);
    b[12] = 9;                                                  /* a label longer than the message */
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_FORMERR);
    b[12] = 0xc0;                                               /* compression in a question */
    b[13] = 12;
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_FORMERR);
    b[12] = 0x41;                                               /* the extended label types */
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_FORMERR);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "a.test", 1, 1);               /* the same, with room for 0xc0 bytes after it */
    memset(b + n, 'x', 300);
    b[12] = 0xc0;
    CHECK_EQ(dns_parse_query(b, n + 300, &q), DQ_FORMERR);
    b[12] = 0x80;
    CHECK_EQ(dns_parse_query(b, n + 300, &q), DQ_FORMERR);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "a", 1, 1);                    /* the name's end is the message's end */
    CHECK_EQ(dns_parse_query(b, 14, &q), DQ_FORMERR);
    CHECK_EQ(dns_parse_query(b, 15, &q), DQ_FORMERR);
    /* 255 bytes of name: the longest there is (253 characters); one more is an error */
    char nm[300] = "";
    for (int i = 0; i < 3; i++)
        strcat(nm, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.");   /* 63 + dot */
    strcat(nm, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");          /* 61 */
    CHECK_EQ(strlen(nm), 253);
    n = mkq(b, 1, 0, 1, 0, 0, 0, nm, 1, 1);
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && q.name_ok && strlen(q.name) == 253 && q.qend == 12 + 255 + 4);
    strcat(nm, "a");
    CHECK_EQ(dns_parse_query(b, mkq(b, 1, 0, 1, 0, 0, 0, nm, 1, 1), &q), DQ_FORMERR);
    /* not a host name: parsed, but no rule can match it */
    n = mkq(b, 1, 0, 1, 0, 0, 0, "", DNS_A, DNS_IN);            /* the root */
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.name_ok && !q.name[0] && q.qend == 17);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "a b.test", 1, 1);
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.name_ok);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "ab.test", 1, 1);
    b[14] = '.';                                                /* "a.b" as one label */
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.name_ok && !q.name[0]);
    b[14] = 0;
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.name_ok);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "axb.test", 1, 1);
    b[14] = '.';                                                /* one label "a.b": the text would read a.b.test */
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && !q.name_ok && !q.name[0]);
    n = mkq(b, 1, 0, 1, 0, 0, 0, "_dmarc.x.test", 16, 1);
    CHECK(dns_parse_query(b, n, &q) == DQ_OK && q.name_ok && !strcmp(q.name, "_dmarc.x.test"));
}

static const uint8_t *answer_at(const uint8_t *m, size_t qend, int i, size_t dl)
{
    return m + qend + (size_t)i * (12 + dl);
}

static void build(void)
{
    uint8_t b[600], out[600];
    dns_question q;
    size_t n = mkq(b, 0xabcd, 0x0100, 1, 0, 0, 0, "Mine.test", DNS_A, DNS_IN);
    CHECK_EQ(dns_parse_query(b, n, &q), DQ_OK);
    dns_addrs a = { .n4 = 2, .n6 = 1, .ttl = 0x01020304 };
    inet_pton(AF_INET, "10.1.0.1", &a.a4[0]);
    inet_pton(AF_INET, "10.1.0.2", &a.a4[1]);
    inet_pton(AF_INET6, "fd01::1", &a.a6[0]);
    size_t k = dns_build(b, &q, DNS_NOERROR, &a, out, sizeof out);
    static const uint8_t head[12] = { 0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0 };
    CHECK_EQ(k, n + 2 * 16);
    CHECK(!memcmp(out, head, 12));
    CHECK(!memcmp(out + 12, b + 12, n - 12));                   /* the question as the client wrote it */
    static const uint8_t rr0[16] = { 0xc0, 12, 0, 1, 0, 1, 1, 2, 3, 4, 0, 4, 10, 1, 0, 1 };
    CHECK(!memcmp(answer_at(out, n, 0, 4), rr0, 16));
    CHECK(!memcmp(answer_at(out, n, 1, 4) + 12, "\x0a\x01\x00\x02", 4));
    q.qtype = DNS_AAAA;
    b[n - 3] = DNS_AAAA;
    k = dns_build(b, &q, DNS_NOERROR, &a, out, sizeof out);
    CHECK(k == n + 28 && out[7] == 1 && out[n + 3] == 28 && out[n + 11] == 16 && out[n + 12] == 0xfd && out[n + 27] == 1);
    /* the other family only: an empty answer, as for other types and classes */
    dns_addrs v4 = { .n4 = 1, .ttl = 60 };
    k = dns_build(b, &q, DNS_NOERROR, &v4, out, sizeof out);
    CHECK(k == n && out[3] == 0x80 && out[5] == 1 && out[7] == 0);
    q.qtype = 65;                                               /* HTTPS */
    CHECK(dns_build(b, &q, DNS_NOERROR, &a, out, sizeof out) == n && out[7] == 0);
    q.qtype = DNS_A;
    q.qclass = 3;                                               /* CH */
    CHECK(dns_build(b, &q, DNS_NOERROR, &a, out, sizeof out) == n && out[7] == 0);
    q.qclass = DNS_IN;
    /* error codes: no answers; without a question when it could not be parsed */
    k = dns_build(b, &q, DNS_SERVFAIL, &a, out, sizeof out);
    CHECK(k == n && out[3] == 0x82 && out[5] == 1 && out[7] == 0);
    dns_question none = { .id = 0x55aa, .rd = false };
    k = dns_build(b, &none, DNS_FORMERR, NULL, out, sizeof out);
    static const uint8_t formerr[12] = { 0x55, 0xaa, 0x80, 0x81, 0, 0, 0, 0, 0, 0, 0, 0 };
    CHECK(k == 12 && !memcmp(out, formerr, 12));
    k = dns_build(b, &none, DNS_NOTIMP, NULL, out, sizeof out);
    CHECK(k == 12 && out[3] == 0x84);
    /* the space given: answers that do not fit are left out, a question that does not fit is no answer */
    CHECK_EQ(dns_build(b, &q, DNS_NOERROR, &a, out, n + 16), n + 16);
    CHECK_EQ(dns_build(b, &q, DNS_NOERROR, &a, out, n + 15), n);
    CHECK_EQ(dns_build(b, &q, DNS_NOERROR, &a, out, n - 1), 0);
    CHECK_EQ(dns_build(b, &q, DNS_NOERROR, &a, out, n), n);   /* exactly the question */
}

static void matches(void)
{
    uint8_t b[600], r[600];
    size_t n = mkq(b, 0x1111, 0x0100, 1, 0, 0, 0, "a.Test", DNS_A, DNS_IN);
    memcpy(r, b, n);
    r[2] |= 0x80;
    CHECK(dns_reply_matches(b, n, 0x1111, r, n));
    CHECK(dns_reply_matches(b, n, 0x1111, r, n + 0) && !dns_reply_matches(b, n, 0x1112, r, n));
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n - 1));         /* shorter than the question */
    r[13] = 'A';                                                /* names without case: 01 'a' 04 'T' 'e' 's' 't' */
    r[15] = 't';
    r[18] = 'T';
    CHECK(dns_reply_matches(b, n, 0x1111, r, n));
    r[16] = 'x';
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[16] = 'e';
    r[n - 3] = DNS_AAAA;                                        /* another type */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[n - 3] = DNS_A;
    r[n - 1] = 3;                                               /* another class */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[n - 1] = 1;
    r[5] = 0;                                                   /* no question */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[5] = 1;
    r[2] &= 0x7f;                                               /* a query, not a reply */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[2] |= 0x80;
    /* the edges of the letters: A and Z in the query, a and z in the reply, and the other way */
    size_t m = mkq(b, 9, 0, 1, 0, 0, 0, "AZaz", DNS_A, DNS_IN);
    memcpy(r, b, m);
    r[2] |= 0x80;
    memcpy(r + 13, "azAZ", 4);
    CHECK(dns_reply_matches(b, m, 9, r, m));
    memcpy(r + 13, "azAY", 4);
    CHECK(!dns_reply_matches(b, m, 9, r, m));
    memcpy(r + 13, "azBZ", 4);                                  /* an upper-case letter in the reply that is not this one */
    CHECK(!dns_reply_matches(b, m, 9, r, m));
    memcpy(r + 13, "@zAZ", 4);                                  /* '@' + 32 is '`', 'A' - 1 */
    CHECK(!dns_reply_matches(b, m, 9, r, m));
    b[13] = '[';                                                /* 'Z' + 1: no letter */
    memcpy(r + 13, "{zAZ", 4);
    CHECK(!dns_reply_matches(b, m, 9, r, m));
    n = mkq(b, 0x1111, 0x0100, 1, 0, 0, 0, "a.Test", DNS_A, DNS_IN);
    memcpy(r, b, n);
    r[2] |= 0x80;
    r[13] = 'b';                                                /* a byte of the name's first label: 0x01 'a' */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
    r[13] = 'a';
    r[12] = 0x21;                                               /* a length byte is compared as it is */
    CHECK(!dns_reply_matches(b, n, 0x1111, r, n));
}

/* A query is matched against the rules that name its listener only. */
static void scope(void)
{
    char err[256];
    ruleset *rs = rules_parse("host a.test -> deny\n"
                              "* -> allow\n"
                              "listener d host b.test -> deny\n"
                              "listener d,e host *.c.test -> upstream 10.0.0.1:443\n", "r", err, sizeof err);
    CHECK(rs != NULL);
    if (!rs)
        return;
    conn_facts f = { .host = "a.test", .family = AF_INET, .listener = "d", .named_only = true };
    CHECK(rules_match(rs, &f) == NULL);
    f.named_only = false;
    CHECK(rules_match(rs, &f) == rules_get(rs, 0));
    f.named_only = true;
    f.host = "b.test";
    CHECK(rules_match(rs, &f) == rules_get(rs, 2));
    f.host = "x.c.test";
    CHECK(rules_match(rs, &f) == rules_get(rs, 3));
    f.listener = "e";
    CHECK(rules_match(rs, &f) == rules_get(rs, 3));
    f.host = "b.test";
    CHECK(rules_match(rs, &f) == NULL);
    rules_free(rs);
}

int main(void)
{
    parse();
    build();
    matches();
    scope();
    return T_DONE();
}
