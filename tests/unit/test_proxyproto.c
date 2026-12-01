/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * PROXY protocol v1/v2 parsing and building, against the specification
 * (haproxy.org/download/2.9/doc/proxy-protocol.txt): valid headers, every rule a
 * header can break, prefixes, and build -> parse round trips.
 */
#include <arpa/inet.h>
#include <stdlib.h>
#include "t.h"
#include "proxyproto.h"
#include "util.h"

static pp_info pi;

/* parse a heap copy of exactly n bytes, so reads past the end are ASan errors */
static int PP(const void *d, size_t n)
{
    uint8_t *b = malloc(n ? n : 1);
    memcpy(b, d, n);
    int r = pp_parse(b, n, &pi);
    free(b);
    return r;
}
static int P1(const char *s) { return PP(s, strlen(s)); }

static const char *addr(const struct sockaddr_storage *ss)
{
    static char out[80];
    sockaddr_format(ss, out, sizeof out);
    return out;
}

static void v1(void)
{
    /* proves: F-PROXY-PP */
    const char *h = "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443\r\nGET /";
    CHECK_EQ(P1(h), 44);
    CHECK_EQ(pi.version, 1); CHECK(!pi.local);
    CHECK_STR(addr(&pi.src), "192.0.2.7:51234");
    CHECK_STR(addr(&pi.dst), "203.0.113.9:443");
    CHECK_EQ(P1("PROXY TCP6 2001:db8::1 2001:db8::2 1 65535\r\n"), 44);
    CHECK_STR(addr(&pi.src), "[2001:db8::1]:1");
    CHECK_STR(addr(&pi.dst), "[2001:db8::2]:65535");
    CHECK_EQ(P1("PROXY TCP4 0.0.0.0 0.0.0.0 0 0\r\n"), 32);
    CHECK_EQ(P1("PROXY UNKNOWN\r\n"), 15); CHECK(pi.local);
    CHECK_EQ(P1("PROXY UNKNOWN anything goes here 1 2\r\n"), 38); CHECK(pi.local);
    /* the ignored rest of an UNKNOWN line is still printable ASCII: '~' (0x7e) is the last one */
    CHECK_EQ(P1("PROXY UNKNOWN ~ !\r\n"), 19); CHECK(pi.local);
    CHECK_EQ(P1("PROXY UNKNOWN \x7f\r\n"), -1);
    CHECK_EQ(P1("PROXY UNKNOWN \x1f\r\n"), -1);
    CHECK_EQ(P1("PROXY UNKNOWN \x01x\r\n"), -1);
    /* far too many fields: never more than six are collected */
    CHECK_EQ(P1("PROXY TCP4 192.0.2.7 203.0.113.9 1 2 3 4 5 6 7 8\r\n"), -1);
    /* every proper prefix is "need more" */
    for (size_t i = 0; i < 44; i++) {
        int r = PP(h, i);
        if (r != 0) { CHECK_EQ(r, 0); fprintf(stderr, "  prefix %zu\n", i); break; }
    }
    /* broken headers */
    const char *bad[] = {
        "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443\n",          /* bare LF */
        "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443\rX",         /* CR not followed by LF */
        "PROXY  TCP4 192.0.2.7 203.0.113.9 51234 443\r\n",       /* double space */
        "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443 \r\n",       /* trailing space */
        "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443 1\r\n",      /* extra field */
        "PROXY TCP4 192.0.2.7 203.0.113.9 51234\r\n",            /* missing field */
        "PROXY TCP5 192.0.2.7 203.0.113.9 1 2\r\n",
        "PROXY tcp4 192.0.2.7 203.0.113.9 1 2\r\n",
        "PROXY TCP4 192.0.2.256 203.0.113.9 1 2\r\n",
        "PROXY TCP4 2001:db8::1 203.0.113.9 1 2\r\n",            /* family mismatch */
        "PROXY TCP6 192.0.2.7 2001:db8::2 1 2\r\n",
        "PROXY TCP4 192.0.2.7 203.0.113.9 65536 2\r\n",
        "PROXY TCP4 192.0.2.7 203.0.113.9 01 2\r\n",             /* leading zero */
        "PROXY TCP4 192.0.2.7 203.0.113.9 1 0x2\r\n",
        "PROXY TCP4 192.0.2.7 203.0.113.9 -1 2\r\n",
        "PROXY TCP4 192.0.2.7 203.0.113.9 1 2\x01\r\n",          /* control byte */
        "PROXY UNKNOWNX\r\n",
        "proxy TCP4 192.0.2.7 203.0.113.9 1 2\r\n",
        "GET / HTTP/1.1\r\n",
        "\x16\x03\x01",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        int r = P1(bad[i]);
        if (r != -1) { CHECK_EQ(r, -1); fprintf(stderr, "  bad[%zu] accepted\n", i); }
        else CHECK(1);
    }
    /* longest allowed line is 107 bytes with CRLF; no CRLF within 107 bytes is invalid */
    char longl[200] = "PROXY UNKNOWN ";
    memset(longl + 14, 'x', 91);
    memcpy(longl + 105, "\r\n", 3);
    CHECK_EQ(P1(longl), 107);
    memset(longl + 14, 'x', 92);
    memcpy(longl + 106, "\r\n", 3);
    CHECK_EQ(P1(longl), -1);
    memset(longl + 14, 'x', 120);
    longl[134] = '\0';
    CHECK_EQ(PP(longl, 106), 0);                                 /* 106 bytes, no CRLF yet: more */
    CHECK_EQ(PP(longl, 107), -1);                                /* 107 bytes, no CRLF: invalid */
}

static const uint8_t SIG[12] = { 0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a };

static size_t v2hdr(uint8_t *b, uint8_t vc, uint8_t fam, const uint8_t *a, size_t alen)
{
    memcpy(b, SIG, 12);
    b[12] = vc; b[13] = fam; b[14] = (uint8_t)(alen >> 8); b[15] = (uint8_t)alen;
    memcpy(b + 16, a, alen);
    return 16 + alen;
}

static void v2(void)
{
    /* proves: F-PROXY-PP */
    uint8_t b[2000], a[1100];
    /* IPv4: 192.0.2.7:51234 -> 203.0.113.9:443 */
    uint8_t a4[12] = { 192, 0, 2, 7, 203, 0, 113, 9, 0xc8, 0x22, 0x01, 0xbb };
    size_t n = v2hdr(b, 0x21, 0x11, a4, 12);
    CHECK_EQ(PP(b, n), 28);
    CHECK_EQ(pi.version, 2); CHECK(!pi.local);
    CHECK_STR(addr(&pi.src), "192.0.2.7:51234");
    CHECK_STR(addr(&pi.dst), "203.0.113.9:443");
    for (size_t i = 0; i < n; i++) {
        int r = PP(b, i);
        if (r != 0) { CHECK_EQ(r, 0); fprintf(stderr, "  v2 prefix %zu\n", i); break; }
    }
    /* IPv6 */
    uint8_t a6[36] = { 0x20, 0x01, 0x0d, 0xb8, [15] = 1, 0x20, 0x01, 0x0d, 0xb8, [31] = 2, 0, 80, 1, 0xbb };
    n = v2hdr(b, 0x21, 0x21, a6, 36);
    CHECK_EQ(PP(b, n), 52);
    CHECK_STR(addr(&pi.src), "[2001:db8::1]:80");
    CHECK_STR(addr(&pi.dst), "[2001:db8::2]:443");
    /* TLVs after the addresses are skipped; the header length includes them */
    memcpy(a, a4, 12);
    memset(a + 12, 0xee, 20);
    n = v2hdr(b, 0x21, 0x11, a, 32);
    CHECK_EQ(PP(b, n + 5), 48);
    CHECK_STR(addr(&pi.src), "192.0.2.7:51234");
    /* LOCAL command and UNSPEC family: no addresses */
    n = v2hdr(b, 0x20, 0x00, a, 0);
    CHECK_EQ(PP(b, n), 16); CHECK(pi.local);
    n = v2hdr(b, 0x20, 0x11, a4, 12);
    CHECK_EQ(PP(b, n), 28); CHECK(pi.local);
    n = v2hdr(b, 0x21, 0x00, a, 0);
    CHECK_EQ(PP(b, n), 16); CHECK(pi.local);
    /* broken */
    n = v2hdr(b, 0x11, 0x11, a4, 12); CHECK_EQ(PP(b, n), -1);          /* version 1 in a v2 header */
    n = v2hdr(b, 0x31, 0x11, a4, 12); CHECK_EQ(PP(b, n), -1);          /* version 3 */
    n = v2hdr(b, 0x22, 0x11, a4, 12); CHECK_EQ(PP(b, n), -1);          /* command 2 */
    n = v2hdr(b, 0x21, 0x12, a4, 12); CHECK_EQ(PP(b, n), -1);          /* UDP over IPv4 */
    n = v2hdr(b, 0x21, 0x31, a4, 12); CHECK_EQ(PP(b, n), -1);          /* unix socket */
    n = v2hdr(b, 0x21, 0x11, a4, 11); CHECK_EQ(PP(b, n), -1);          /* addresses too short */
    n = v2hdr(b, 0x21, 0x21, a6, 35); CHECK_EQ(PP(b, n), -1);
    /* length limit: 1024 bytes after the fixed part accepted, 1025 refused */
    memcpy(a, a4, 12);
    n = v2hdr(b, 0x21, 0x11, a, 1024);
    CHECK_EQ(PP(b, n), 16 + 1024);
    n = v2hdr(b, 0x21, 0x11, a, 1025);
    CHECK_EQ(PP(b, 16), -1);                                          /* refused from the length field */
    /* signature mismatch in any byte */
    for (int i = 0; i < 12; i++) {
        n = v2hdr(b, 0x21, 0x11, a4, 12);
        b[i] ^= 0x40;
        int r = PP(b, n);
        if (r != -1) { CHECK_EQ(r, -1); fprintf(stderr, "  signature byte %d\n", i); }
        else CHECK(1);
    }
    CHECK_EQ(PP(b, 0), 0);
}

static void build(void)
{
    /* proves: F-PROXY-PP */
    struct sockaddr_storage s, d;
    socklen_t l;
    uint8_t b[600];
    char want[200];
    const char *pairs[][2] = { { "192.0.2.7:51234", "203.0.113.9:443" }, { "[2001:db8::1]:1", "[2001:db8::2]:65535" },
                               { "[::ffff:192.0.2.7]:5", "[::ffff:203.0.113.9]:6" } };
    for (size_t i = 0; i < 3; i++) {
        CHECK(parse_sockaddr(pairs[i][0], &s, &l));
        CHECK(parse_sockaddr(pairs[i][1], &d, &l));
        for (int v = 1; v <= 2; v++) {
            size_t n = pp_build(v, &s, &d, b, sizeof b);
            CHECK(n > 0);
            CHECK_EQ(PP(b, n), (int)n);
            CHECK_EQ(pi.version, v);
            CHECK(sockaddr_same(&pi.src, &s));
            CHECK(sockaddr_same(&pi.dst, &d));
        }
    }
    CHECK(parse_sockaddr("192.0.2.7:51234", &s, &l));
    CHECK(parse_sockaddr("203.0.113.9:443", &d, &l));
    size_t n = pp_build(1, &s, &d, b, sizeof b);
    snprintf(want, sizeof want, "PROXY TCP4 192.0.2.7 203.0.113.9 51234 443\r\n");
    CHECK_EQ(n, strlen(want));
    CHECK(memcmp(b, want, n) == 0);
    /* mapped addresses are written as IPv4 */
    CHECK(parse_sockaddr("[::ffff:192.0.2.7]:5", &s, &l));
    CHECK(parse_sockaddr("[::ffff:203.0.113.9]:6", &d, &l));
    n = pp_build(1, &s, &d, b, sizeof b);
    const char *w1 = "PROXY TCP4 192.0.2.7 203.0.113.9 5 6\r\n";
    CHECK(n == strlen(w1) && memcmp(b, w1, n) == 0);
    n = pp_build(2, &s, &d, b, sizeof b);
    CHECK_EQ(n, 28); CHECK_EQ(b[13], 0x11);
    /* family mismatch, bad version, small buffers */
    /* different families (found by fuzzing): written as UNKNOWN / UNSPEC, never refused */
    CHECK(parse_sockaddr("[2001:db8::1]:1", &d, &l));
    n = pp_build(1, &s, &d, b, sizeof b);
    CHECK(n == 15 && memcmp(b, "PROXY UNKNOWN\r\n", 15) == 0);
    CHECK_EQ(PP(b, n), 15); CHECK(pi.local);
    n = pp_build(2, &s, &d, b, sizeof b);
    CHECK_EQ(n, 16); CHECK_EQ(b[12], 0x21); CHECK_EQ(b[13], 0x00);
    CHECK_EQ(PP(b, n), 16); CHECK(pi.local);
    CHECK_EQ(pp_build(1, &s, &d, b, 14), 0);
    CHECK_EQ(pp_build(2, &s, &d, b, 15), 0);
    CHECK_EQ(pp_build(1, &s, &d, b, 15), 15);                      /* exactly enough room */
    CHECK_EQ(pp_build(2, &s, &d, b, 16), 16);
    CHECK(parse_sockaddr("203.0.113.9:443", &d, &l));
    CHECK_EQ(pp_build(3, &s, &d, b, sizeof b), 0);
    CHECK_EQ(pp_build(2, &s, &d, b, 27), 0);
    CHECK_EQ(pp_build(2, &s, &d, b, 28), 28);
    const char *w2 = "PROXY TCP4 192.0.2.7 203.0.113.9 5 443\r\n";        /* s is still the mapped :5 */
    CHECK_EQ(pp_build(1, &s, &d, b, strlen(w2) - 1), 0);
    CHECK_EQ(pp_build(1, &s, &d, b, strlen(w2)), strlen(w2));
    CHECK(memcmp(b, w2, strlen(w2)) == 0);
    memset(&d, 0, sizeof d);
    CHECK_EQ(pp_build(1, &s, &d, b, sizeof b), 15);                /* no address: UNKNOWN */
}

int main(void)
{
    v1();
    v2();
    build();
    return T_DONE();
}
