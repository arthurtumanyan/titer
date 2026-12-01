/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Byte-exhaustive and boundary tests for hostname_normalize and http_host_parse.
 * The expected character classes are written here from the documented rules and
 * RFC 9110 (tchar, VCHAR), independently of the implementation.
 */
#include <stdio.h>
#include <stdlib.h>
#include "t.h"
#include "hostname.h"
#include "http_host.h"

static bool doc_host_char(int c)   /* docs/ADMIN.md: letters, digits, '-', '_' (dot handled separately) */
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
}

static bool rfc_tchar(int c)       /* RFC 9110 5.6.2 */
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           (c && strchr("!#$%&'*+-.^_`|~", c));
}

static bool rfc_vchar(int c) { return c >= 0x21 && c <= 0x7e; }

static void hostnames(void)
{
    /* proves: F-HOST-NORM */
    char out[TITER_HOST_MAX + 1];
    for (int c = 0; c < 256; c++) {
        uint8_t in[3] = { 'a', (uint8_t)c, 'b' };
        int rc = hostname_normalize(in, 3, out);
        bool want = doc_host_char(c) || c == '.';
        if ((rc == 3) != want) {
            fprintf(stderr, "  byte 0x%02x: rc %d\n", c, rc);
            CHECK_EQ(rc == 3, want);
        }
        if (rc == 3) {
            int lc = (c >= 'A' && c <= 'Z') ? c + 32 : c;
            CHECK_EQ((uint8_t)out[1], lc);
            CHECK_EQ(out[3], '\0');
        }
        /* single-byte names */
        rc = hostname_normalize(in + 1, 1, out);
        CHECK_EQ(rc == 1, doc_host_char(c));
    }
    /* length 0 must not read before the buffer: pass a pointer to a '.' byte */
    uint8_t dot[2] = { '.', 'x' };
    CHECK_EQ(hostname_normalize(dot + 1, 0, out), -1);
    /* label of exactly 63 accepted, 64 rejected; also as last label */
    char l[80];
    memset(l, 'a', 64); l[64] = '\0';
    CHECK_EQ(hostname_normalize((uint8_t *)l, 63, out), 63);
    CHECK_EQ(hostname_normalize((uint8_t *)l, 64, out), -1);
    /* 253 accepted with a trailing dot (254 bytes in), 254 without dot rejected */
    char big[260];
    for (int i = 0; i < 254; i++) big[i] = (i % 50 == 49) ? '.' : 'b';
    big[252] = 'b';
    big[253] = '.';
    CHECK_EQ(hostname_normalize((uint8_t *)big, 254, out), 253);
    CHECK_EQ(out[253], '\0');
    big[253] = 'b';
    CHECK_EQ(hostname_normalize((uint8_t *)big, 254, out), -1);
}

static http_req r;
/* Each input is copied into a heap block of exactly its length, so that any
 * read past the end is an AddressSanitizer error instead of reading the NUL. */
static int PN(const uint8_t *s, size_t n)
{
    uint8_t *b = malloc(n ? n : 1);
    memcpy(b, s, n);
    int rc = http_host_parse(b, n, 8192, &r);
    free(b);
    return rc;
}
static int P(const char *s) { return PN((const uint8_t *)s, strlen(s)); }
static int PM(const char *s, size_t len, size_t max)
{
    uint8_t *b = malloc(len ? len : 1);
    memcpy(b, s, len);
    int rc = http_host_parse(b, len, max, &r);
    free(b);
    return rc;
}

static void http_bytes(void)
{
    /* proves: F-HTTP-STRICT F-HTTP-HOST F-HOST-NORM */
    char buf[256];
    /* header-name characters */
    for (int c = 1; c < 256; c++) {
        int n = snprintf(buf, sizeof buf, "GET / HTTP/1.1\r\nX%cY: v\r\nHost: h\r\n\r\n", c);
        int rc = PN((uint8_t *)buf, (size_t)n);
        /* ':' ends the name: "X:Y: v" is header X with value "Y: v", which is valid */
        bool want = rfc_tchar(c) || c == ':';
        if ((rc == HTTP_HOST_OK) != want) {
            fprintf(stderr, "  header name byte 0x%02x: rc %d\n", c, rc);
            CHECK_EQ(rc == HTTP_HOST_OK, want);
        }
    }
    /* request-target characters (origin-form) */
    for (int c = 1; c < 256; c++) {
        int n = snprintf(buf, sizeof buf, "GET /a%cb HTTP/1.1\r\nHost: h\r\n\r\n", c);
        int rc = PN((uint8_t *)buf, (size_t)n);
        /* VCHAR: accepted. SP splits the target, leaving "b HTTP/1.1" as the version: not HTTP.
         * '\r' followed by 'b' is a lone CR, '\n' a bare LF: malformed. Others: malformed. */
        int want_rc = rfc_vchar(c) ? HTTP_HOST_OK : c == ' ' ? HTTP_HOST_NOT_HTTP : HTTP_HOST_MALFORMED;
        bool want = rfc_vchar(c);
        if (rc != want_rc) {
            fprintf(stderr, "  target byte 0x%02x: rc %d, want %d\n", c, rc, want_rc);
            CHECK_EQ(rc, want_rc);
        }
        if ((rc == HTTP_HOST_OK) != want) {
            fprintf(stderr, "  target byte 0x%02x: rc %d\n", c, rc);
            CHECK_EQ(rc == HTTP_HOST_OK, want);
        }
    }
    /* method characters: A-Z only */
    for (int c = 1; c < 256; c++) {
        int n = snprintf(buf, sizeof buf, "G%cT / HTTP/1.1\r\nHost: h\r\n\r\n", c);
        int rc = PN((uint8_t *)buf, (size_t)n);
        bool want = c >= 'A' && c <= 'Z';
        if ((rc == HTTP_HOST_OK) != want) {
            fprintf(stderr, "  method byte 0x%02x: rc %d\n", c, rc);
            CHECK_EQ(rc == HTTP_HOST_OK, want);
        }
    }
    /* port digits */
    for (int c = 1; c < 256; c++) {
        int n = snprintf(buf, sizeof buf, "GET / HTTP/1.1\r\nHost: h:1%c\r\n\r\n", c);
        int rc = PN((uint8_t *)buf, (size_t)n);
        bool want = (c >= '0' && c <= '9') || c == ' ' || c == '\t';  /* trailing OWS is trimmed */
        if ((rc == HTTP_HOST_OK) != want) {
            fprintf(stderr, "  port byte 0x%02x: rc %d\n", c, rc);
            CHECK_EQ(rc == HTTP_HOST_OK, want);
        }
        if (rc == HTTP_HOST_OK && c >= '0' && c <= '9')
            CHECK_EQ(r.port, 10 + (c - '0'));
    }
    /* host value: case folding over the whole alphabet */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: ABCDEFGHIJKLMNOPQRSTUVWXYZ.az09\r\n\r\n"), HTTP_HOST_OK);
    CHECK_STR(r.host, "abcdefghijklmnopqrstuvwxyz.az09");
    /* header name matched case-insensitively for every letter of "host" */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHOST: a\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a");
    CHECK_EQ(P("GET / HTTP/1.1\r\nHosts: a\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHos: a\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET / HTTP/1.1\r\nZost: a\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET http://A.B/ HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
    CHECK_EQ(P("GET HTTP://a.b/ HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
}

static void http_bounds(void)
{
    /* proves: F-HTTP-HOST F-HTTP-STRICT F-HTTP-LIMIT F-HOST-INVALID */
    /* ports */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:65535\r\n\r\n"), HTTP_HOST_OK); CHECK_EQ(r.port, 65535);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:65536\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:1\r\n\r\n"), HTTP_HOST_OK); CHECK_EQ(r.port, 1);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:-1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:1:2\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: :80\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: \r\n\r\n"), HTTP_HOST_MALFORMED);   /* empty Host value */
    /* IPv6 literal forms */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid); CHECK_EQ(r.port, 0);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]:8080\r\n\r\n"), HTTP_HOST_OK); CHECK_EQ(r.port, 8080);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]x\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]:\r\n\r\n"), HTTP_HOST_MALFORMED);
    /* a previously valid host must not survive into an IP literal parse */
    CHECK_EQ(P("GET http://[::1]/ HTTP/1.1\r\nHost: x\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_STR(r.host, ""); CHECK(r.host_differs);
    /* Host and an absolute-form or CONNECT target: the same authority or host_differs */
    CHECK_EQ(P("GET http://[::1]/ HTTP/1.1\r\nHost: [::1]\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("GET http://[::1]/ HTTP/1.1\r\nHost: [::2]\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://[::1]/ HTTP/1.1\r\nHost: [::12]\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://[::1]/ HTTP/1.1\r\nHost: [::1]x\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://[::1]:8/ HTTP/1.1\r\nHost: [::1]\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://a.b/ HTTP/1.1\r\nHost: a.b:80\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("GET http://a.b:80/ HTTP/1.1\r\nHost: a.b\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("GET http://a.b/ HTTP/1.1\r\nHost: a.b:81\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://a.b/ HTTP/1.1\r\nHost: a.c\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET http://a.b/ HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("CONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("CONNECT a:1 HTTP/1.1\r\nHost: A:1\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    CHECK_EQ(P("CONNECT a:1 HTTP/1.1\r\nHost: a:80\r\n\r\n"), HTTP_HOST_OK); CHECK(r.host_differs);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a.b\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_differs);
    /* control bytes in a field: only HTAB is accepted */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a.b\r\nX: a\tb\r\n\r\n"), HTTP_HOST_OK);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a.b\r\nX: a\x01" "b\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a.b\r\nX: a\x7f\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a\x1f.b\r\n\r\n"), HTTP_HOST_MALFORMED);
    {
        static const uint8_t nul[] = "GET / HTTP/1.1\r\nVia: 1.1 a\0, 1.1 b\r\nHost: a.b\r\n\r\n";
        CHECK_EQ(PN(nul, sizeof nul - 1), HTTP_HOST_MALFORMED);
    }
    /* invalid hostname in Host: request valid, no hostname, nothing left in host[] */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a..b\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid); CHECK_STR(r.host, "");
    /* absolute-form authority ends at / ? # or the end of the target */
    CHECK_EQ(P("GET http://a.b?x HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
    CHECK_EQ(P("GET http://a.b#x HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
    CHECK_EQ(P("GET http://a.b HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
    CHECK_EQ(P("GET http://a.b:8 HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_EQ(r.port, 8);
    CHECK_EQ(P("GET http:// HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET http:/ HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET http://u@a.b/ HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);
    /* the target authority wins even when the Host header is unparsable */
    CHECK_EQ(P("GET http://a.b/ HTTP/1.1\r\nHost: x:bad\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a.b");
    CHECK(r.host_differs);
    /* asterisk-form only as exactly "*" */
    CHECK_EQ(P("OPTIONS * HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_HOST_OK);
    CHECK_EQ(P("OPTIONS ** HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("OPTIONS *x HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_HOST_MALFORMED);
    /* CONNECT needs host:port */
    CHECK_EQ(P("CONNECT a:1 HTTP/1.1\r\n\r\n"), HTTP_HOST_OK); CHECK_EQ(r.port, 1);
    CHECK_EQ(P("CONNECT a:1 HTTP/1.1\r\nHost: b:2\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a"); CHECK_EQ(r.port, 1);
    CHECK(r.host_differs);
    /* the form of a request line */
    CHECK_EQ(P("GET / HTTP/1.1 \r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET / HTTP/1.\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET / HTTP/1.11\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET / XTTP/1.1\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET /\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET \r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.0\r\n\r\n"), HTTP_HOST_OK);
    CHECK_EQ(P("GET / HTTP/1.2\r\n\r\n"), HTTP_HOST_OK);       /* a later 1.x minor: read as 1.1 */
    CHECK_EQ(P("GET / HTTP/1.9\r\n\r\n"), HTTP_HOST_OK);
    CHECK_EQ(P("GET / HTTP/1.x\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET / HTTP/2.0\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    /* method length: 15 letters is the longest accepted */
    CHECK_EQ(P("ABCDEFGHIJKLMNO / HTTP/1.1\r\n\r\n"), HTTP_HOST_OK);
    CHECK_STR(r.method, "ABCDEFGHIJKLMNO");
    CHECK_EQ(P("ABCDEFGHIJKLMNOP / HTTP/1.1\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    /* incomplete method: MORE until 15 letters are in */
    CHECK_EQ(P("ABCDEFGHIJKLMN"), HTTP_HOST_MORE);
    CHECK_EQ(P("ABCDEFGHIJKLMNO"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("G"), HTTP_HOST_MORE);
    /* the forms of a header line */
    CHECK_EQ(P("GET / HTTP/1.1\r\n: v\r\n\r\n"), HTTP_HOST_MALFORMED);       /* empty name */
    CHECK_EQ(P("GET / HTTP/1.1\r\nX\r\n\r\n"), HTTP_HOST_MALFORMED);         /* no colon */
    CHECK_EQ(P("GET / HTTP/1.1\r\nX:\r\n\r\n"), HTTP_HOST_OK);               /* empty value */
    CHECK_EQ(P("GET / HTTP/1.1\r\n\tX: y\r\n\r\n"), HTTP_HOST_MALFORMED);    /* folding with TAB */
    CHECK_EQ(P("GET / HTTP/1.1\r\nX: a\rb\r\n\r\n"), HTTP_HOST_MALFORMED);   /* lone CR */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost:\ta \t\r\n\r\n"), HTTP_HOST_OK); CHECK_STR(r.host, "a");
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost:   \t\r\n\r\n"), HTTP_HOST_MALFORMED);
    /* bare LF anywhere before the first CRLF */
    CHECK_EQ(P("GET /\n HTTP/1.1"), HTTP_HOST_MALFORMED);
    /* IP literal followed by garbage that looks like a port */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]x80\r\n\r\n"), HTTP_HOST_MALFORMED);
    /* bare LF in an incomplete header block */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a\nX"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a"), HTTP_HOST_MORE);
    /* longest valid hostname (253) in Host and in the absolute-form target */
    char hl[400], hn[260];
    for (int i = 0; i < 253; i++) hn[i] = (i % 60 == 59) ? '.' : 'c';
    hn[253] = '\0';
    snprintf(hl, sizeof hl, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", hn);
    CHECK_EQ(P(hl), HTTP_HOST_OK); CHECK(r.host_valid); CHECK_STR(r.host, hn);
    snprintf(hl, sizeof hl, "GET http://%s:1/ HTTP/1.1\r\n\r\n", hn);
    CHECK_EQ(P(hl), HTTP_HOST_OK); CHECK(r.host_valid); CHECK_STR(r.host, hn);
    snprintf(hl, sizeof hl, "GET / HTTP/1.1\r\nHost: %sc\r\n\r\n", hn);
    CHECK_EQ(P(hl), HTTP_HOST_OK); CHECK(!r.host_valid);
    /* head_len exact, and stable with trailing bytes */
    const char *req = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    CHECK_EQ(P(req), HTTP_HOST_OK); CHECK_EQ(r.head_len, strlen(req));
    char ext[100];
    snprintf(ext, sizeof ext, "%sGET / HTTP/1.1\r\n", req);
    CHECK_EQ(P(ext), HTTP_HOST_OK); CHECK_EQ(r.head_len, strlen(req));
    /* each proper prefix of a valid request is MORE */
    for (size_t i = 1; i < strlen(req); i++) {
        int rc = PM(req, i, 8192);
        if (rc != HTTP_HOST_MORE) { CHECK_EQ(rc, HTTP_HOST_MORE); fprintf(stderr, "  prefix %zu\n", i); break; }
    }
    /* max: complete exactly at max is OK; one byte later is TOO_BIG; more input ignored */
    size_t L = strlen(req);
    CHECK_EQ(PM(req, L, L), HTTP_HOST_OK);
    CHECK_EQ(PM(req, L, L - 1), HTTP_HOST_TOO_BIG);
    CHECK_EQ(PM(req, L - 1, L), HTTP_HOST_MORE);
    CHECK_EQ(PM(req, L - 2, L - 2), HTTP_HOST_TOO_BIG);
    /* request line longer than max */
    CHECK_EQ(PM("GET /aaaaaaaaaa", 15, 10), HTTP_HOST_TOO_BIG);
}

int main(void)
{
    hostnames();
    http_bytes();
    http_bounds();
    return T_DONE();
}
