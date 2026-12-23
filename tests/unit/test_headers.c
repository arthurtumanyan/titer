/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Header privacy (headers.c): the policy a rule's 'header' and 'response' words build and what
 * is refused, the request head passed on (fields removed and set, hop-by-hop fields, the
 * preset, Connection: close), the body's framing (what is ambiguous is refused), the chunked
 * parser fed byte by byte and in one piece, response heads (interim 1xx, what is refused), and
 * protocol upgrades (when a request asks for one, the 101 that answers it).
 */
#include <stdlib.h>
#include "t.h"
#include "headers.h"
#include "http_host.h"

#define S(x) (const uint8_t *)(x), sizeof(x) - 1

static hdr_policy *pol(const char *const *words)
{
    hdr_policy *p = NULL;
    char err[200];
    for (int i = 0; words[i]; i += 3)
        if (!hdr_policy_add(&p, words[i][0] == 'r', words[i + 1], words[i + 2], err, sizeof err)) {
            fprintf(stderr, "  %s %s: %s\n", words[i], words[i + 1], err);
            CHECK(0);
        }
    return p;
}

static bool g_up;                               /* the last request asked for an upgrade */
static const char *g_via;                       /* titer's name passed to hdr_request; NULL: none */
static bool g_elite;                            /* the listener's 'elite' */

/* the request rewritten, as a string ("" when refused) */
static const char *req(const hdr_policy *p, const char *in, hdr_body *b)
{
    static uint8_t out[8192 + HDR_GROW];
    size_t ol, n = strlen(in);
    uint8_t *c = malloc(n ? n : 1);             /* exactly n bytes: ASan sees every overread */
    memcpy(c, in, n);
    int rc = hdr_request(c, n, p, g_via, g_elite, out, sizeof out, &ol, b, &g_up);
    free(c);
    if (rc != HDR_OK)
        return "";
    out[ol] = '\0';
    return (const char *)out;
}

static void policy(void)
{
    /* proves: F-HEADERS */
    char err[200], d[512] = "";
    hdr_policy *p = pol((const char *const[]){ "h", "anonymous", NULL, "h", "remove", "X-Trace,x-forwarded-*,DNT",
                                               "h", "set", "User-Agent=curl/8%20(x)", "r", "remove", "Server,X-Powered-By", NULL });
    CHECK(p && p->anonymous && p->n_rm == 3 && p->n_set == 1 && p->n_resp == 2);
    CHECK_STR(p->rm[0].name, "x-trace");
    CHECK(p->rm[1].prefix && !strcmp(p->rm[1].name, "x-forwarded-"));
    CHECK_STR(p->set[0].value, "curl/8 (x)");
    hdr_policy_describe(p, d, sizeof d);
    CHECK_STR(d, " header anonymous header remove x-trace,x-forwarded-*,dnt header set User-Agent=curl/8%20(x)"
                 " response remove server,x-powered-by");
    hdr_policy_free(p);
    static const struct { bool resp; const char *sub, *arg, *want; } E[] = {
        { false, "remove", NULL, "needs a value" },
        { false, "remove", "Host", "frames or routes" },
        { false, "remove", "content-length", "frames or routes" },
        { false, "set", "Transfer-Encoding=x", "frames or routes" },
        { false, "remove", "a,,b", "1 to 63" },
        { false, "remove", "a*b", "not a field name" },
        { false, "remove", "a b", "not a field name" },
        { false, "set", "Connection=keep-alive", "hop-by-hop" },
        { false, "set", "X", "NAME=VALUE" },
        { false, "set", "X=", "empty value" },
        { false, "set", "X=%20a", "spaces around" },
        { false, "set", "X=a%0d%0aEvil: 1", "not printable" },
        { false, "set", "X=a%2", "two hex digits" },
        { false, "set", "X=a%zz", "two hex digits" },
        { false, "set", "*=a", "not a field name" },
        { false, "add", "X", "expected anonymous" },
        { true, "anonymous", NULL, "needs a value" },
        { true, "set", "X=1", "expected 'remove" },
    };
    for (size_t i = 0; i < sizeof E / sizeof E[0]; i++) {
        p = NULL;
        err[0] = '\0';
        bool ok = hdr_policy_add(&p, E[i].resp, E[i].sub, E[i].arg, err, sizeof err);
        CHECK((!ok && strstr(err, E[i].want)) || (fprintf(stderr, "  %s %s: '%s'\n", E[i].sub, E[i].arg, err), 0));
        hdr_policy_free(p);
    }
    /* field names: exactly the tchar of RFC 9110 5.6.2, every printable byte tried */
    for (int c = 0x21; c < 0x7f; c++) {
        char nm[4] = { 'a', (char)c, 'b', 0 };
        bool tchar = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     strchr("!#$%&'+-.^_`|~", c);   /* '*' only at the end, as a prefix */
        p = NULL;
        bool ok = hdr_policy_add(&p, false, "remove", c == ',' ? "a" : nm, err, sizeof err);
        CHECK(ok == (tchar || c == ',') || (fprintf(stderr, "  byte 0x%02x: %d\n", c, ok), 0));
        hdr_policy_free(p);
    }
    /* values: printable bytes 0x20-0x7e, %XX with every hex digit, at most 255 bytes, no space at either end */
    p = NULL;
    CHECK(hdr_policy_add(&p, false, "set", "A=~%7E%7e%30%39%41%46%61%66%3a", err, sizeof err) && !strcmp(p->set[0].value, "~~~09AFaf:"));
    CHECK(!hdr_policy_add(&p, false, "set", "B=%7F", err, sizeof err) && !hdr_policy_add(&p, false, "set", "B=%1F", err, sizeof err));
    CHECK(!hdr_policy_add(&p, false, "set", "B=%G0", err, sizeof err) && !hdr_policy_add(&p, false, "set", "B=%0g", err, sizeof err));
    CHECK(!hdr_policy_add(&p, false, "set", "B=a%20", err, sizeof err) && strstr(err, "spaces around"));
    CHECK(hdr_policy_add(&p, false, "set", "B=a%20b", err, sizeof err));
    char v[HDR_VALUE_MAX + 8] = "C=";
    memset(v + 2, 'v', HDR_VALUE_MAX - 1);
    CHECK(hdr_policy_add(&p, false, "set", v, err, sizeof err) && strlen(p->set[2].value) == HDR_VALUE_MAX - 1);
    v[0] = 'D';
    strcat(v, "w");
    CHECK(!hdr_policy_add(&p, false, "set", v, err, sizeof err) && strstr(err, "longer than 255"));
    hdr_policy_free(p);
    p = pol((const char *const[]){ "h", "set", "X=1", NULL });
    CHECK(!hdr_policy_add(&p, false, "set", "x=2", err, sizeof err) && strstr(err, "twice"));
    CHECK(hdr_policy_add(&p, false, "anonymous", NULL, err, sizeof err));
    CHECK(!hdr_policy_add(&p, false, "anonymous", NULL, err, sizeof err) && strstr(err, "twice"));
    for (int i = 1; i < HDR_SETS_MAX; i++) {
        char a[16];
        snprintf(a, sizeof a, "Y%d=1", i);
        CHECK(hdr_policy_add(&p, false, "set", a, err, sizeof err));
    }
    CHECK(!hdr_policy_add(&p, false, "set", "Z=1", err, sizeof err) && strstr(err, "more than 8"));
    hdr_policy_free(p);
    p = NULL;
    char many[HDR_NAMES_MAX * 4 + 8] = "";
    for (int i = 0; i <= HDR_NAMES_MAX; i++)
        snprintf(many + strlen(many), sizeof many - strlen(many), "%sa%d", i ? "," : "", i);
    CHECK(!hdr_policy_add(&p, true, "remove", many, err, sizeof err) && strstr(err, "more than 32"));
    hdr_policy_free(p);
    char longname[HDR_NAME_MAX + 1];
    memset(longname, 'a', HDR_NAME_MAX);
    longname[HDR_NAME_MAX] = '\0';
    p = NULL;
    CHECK(!hdr_policy_add(&p, false, "remove", longname, err, sizeof err));
    longname[HDR_NAME_MAX - 1] = '\0';
    CHECK(hdr_policy_add(&p, false, "remove", longname, err, sizeof err));
    hdr_policy_free(p);
}

static void request(void)
{
    /* proves: F-HEADERS */
    hdr_body b;
    hdr_policy *p = pol((const char *const[]){ "h", "remove", "X-Trace,X-Debug-*", "h", "set", "Accept-Language=en", NULL });
    CHECK_STR(req(p, "GET /a HTTP/1.1\r\nHost: a.example\r\nX-Trace: 1\r\nx-debug-id: 2\r\nX-Debug: 3\r\n"
                     "Accept-Language: hy\r\nAccept: */*\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 4\r\n"
                     "Keep-Alive: 5\r\nUpgrade: h2c\r\nTE: trailers\r\nProxy-Connection: x\r\n\r\n", &b),
              "GET /a HTTP/1.1\r\nHost: a.example\r\nX-Debug: 3\r\nAccept: */*\r\nAccept-Language: en\r\n"
              "Connection: close\r\n\r\n");
    CHECK(b.done && b.mode == HB_NONE);
    /* a prefix never takes the framing or routing fields */
    hdr_policy *all = pol((const char *const[]){ "h", "remove", "*", NULL });
    CHECK_STR(req(all, "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nCookie: c\r\n\r\n", &b),
              "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\nConnection: close\r\n\r\n");
    CHECK(b.mode == HB_LENGTH && b.left == 3 && !b.done);
    /* ... nor does Connection naming them */
    CHECK_STR(req(all, "POST / HTTP/1.1\r\nHost: h\r\nConnection: content-length, host\r\nContent-Length: 1\r\n\r\n", &b),
              "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\nConnection: close\r\n\r\n");
    /* case-insensitive over the whole alphabet; a prefix also matches a name of its own length */
    hdr_policy *ab = pol((const char *const[]){ "h", "remove", "abcdefghijklmnopqrstuvwxyz,x-p-*", NULL });
    CHECK_STR(req(ab, "GET / HTTP/1.1\r\nABCDEFGHIJKLMNOPQRSTUVWXYZ: 1\r\nX-P-: 2\r\nX-P: 3\r\nabcdefghijklmnopqrstuvwxy: 4\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nX-P: 3\r\nabcdefghijklmnopqrstuvwxy: 4\r\nConnection: close\r\n\r\n");
    /* Connection names fields exactly: not every field of the same length; empty entries take no slot */
    CHECK_STR(req(ab, "GET / HTTP/1.1\r\nConnection: abc, ,,x-y\r\nXyz: 1\r\nABC: 2\r\nX-Y: 3\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nXyz: 1\r\nConnection: close\r\n\r\n");
    CHECK(*req(ab, "GET / HTTP/1.1\r\nConnection: a,,,,,,,,,,,,,,,,,,,,b\r\n\r\n", &b));
    CHECK_STR(req(ab, "GET / HTTP/1.1\r\nConnection: a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p\r\nX-Sixteen-Chars1: v\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nX-Sixteen-Chars1: v\r\nConnection: close\r\n\r\n");
    hdr_policy_free(ab);
    hdr_policy *an = pol((const char *const[]){ "h", "anonymous", NULL, NULL });
    CHECK_STR(req(an, "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: Firefox/140\r\nCookie: s=1\r\nReferer: http://x/\r\n"
                      "From: a@b\r\nX-Forwarded-For: 10.0.0.1\r\nx-forwarded-proto: http\r\nForwarded: for=1\r\n"
                      "Via: 1.1 p\r\nX-Real-IP: 1\r\nAuthorization: Basic eA==\r\nAccept: */*\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nAuthorization: Basic eA==\r\nAccept: */*\r\nUser-Agent: Mozilla/5.0\r\n"
              "Connection: close\r\n\r\n");
    /* a User-Agent of the rule's own replaces the preset's */
    hdr_policy *an2 = pol((const char *const[]){ "h", "anonymous", NULL, "h", "set", "user-agent=X/1", NULL });
    CHECK_STR(req(an2, "GET / HTTP/1.0\r\nUser-Agent: a\r\n\r\n", &b), "GET / HTTP/1.0\r\nuser-agent: X/1\r\nConnection: close\r\n\r\n");
    /* framing */
    CHECK_STR(req(p, "POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\n\r\n", &b),
              "POST / HTTP/1.1\r\nTransfer-Encoding: Chunked\r\nAccept-Language: en\r\nConnection: close\r\n\r\n");
    CHECK(b.mode == HB_CHUNKED && !b.done);
    CHECK(*req(p, "POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n", &b) && b.mode == HB_NONE && b.done);
    CHECK(*req(p, "POST / HTTP/1.1\r\nContent-Length: 999999999999999999\r\n\r\n", &b) && b.left == 999999999999999999ULL);
    static const char *const bad[] = {
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 1,1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: +1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length:  \t \r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 1000000000000000000\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: identity\r\n\r\n",
        "GET / HTTP/1.1\r\nConnection: a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(!*req(p, bad[i], &b) || (fprintf(stderr, "  accepted: %s\n", bad[i]), 0));
    CHECK(*req(p, "GET / HTTP/1.1\r\nConnection: a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p\r\n\r\n", &b));
    /* too small an output buffer is refused, never overrun */
    uint8_t small[40];
    size_t ol;
    static const char r1[] = "GET / HTTP/1.1\r\nHost: a.example\r\nAccept: x\r\n\r\n";
    for (size_t cap = 0; cap < sizeof small; cap++)
        CHECK(hdr_request(S(r1), p, NULL, false, small, cap, &ol, &b, &g_up) == HDR_BAD);
    hdr_policy_free(p);
    hdr_policy_free(all);
    hdr_policy_free(an);
    hdr_policy_free(an2);
}

/* feeds s whole and byte by byte: both must take exactly `want` bytes (-1: refused) */
static void feed(hdr_body init, const char *s, ssize_t want)
{
    hdr_body a = init, b = init;
    size_t n = strlen(s);
    ssize_t got = hdr_body_feed(&a, (const uint8_t *)s, n), got1 = 0;
    for (size_t i = 0; i < n; i++) {
        ssize_t k = hdr_body_feed(&b, (const uint8_t *)s + i, 1);
        if (k < 0) {
            got1 = -1;
            break;
        }
        got1 += k;
        if (!k)
            break;
    }
    CHECK((got == want && got1 == want) || (fprintf(stderr, "  '%s': %zd/%zd, want %zd\n", s, got, got1, want), 0));
    if (want >= 0)
        CHECK(a.done && b.done);
}

static void body(void)
{
    /* proves: F-HEADERS */
    hdr_body ck = { .mode = HB_CHUNKED }, len = { .mode = HB_LENGTH, .left = 5 }, none = { .mode = HB_NONE, .done = true };
    feed(len, "hello", 5);
    feed(len, "helloGET / HTTP/1.1\r\n\r\n", 5);
    feed(none, "GET /next HTTP/1.1\r\n\r\n", 0);
    feed(ck, "5\r\nhello\r\n0\r\n\r\n", 15);
    feed(ck, "5\r\nhello\r\n0\r\n\r\nGET / HTTP/1.1\r\n\r\n", 15);
    feed(ck, "A;ext=1;b=\"x\"\r\n0123456789\r\n000\r\n\r\n", 34);
    feed(ck, "a \t;e\r\n0123456789\r\n0 \r\nX-T: 1\r\nY: 2\r\n\r\nrest", 39);
    feed(ck, "1\r\nx\r\n0\r\n\r\n", 11);
    static const char hex[] = "F\r\n0123456789abcde\r\nf\r\n0123456789abcde\r\n9\r\n012345678\r\n0\r\n\r\n";
    feed(ck, hex, sizeof hex - 1);
    static const char *const bad[] = {
        "\r\n", "x\r\n", "5\nhello\r\n0\r\n\r\n", "5\r\nhelloX\r\n", "5\r\nhello\rX", "1 2\r\n",
        "0\r\n\n", "0\r\nX: 1\n\r\n", "0\r\nX\rY", "0\r\n\rX", "1;\n", "0000000000000001\r\n", "-1\r\n", " 1\r\n",
        "1\rXx\r\n0\r\n\r\n", "5\r\nhelloX\n0\r\n\r\n", "5\r\nhello\rX0\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        feed(ck, bad[i], -1);
    /* a chunk that ends past the bytes fed: all taken, not done; 15 hex digits are the most */
    hdr_body s = ck;
    CHECK(hdr_body_feed(&s, S("fffffffffffffff\r\n")) == 17 && !s.done && s.left == 0xfffffffffffffffULL);
    s = ck;
    CHECK(hdr_body_feed(&s, S("10\r\nabc")) == 7 && !s.done && s.left == 13);
    CHECK(hdr_body_feed(&s, S("0123456789abc\r\n0\r\n\r\nZZ")) == 20 && s.done);
    CHECK(hdr_body_feed(&s, S("more")) == 0);
    s = len;
    CHECK(hdr_body_feed(&s, S("ab")) == 2 && s.left == 3 && !s.done);
}

static bool r_upg;                              /* the request asked for an upgrade */
static uint8_t r_kind;

static const char *resp(const hdr_policy *p, const char *in, size_t max, int *rc, bool *fin, size_t *used)
{
    static uint8_t out[8192 + HDR_GROW];
    size_t ol = 0;
    *used = 0;
    size_t n = strlen(in);
    uint8_t *c = malloc(n ? n : 1);
    memcpy(c, in, n);
    r_kind = 255;
    *rc = hdr_response(c, n, max, p, r_upg, out, sizeof out, used, &ol, &r_kind);
    *fin = r_kind != HR_INTERIM;
    free(c);
    out[ol] = '\0';
    return *rc == HDR_OK ? (const char *)out : "";
}

static void response(void)
{
    /* proves: F-HEADERS */
    int rc;
    bool fin;
    size_t used;
    hdr_policy *p = pol((const char *const[]){ "r", "remove", "Server,X-Powered-*", "h", "anonymous", NULL, NULL });
    static const char r[] = "HTTP/1.1 200 OK\r\nServer: nginx/1.2\r\nX-Powered-By: PHP\r\nSet-Cookie: s=1\r\n"
                            "Content-Length: 2\r\nConnection: keep-alive, X-Hop\r\nX-Hop: 1\r\nKeep-Alive: timeout=5\r\n"
                            "X-Keep: \tyes\r\n\r\nok";
    CHECK_STR(resp(p, r, 8192, &rc, &fin, &used),
              "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Keep: \tyes\r\nConnection: close\r\n\r\n");
    CHECK(fin && used == sizeof r - 3);
    CHECK_STR(resp(p, "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\n", 8192, &rc, &fin, &used), "HTTP/1.1 100 Continue\r\n\r\n");
    CHECK(!fin && used == 25);
    CHECK(*resp(p, "HTTP/1.1 103 Early Hints\r\nLink: </s>\r\n\r\n", 8192, &rc, &fin, &used) && !fin);
    CHECK(!*resp(p, "HTTP/1.1 101 Switching\r\nUpgrade: websocket\r\n\r\n", 8192, &rc, &fin, &used) && rc == HDR_BAD);
    CHECK(*resp(p, "HTTP/1.1 199 X\r\n\r\n", 8192, &rc, &fin, &used) && !fin);
    CHECK(*resp(p, "HTTP/1.1 099 X\r\n\r\n", 8192, &rc, &fin, &used) && fin);
    CHECK(*resp(p, "HTTP/1.1 200 X\r\nZz9: 1\r\n\r\n", 8192, &rc, &fin, &used));
    CHECK_STR(resp(p, "HTTP/1.0 404\r\nServer: x\r\n\r\n", 8192, &rc, &fin, &used), "HTTP/1.0 404\r\nConnection: close\r\n\r\n");
    CHECK(*resp(p, "HTTP/1.1 200 \xc3\xa9 ok\tx\r\nX: \xff\r\n\r\n", 8192, &rc, &fin, &used));
    static const char *const more[] = { "", "HTTP/1", "HTTP/1.1 200 OK", "HTTP/1.1 200 OK\r", "HTTP/1.1 200 OK\r\nA: b",
                                        "HTTP/1.1 200 OK\r\nA: b\r\n", "HTTP/1.1 200 OK\r\n\r" };
    for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) {
        resp(p, more[i], 8192, &rc, &fin, &used);
        CHECK(rc == HDR_MORE || (fprintf(stderr, "  '%s': %d\n", more[i], rc), 0));
    }
    static const char *const bad[] = {
        "HTTP/2 200 OK\r\n\r\n", "http/1.1 200 OK\r\n\r\n", "HTTP/1.2 200 OK\r\n\r\n", "HTTP/1.1 20 OK\r\n\r\n",
        "HTTP/1.1 2000 OK\r\n\r\n", "HTTP/1.1 2x0 OK\r\n\r\n", "HTTP/1.1  200 OK\r\n\r\n", "HTTP/1.1 200 OK\n\r\n",
        "HTTP/1.1 200 O\x01K\r\n\r\n", "HTTP/1.1 200 OK\r\nA: b\n\r\n", "HTTP/1.1 200 OK\r\n folded\r\n\r\n",
        "HTTP/1.1 200 OK\r\nA : b\r\n\r\n", "HTTP/1.1 200 OK\r\n: b\r\n\r\n", "HTTP/1.1 200 OK\r\nA\r\n\r\n",
        "HTTP/1.1 200 OK\r\nA: b\rc\r\n\r\n", "HTTP/1.1 200 OK\r\nA: \x7f\r\n\r\n", "SSH-2.0-x\r\n",
        "HTTP/1.1 200 OK\n\n", "HTTP/1.1 200 OK\rX\r\n\r\n", "HTTP/1.1 200 OK\r\nA: \x01\r\n\r\n",
        "HTTP/1.1 200 OK\r\nA: b\x1f\r\n\r\n", "HTTP/1.1 200 O\x7fK\r\n\r\n", "HTTP/1.0 200\r\n\x01: b\r\n\r\n",
        "HTTP/1.1 200 OK\r\nConnection: a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,q\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        resp(p, bad[i], 8192, &rc, &fin, &used);
        CHECK(rc == HDR_BAD || (fprintf(stderr, "  '%s': %d\n", bad[i], rc), 0));
    }
    resp(p, "HTTP/1.1 200 OK\r\nA: bbbbbbbbbbbbbbbbbbbb", 30, &rc, &fin, &used);
    CHECK(rc == HDR_TOO_BIG);
    resp(p, "HTTP/1.1 200 OK", 15, &rc, &fin, &used);          /* the status line alone fills max */
    CHECK(rc == HDR_TOO_BIG);
    resp(p, "HTTP/1.1 200 OK", 16, &rc, &fin, &used);
    CHECK(rc == HDR_MORE);
    resp(p, "HTTP/1.1 200 OK\r\nA: b\r\n\r\n", 25, &rc, &fin, &used);
    CHECK(rc == HDR_OK);
    resp(p, "HTTP/1.1 200 OK\r\nA: b\r\n\r\n", 24, &rc, &fin, &used);
    CHECK(rc == HDR_TOO_BIG);
    uint8_t small[30];
    size_t ol;
    for (size_t cap = 0; cap < sizeof small; cap++)
        CHECK(hdr_response(S("HTTP/1.1 200 OK\r\nA: b\r\n\r\n"), 8192, p, false, small, cap, &used, &ol, &r_kind) == HDR_BAD);
    hdr_policy_free(p);
}

static void upgrade(void)
{
    /* proves: F-HEADERS-UPGRADE */
    hdr_body b;
    hdr_policy *p = pol((const char *const[]){ "h", "anonymous", NULL, "h", "remove", "X-Trace", NULL });
    static const char ws[] = "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade, X-Hop\r\n"
                             "X-Hop: 1\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                             "Cookie: c\r\nX-Trace: t\r\n\r\n";
    CHECK_STR(req(p, ws, &b), "GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n"
                              "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"
                              "User-Agent: Mozilla/5.0\r\nConnection: upgrade\r\n\r\n");
    CHECK(g_up && b.done);
    CHECK(*req(p, "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: x\r\nConnection: upgrade\r\nContent-Length: 0\r\n\r\n", &b) && g_up);
    /* not an upgrade: Upgrade dropped, Connection: close */
    static const char *const no[] = {
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\r\n",                         /* not named by Connection */
        "GET / HTTP/1.1\r\nHost: h\r\nConnection: upgrade\r\n\r\n",                        /* no Upgrade */
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade:\r\nConnection: upgrade\r\n\r\n",              /* empty Upgrade */
        "GET / HTTP/1.0\r\nHost: h\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: upgrade\r\nContent-Length: 2\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: h2c\r\nConnection: upgrade\r\nTransfer-Encoding: chunked\r\n\r\n",
    };
    for (size_t i = 0; i < sizeof no / sizeof no[0]; i++) {
        const char *o = req(p, no[i], &b);
        CHECK((*o && !g_up && !strstr(o, "pgrade") && strstr(o, "Connection: close\r\n\r\n")) ||
              (fprintf(stderr, "  '%s' -> '%s'\n", no[i], o), 0));
    }
    /* 'header remove upgrade' refuses upgrades */
    hdr_policy *nu = pol((const char *const[]){ "h", "remove", "upgrade", NULL });
    CHECK_STR(req(nu, "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
    CHECK(!g_up);
    hdr_policy_free(nu);
    /* the answer */
    int rc;
    bool fin;
    size_t used;
    r_upg = true;
    static const char sw[] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade, X-Hop\r\n"
                             "X-Hop: 1\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\nSet-Cookie: s\r\n\r\n\x81\x02hi";
    CHECK_STR(resp(p, sw, 8192, &rc, &fin, &used), "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n"
                                                   "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"
                                                   "Connection: upgrade\r\n\r\n");
    CHECK(r_kind == HR_SWITCHED && used == sizeof sw - 5);
    CHECK(!*resp(p, "HTTP/1.1 101 Switching\r\n\r\n", 8192, &rc, &fin, &used) && rc == HDR_BAD);   /* to what? */
    CHECK(!*resp(p, "HTTP/1.1 101 Switching\r\nUpgrade:\r\n\r\n", 8192, &rc, &fin, &used) && rc == HDR_BAD);
    /* refused: an ordinary final response, which closes */
    CHECK_STR(resp(p, "HTTP/1.1 400 No\r\nUpgrade: websocket\r\nConnection: upgrade\r\n\r\n", 8192, &rc, &fin, &used),
              "HTTP/1.1 400 No\r\nConnection: close\r\n\r\n");
    CHECK(r_kind == HR_FINAL);
    CHECK(*resp(p, "HTTP/1.1 100 Continue\r\n\r\n", 8192, &rc, &fin, &used) && r_kind == HR_INTERIM);
    r_upg = false;
    hdr_policy_free(p);
}

/* titer's own Via: after the other fields, before Connection; never with Via removed or set */
static void self_via(void)
{
    /* proves: F-SELF-VIA */
    hdr_body b;
    hdr_policy *rm = pol((const char *const[]){ "h", "remove", "x-a", NULL }),
               *an = pol((const char *const[]){ "h", "anonymous", NULL, NULL }),
               *nv = pol((const char *const[]){ "h", "remove", "Via", NULL }),
               *sv = pol((const char *const[]){ "h", "set", "via=1.1%20edge", NULL });
    g_via = "titer-01";
    CHECK_STR(req(rm, "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\nX-A: 1\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\nVia: 1.1 titer-01\r\nConnection: close\r\n\r\n");
    CHECK_STR(req(rm, "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: ws\r\nConnection: Upgrade\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nUpgrade: ws\r\nVia: 1.1 titer-01\r\nConnection: upgrade\r\n\r\n");
    CHECK_STR(req(an, "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n");
    CHECK_STR(req(nv, "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n");
    CHECK_STR(req(sv, "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nvia: 1.1 edge\r\nConnection: close\r\n\r\n");
    /* the longest name and every set field at its longest still fit HDR_GROW */
    char name[64], big[8192], *o = big;
    memset(name, 'n', 63);
    name[63] = '\0';
    g_via = name;
    hdr_policy *full = NULL;
    char err[200], arg[HDR_NAME_MAX + HDR_VALUE_MAX + 2];
    for (int i = 0; i < HDR_SETS_MAX; i++) {
        memset(arg, 'v', sizeof arg - 1);
        arg[sizeof arg - 1] = '\0';
        memset(arg, 'k', HDR_NAME_MAX - 1);
        arg[HDR_NAME_MAX - 2] = (char)('a' + i);
        arg[HDR_NAME_MAX - 1] = '=';
        arg[HDR_NAME_MAX + HDR_VALUE_MAX - 1] = '\0';
        CHECK(hdr_policy_add(&full, false, "set", arg, err, sizeof err) || (fprintf(stderr, "  %s\n", err), 0));
    }
    CHECK(hdr_policy_add(&full, false, "anonymous", NULL, err, sizeof err));
    o += sprintf(o, "GET / HTTP/1.1\r\nHost: h\r\n\r\n");
    const char *r = req(full, big, &b);
    CHECK(*r && !strstr(r, "Via:"));                          /* anonymous: no Via of titer's either */
    hdr_policy_free(full);
    full = NULL;
    for (int i = 0; i < HDR_SETS_MAX; i++) {
        memset(arg, 'v', sizeof arg - 1);
        memset(arg, 'k', HDR_NAME_MAX - 1);
        arg[HDR_NAME_MAX - 2] = (char)('a' + i);
        arg[HDR_NAME_MAX - 1] = '=';
        arg[HDR_NAME_MAX + HDR_VALUE_MAX - 1] = '\0';
        CHECK(hdr_policy_add(&full, false, "set", arg, err, sizeof err) || (fprintf(stderr, "  %s\n", err), 0));
    }
    r = req(full, big, &b);
    CHECK(*r && strstr(r, name) && strlen(r) <= strlen(big) + HDR_GROW);
    hdr_policy_free(full);
    g_via = NULL;
    hdr_policy_free(rm);
    hdr_policy_free(an);
    hdr_policy_free(nv);
    hdr_policy_free(sv);
}

/* an 'elite' listener: no Via of titer's, no client trace; cookies, User-Agent and 'header set' stay */
static void elite(void)
{
    /* proves: F-ELITE */
    hdr_body b;
    hdr_policy *rm = pol((const char *const[]){ "h", "remove", "x-a", NULL }),
               *sx = pol((const char *const[]){ "h", "set", "x-forwarded-for=10.0.0.9", NULL });
    static const char in[] = "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\nX-Forwarded-For: 10.1.0.2\r\nx-forwarded-proto: http\r\n"
                             "Forwarded: for=10.1.0.2\r\nX-Real-IP: 10.1.0.2\r\nCF-Connecting-IP: 1.2.3.4\r\nClient-IP: 1\r\n"
                             "True-Client-IP: 1\r\nX-Client-IP: 1\r\nX-Cluster-Client-IP: 1\r\nX-Originating-IP: 1\r\n"
                             "Forwarded-For: 1\r\nX-Forwarded: 1\r\nX-Proxy-ID: 1\r\nCookie: c=1\r\nUser-Agent: ua\r\n"
                             "X-Forwardedx: kept\r\nX-A: 1\r\n\r\n";
    g_via = "titer-01";
    g_elite = true;
    CHECK_STR(req(rm, in, &b), "GET / HTTP/1.1\r\nHost: h\r\nCookie: c=1\r\nUser-Agent: ua\r\nX-Forwardedx: kept\r\n"
                               "Connection: close\r\n\r\n");
    CHECK_STR(req(sx, "GET / HTTP/1.1\r\nHost: h\r\nX-Forwarded-For: 10.1.0.2\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nx-forwarded-for: 10.0.0.9\r\nConnection: close\r\n\r\n");
    g_elite = false;                            /* without it: the same head as before elite existed */
    CHECK_STR(req(rm, "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\nX-Forwarded-For: 10.1.0.2\r\nX-A: 1\r\n\r\n", &b),
              "GET / HTTP/1.1\r\nHost: h\r\nVia: 1.0 a\r\nX-Forwarded-For: 10.1.0.2\r\nVia: 1.1 titer-01\r\n"
              "Connection: close\r\n\r\n");
    CHECK(http_trace_field((const uint8_t *)"X-FORWARDED-HOST", 16) && !http_trace_field((const uint8_t *)"x-forwarde", 10) &&
          !http_trace_field((const uint8_t *)"vi", 2) && !http_trace_field((const uint8_t *)"cookie", 6));
    g_via = NULL;
    hdr_policy_free(rm);
    hdr_policy_free(sx);
}

/* Where a response body ends (one request per connection ends the connection there) */
static void response_body(void)
{
    hdr_body b;
#define RB(h, head_req) hdr_response_body((const uint8_t *)(h), strlen(h), head_req, &b)
    CHECK(RB("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n", false) && b.mode == HB_LENGTH && b.left == 5 && !b.done);
    CHECK(hdr_body_feed(&b, (const uint8_t *)"helloEXTRA", 10) == 5 && b.done);
    CHECK(RB("HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n", false) && b.mode == HB_CHUNKED && !b.done);
    CHECK(hdr_body_feed(&b, (const uint8_t *)"2\r\nhi\r\n0\r\n\r\nX", 13) == 12 && b.done);
    CHECK(RB("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", false) && b.done);
    CHECK(RB("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n", true) && b.done);     /* HEAD */
    CHECK(RB("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", false) && b.done);
    CHECK(RB("HTTP/1.1 304 Not Modified\r\n\r\n", false) && b.done);
    /* ends at close: no length, or one that is not sure */
    CHECK(!RB("HTTP/1.1 200 OK\r\n\r\n", false));
    CHECK(!RB("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", false));
    CHECK(!RB("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", false));
    CHECK(!RB("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n", false));
    CHECK(!RB("HTTP/1.1 200 OK\r\nContent-Length: 5x\r\n\r\n", false));
#undef RB
}

/* A single policy value is sent even when conflicting request fields were supplied. */
static void youtube_restrict(void)
{
    hdr_body b;
    hdr_policy *strict = pol((const char *const[]){ "h", "set", "YouTube-Restrict=Strict", NULL });
    hdr_policy *moderate = pol((const char *const[]){ "h", "set", "YouTube-Restrict=Moderate", NULL });
    const char *head = "GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\nyoutube-restrict: Off\r\n"
                       "YOUTUBE-RESTRICT: Moderate\r\nX-Test: keep\r\n\r\n";
    CHECK_STR(req(strict, head, &b), "GET /watch HTTP/1.1\r\nHost: www.youtube.com\r\nX-Test: keep\r\n"
                                     "YouTube-Restrict: Strict\r\nConnection: close\r\n\r\n");
    CHECK_STR(req(moderate, "POST /youtubei/v1/player HTTP/1.1\r\nHost: youtubei.googleapis.com\r\n"
                            "Content-Length: 2\r\n\r\n", &b),
              "POST /youtubei/v1/player HTTP/1.1\r\nHost: youtubei.googleapis.com\r\nContent-Length: 2\r\n"
              "YouTube-Restrict: Moderate\r\nConnection: close\r\n\r\n");
    hdr_policy_free(strict);
    hdr_policy_free(moderate);
}

int main(void)
{
    youtube_restrict();
    response_body();
    policy();
    self_via();
    elite();
    request();
    body();
    response();
    upgrade();
    return T_DONE();
}
