/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdlib.h>
#include "t.h"
#include "http_host.h"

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

int main(void)
{
    /* proves: F-HTTP-HOST F-HTTP-STRICT F-HTTP-LIMIT */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: Example.COM\r\nAccept: */*\r\n\r\nbody"), HTTP_HOST_OK);
    CHECK(r.host_valid); CHECK_STR(r.host, "example.com"); CHECK_EQ(r.port, 0);
    CHECK_STR(r.method, "GET");
    CHECK_EQ(r.head_len, strlen("GET / HTTP/1.1\r\nHost: Example.COM\r\nAccept: */*\r\n\r\n"));

    CHECK_EQ(P("POST /x HTTP/1.0\r\nhOsT:\t a.b:8080 \r\n\r\n"), HTTP_HOST_OK);
    CHECK_STR(r.host, "a.b"); CHECK_EQ(r.port, 8080);

    /* absolute-form target wins over Host (RFC 9112 3.2.2) */
    CHECK_EQ(P("GET http://real.example/p?q HTTP/1.1\r\nHost: other\r\n\r\n"), HTTP_HOST_OK);
    CHECK_STR(r.host, "real.example");
    CHECK(r.host_differs);                      /* refused on all but proxy listeners */
    CHECK_EQ(P("GET http://real.example/p?q HTTP/1.1\r\nHost: Real.Example\r\n\r\n"), HTTP_HOST_OK);
    CHECK(!r.host_differs);
    CHECK_EQ(P("CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:443\r\n\r\n"), HTTP_HOST_OK);
    CHECK_STR(r.host, "tunnel.example"); CHECK_EQ(r.port, 443);

    /* IP literal and missing Host: valid request, no hostname */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: [::1]:80\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET / HTTP/1.0\r\n\r\n"), HTTP_HOST_OK); CHECK(!r.host_valid);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"), HTTP_HOST_OK);

    /* incomplete */
    CHECK_EQ(P(""), HTTP_HOST_MORE);
    CHECK_EQ(P("GE"), HTTP_HOST_MORE);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a"), HTTP_HOST_MORE);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a\r\n"), HTTP_HOST_MORE);

    /* not HTTP */
    CHECK_EQ(P("\x16\x03\x01"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("get / HTTP/1.1\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("GET / HTTP/2.0\r\n\r\n"), HTTP_HOST_NOT_HTTP);
    CHECK_EQ(P("AAAAAAAAAAAAAAAAAAAAAAAAAAAA"), HTTP_HOST_NOT_HTTP);

    /* smuggling-shaped input is rejected */
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost : a\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nX: y\r\n folded\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\nHost: a\n\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: user@a\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:99999\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET / HTTP/1.1\r\nHost: a:0\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET  / HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("GET x HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);
    CHECK_EQ(P("CONNECT a HTTP/1.1\r\n\r\n"), HTTP_HOST_MALFORMED);

    /* header block larger than max */
    char big[9000];
    memcpy(big, "GET / HTTP/1.1\r\nX: ", 19);
    memset(big + 19, 'a', sizeof big - 20);
    big[sizeof big - 1] = '\0';
    CHECK_EQ(P(big), HTTP_HOST_TOO_BIG);

    /* proves: F-SELF-VIA */
    CHECK(http_via_name_ok("titer-0a1b2c3d") && http_via_name_ok("edge.1_a") && http_via_name_ok("x"));
    CHECK(!http_via_name_ok("") && !http_via_name_ok("a b") && !http_via_name_ok("a,b") && !http_via_name_ok("a:1"));
    CHECK(!http_via_name_ok("(a)") && !http_via_name_ok("a\"b"));
    char nm[80];
    memset(nm, 'n', sizeof nm);
    nm[63] = '\0';
    CHECK(http_via_name_ok(nm));
    nm[63] = 'n';
    nm[64] = '\0';
    CHECK(!http_via_name_ok(nm));
#define VH(h, n) http_via_has((const uint8_t *)(h), strlen(h), (n))
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.1 me\r\n\r\n", "me"));
    CHECK(VH("GET / HTTP/1.1\r\nvIA:1.0 ME\r\n\r\n", "me"));                    /* names and tokens without case */
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.0 a, 1.1 b (x, y), HTTP/1.1 me:3910\r\n\r\n", "me:3910"));
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.1 a (c), 1.1 me (titer)\r\n\r\n", "me"));
    CHECK(VH("GET / HTTP/1.1\r\nHost: h\r\nVia: 1.1 a\r\nX: y\r\nVia: 1.1 me\r\n\r\n", "me"));  /* a second field */
    CHECK(VH("CONNECT h:443 HTTP/1.1\r\nHost: h:443\r\nVia: 1.1 me\r\n\r\n", "me"));
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.1\tme\t\r\n\r\n", "me"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 mex, 1.1 xme, 1.1 m\r\n\r\n", "me"));  /* whole tokens only */
    CHECK(!VH("GET / HTTP/1.1\r\nVia: me\r\n\r\n", "me"));                       /* a protocol, not received-by */
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 a (1.1 me), 1.1 b (x\\) 1.1 me)\r\n\r\n", "me"));   /* in comments */
    CHECK(!VH("GET / HTTP/1.1\r\nX-Via: 1.1 me\r\nVias: 1.1 me\r\nReferer: 1.1 me\r\n\r\n", "me"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia:\r\n\r\n", "me") && !VH("GET / HTTP/1.1\r\n\r\n", "me"));
    CHECK(!VH("GET /?Via:1.1+me HTTP/1.1\r\n\r\n", "me"));                       /* the request line is no field */
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 me\r\n\r\n", ""));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1\r\n\r\n", ""));                    /* an empty name never matches */
    /* every character class at its bounds */
    CHECK(http_via_name_ok("aAzZ09.-_") && http_via_name_ok("z") && http_via_name_ok("Z") && http_via_name_ok("9"));
    CHECK(http_via_name_ok("a") && http_via_name_ok("A") && http_via_name_ok("0"));
    CHECK(!http_via_name_ok("`") && !http_via_name_ok("{") && !http_via_name_ok("@") && !http_via_name_ok("[") &&
          !http_via_name_ok("/") && !http_via_name_ok(":"));
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.1 AZ\r\n\r\n", "az") && VH("GET / HTTP/1.1\r\nVia: 1.1 az\r\n\r\n", "AZ"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 @[\r\n\r\n", "`{"));         /* only letters fold */
    /* the rest of an entry is skipped: a comment, or words after received-by */
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 a (1.1 me x)\r\n\r\n", "me"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 a 1.1 me\r\n\r\n", "me"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 a (xx, 1.1 me y)\r\n\r\n", "me"));
    CHECK(VH("GET / HTTP/1.1\r\nVia: 1.1 a (x (y) z), 1.1 me\r\n\r\n", "me"));   /* nested comments end */
    /* heads that http_host_parse would not pass: no line end, no end of the head */
    CHECK(!http_via_has((const uint8_t *)"abcdef", 6, "me"));
    CHECK(!VH("GET / HTTP/1.1\r\nVia: 1.1 me", "me"));
    CHECK(!http_via_has((const uint8_t *)"\r\n\r\n", 4, "me") && !http_via_has((const uint8_t *)"", 0, "me"));
    char v[HTTP_VIA_MAX];
#define VC(h) http_via_collect((const uint8_t *)(h), strlen(h), v)
    CHECK(VC("GET / HTTP/1.1\r\nHost: h\r\n\r\n") == 0 && !v[0]);
    CHECK(VC("GET / HTTP/1.1\r\nVia:  1.0 a , 1.1 b\t\r\nX: 1\r\nvia:1.1 c (x)\r\nVia:\r\nVIA: \r\n\r\n") == 0);
    CHECK_STR(v, "1.0 a , 1.1 b, 1.1 c (x)");
    CHECK(VC("GET /Via:1.1 x HTTP/1.1\r\nX-Via: 1.1 y\r\n\r\n") == 0 && !v[0]);
    static char lv[2200];
    /* one field of n bytes, or two of n and m: joined, they must fit in 1023 bytes and the NUL */
#define VL(n, m) (sprintf(lv, "GET / HTTP/1.1\r\nVia: %.*s\r\n%s%.*s%s\r\n", (n), A, (m) ? "Via: " : "", (m), A, \
                          (m) ? "\r\n" : ""), VC(lv))
    static char A[1100];
    memset(A, 'a', sizeof A - 1);
    CHECK(VL(1023, 0) == 0 && strlen(v) == 1023);
    CHECK(VL(1024, 0) == -1);                                   /* one more: refused, never cut */
    CHECK(VL(1000, 21) == 0 && strlen(v) == 1023 && !memcmp(v + 1000, ", a", 3));
    CHECK(VL(1000, 22) == -1);
    return T_DONE();
}
