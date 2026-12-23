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
    /* target_auth: a request addressed to a proxy (CONNECT, absolute-form), its port the target's even where Host names
     * another (a transparent listener catching it on its way to a proxy counts that port, not the proxy's) */
    CHECK(r.target_auth);
    CHECK_EQ(P("CONNECT tunnel.example:443 HTTP/1.1\r\nHost: tunnel.example:3910\r\n\r\n"), HTTP_HOST_OK);
    CHECK(r.target_auth); CHECK_EQ(r.port, 443);
    CHECK_EQ(P("GET http://abs.example/x HTTP/1.1\r\nHost: abs.example\r\n\r\n"), HTTP_HOST_OK);
    CHECK(r.target_auth); CHECK_EQ(r.port, 0);
    CHECK_EQ(P("GET http://abs.example:8080/x HTTP/1.1\r\nHost: abs.example:8080\r\n\r\n"), HTTP_HOST_OK);
    CHECK(r.target_auth); CHECK_EQ(r.port, 8080);
    CHECK_EQ(P("GET /x HTTP/1.1\r\nHost: origin.example:8080\r\n\r\n"), HTTP_HOST_OK);
    CHECK(!r.target_auth); CHECK_EQ(r.port, 8080);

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

    /* requests http_host_parse does not read that a server may: refused by the caller */
#define L(s) http_request_like((const uint8_t *)(s), strlen(s))
    CHECK_EQ(L("\r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("get / HTTP/1.1\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("get / HTTP/1.1"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET_X / HTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("ADMIN-GET / HTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("ABCDEFGHIJKLMNOPQ / HTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/1.1\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/1.1 \r\n"), HTTP_LIKE_YES);
    CHECK_EQ(P("GET / HTTP/1.1\nHost: a\r\n\r\n"), HTTP_HOST_NOT_HTTP);   /* why the caller asks */
    CHECK_EQ(L("GET_X /secret"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("hello there"), HTTP_LIKE_NO);
    CHECK_EQ(L("ge"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("x"), HTTP_LIKE_NO);
    CHECK_EQ(L("xy"), HTTP_LIKE_NO);
    CHECK_EQ(L("get /"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("get hT"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET_X"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), HTTP_LIKE_NO);
    CHECK_EQ(L("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n"), HTTP_LIKE_NO);
    CHECK_EQ(L("EHLO mail.example\r\n"), HTTP_LIKE_NO);
    CHECK_EQ(L("PING\r\n"), HTTP_LIKE_NO);
    CHECK_EQ(L("\x16\x03\x01"), HTTP_LIKE_NO);
    CHECK_EQ(L(""), HTTP_LIKE_NO);
    CHECK_EQ(L("x HTTP/1.1"), HTTP_LIKE_YES);
    CHECK_EQ(L("x\n HTTP/1.1"), HTTP_LIKE_NO);         /* after the first line: another protocol */
    /* a tab or other whitespace as a separator: servers that split the request line on any
     * whitespace (Python's http.server: str.split() of the latin-1 line) read it, titer does not */
    CHECK_EQ(P("GET\t/\tHTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_HOST_NOT_HTTP);   /* why the caller asks */
    CHECK_EQ(L("GET\t/\tHTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET\t/ HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / \tHTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET /\tHTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET  /  HTTP/1.1\r\n"), HTTP_LIKE_YES);
    {
        static const uint8_t ws[] = { '\t', 0x0b, 0x0c, 0x1c, 0x1d, 0x1e, 0x1f, 0x85, 0xa0 };
        for (size_t k = 0; k < sizeof ws; k++) {
            uint8_t b[32];
            int bl = snprintf((char *)b, sizeof b, "GET%c/%cHTTP/1.1\r\n", ws[k], ws[k]);
            CHECK_EQ(http_request_like(b, (size_t)bl), HTTP_LIKE_YES);
            bl = snprintf((char *)b, sizeof b, "%cGET / HTTP/1.1\r\n", ws[k]);
            CHECK_EQ(http_request_like(b, (size_t)bl), HTTP_LIKE_YES);   /* dropped before the method */
            b[0] = ws[k];
            CHECK_EQ(http_request_like(b, 1), HTTP_LIKE_MAYBE);
        }
    }
    CHECK_EQ(L(" GET / HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("  \r\nGET / HTTP/1.1\r\n"), HTTP_LIKE_YES);   /* CR is a separator too */
    CHECK_EQ(L(" \nGET / HTTP/1.1\r\n"), HTTP_LIKE_YES);       /* a blank line first */
    CHECK_EQ(L(" GE"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET\t/"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET\t"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET\t\thtt"), HTTP_LIKE_MAYBE);
    /* still other protocols */
    CHECK_EQ(L("hello\tthere"), HTTP_LIKE_NO);
    CHECK_EQ(L(" hello there"), HTTP_LIKE_NO);
    CHECK_EQ(L("GET\tHTTP/1.1"), HTTP_LIKE_YES);             /* a method and a version: read by a server as such */
    CHECK_EQ(L("\x1f\x8b\x08"), HTTP_LIKE_NO);
    /* versions other than HTTP/1.x and the HTTP/0.9 form, read by Python's http.server with the
     * Host after them */
    CHECK_EQ(P("GET / HTTP/01.1\r\nHost: a\r\n\r\n"), HTTP_HOST_NOT_HTTP);   /* why the caller asks */
    CHECK_EQ(L("GET / HTTP/01.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/0.9\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/001.0000\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / http/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/2.0\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET /\vHTTP/2.0\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET / HTTP/0"), HTTP_LIKE_YES);              /* the version's word is there already */
    CHECK_EQ(L("GET / HTTP"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET /\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET\t/x\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET foo \r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("GET a b\r\n"), HTTP_LIKE_NO);                /* three words without a version: refused by servers */
    CHECK_EQ(L("POST /x\r\n"), HTTP_LIKE_NO);                /* HTTP/0.9 is GET only */
    CHECK_EQ(L("get /x\r\n"), HTTP_LIKE_NO);
    /* a method without lower-case letters and any target: the line is read to its end */
    CHECK_EQ(L("POST foo"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("GET foo"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("EHLO mail.example"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("POST foo HTTP/1.1\r\nHost: a\r\n\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("get foo"), HTTP_LIKE_NO);                    /* lower-case words stay another protocol */
    CHECK_EQ(L("Get foo"), HTTP_LIKE_NO);
    /* the HTTP/2 preface stays another protocol, and only it */
    CHECK_EQ(L("PRI * HTTP/2"), HTTP_LIKE_MAYBE);
    CHECK_EQ(L("PRI * HTTP/2.0\r\n"), HTTP_LIKE_NO);
    CHECK_EQ(L("PRI * HTTP/1.1\r\n"), HTTP_LIKE_YES);
    CHECK_EQ(L("PRI / HTTP/2.0\r\n"), HTTP_LIKE_YES);               /* gzip: 0x1f then a byte that is no method */
#undef L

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
