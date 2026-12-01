/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * 'via' handshakes (chain.c) against byte strings written from RFC 1928 and RFC 9110
 * 9.3.6, and the ClientHello of "tls" health checks, read back by titer's own
 * independently tested ClientHello parser.
 */
#include <arpa/inet.h>
#include <stdlib.h>
#include "t.h"
#include "chain.h"
#include "health.h"
#include "tls_hello.h"

static struct sockaddr_storage ip(const char *s, uint16_t port)
{
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof ss);
    struct sockaddr_in *a4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, s, &a4->sin_addr) == 1) {
        a4->sin_family = AF_INET;
        a4->sin_port = htons(port);
    } else {
        inet_pton(AF_INET6, s, &a6->sin6_addr);
        a6->sin6_family = AF_INET6;
        a6->sin6_port = htons(port);
    }
    return ss;
}

#define MEMEQ(buf, n, lit) do { t_total++; if ((n) != sizeof(lit) - 1 || memcmp(buf, lit, sizeof(lit) - 1)) { \
    t_fail++; fprintf(stderr, "%s:%d: bytes differ (length %zu, want %zu)\n", __FILE__, __LINE__, (size_t)(n), \
    sizeof(lit) - 1); } } while (0)

static void socks5(void)
{
    /* proves: F-VIA-SOCKS5 */
    uint8_t b[CHAIN_REQ_MAX];
    MEMEQ(b, chain_socks5_greeting(b), "\x05\x01\x00");
    CHECK_EQ(chain_socks5_method((const uint8_t *)"", 0), CHAIN_MORE);
    CHECK_EQ(chain_socks5_method((const uint8_t *)"\x05", 1), CHAIN_MORE);
    CHECK_EQ(chain_socks5_method((const uint8_t *)"\x05\x00", 2), CHAIN_OK);
    CHECK_EQ(chain_socks5_method((const uint8_t *)"\x05\xff", 2), CHAIN_BAD);   /* no acceptable method */
    CHECK_EQ(chain_socks5_method((const uint8_t *)"\x05\x02", 2), CHAIN_BAD);   /* user/password: not offered */
    CHECK_EQ(chain_socks5_method((const uint8_t *)"\x04\x00", 2), CHAIN_BAD);
    /* every second byte but 0 is refused */
    int bad = 0;
    for (int v = 1; v < 256; v++) {
        uint8_t m[2] = { 5, (uint8_t)v };
        bad += chain_socks5_method(m, 2) == CHAIN_BAD;
    }
    CHECK_EQ(bad, 255);

    struct sockaddr_storage v4 = ip("192.0.2.7", 443), v6 = ip("2001:db8::1", 8443);
    chain_target t = { .host = "www.example.com", .ip = &v4, .port = 443 };
    MEMEQ(b, chain_socks5_request(&t, b, sizeof b), "\x05\x01\x00\x03\x0fwww.example.com\x01\xbb");
    t.host = NULL;
    MEMEQ(b, chain_socks5_request(&t, b, sizeof b), "\x05\x01\x00\x01\xc0\x00\x02\x07\x01\xbb");
    t.host = "";                                    /* empty name: the address */
    MEMEQ(b, chain_socks5_request(&t, b, sizeof b), "\x05\x01\x00\x01\xc0\x00\x02\x07\x01\xbb");
    t.ip = &v6;
    t.port = 8443;
    MEMEQ(b, chain_socks5_request(&t, b, sizeof b),
          "\x05\x01\x00\x04\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x20\xfb");
    t.ip = NULL;
    CHECK_EQ(chain_socks5_request(&t, b, sizeof b), 0);
    char name[300];
    memset(name, 'a', sizeof name);
    name[255] = '\0';
    t.host = name;
    CHECK_EQ(chain_socks5_request(&t, b, sizeof b), 4 + 1 + 255 + 2);
    CHECK_EQ(b[4], 255);
    name[255] = 'a';
    name[256] = '\0';
    CHECK_EQ(chain_socks5_request(&t, b, sizeof b), 0);
    t.host = "x";
    CHECK_EQ(chain_socks5_request(&t, b, 261), 0);   /* the buffer must hold the largest request */
    CHECK(chain_socks5_request(&t, b, 262) > 0);

    /* replies */
    static const uint8_t ok4[] = { 5, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90 };
    static const uint8_t ok6[] = { 5, 0, 0, 4, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 80 };
    static const uint8_t okn[] = { 5, 0, 0, 3, 3, 'a', 'b', 'c', 0, 80 };
    int code;
    for (size_t n = 0; n < 5; n++)
        CHECK_EQ(chain_socks5_reply_len(ok4, n), 0);
    CHECK_EQ(chain_socks5_reply_len(ok4, 5), 10);
    CHECK_EQ(chain_socks5_reply_len(ok6, 5), 22);
    CHECK_EQ(chain_socks5_reply_len(okn, 5), 10);
    CHECK_EQ(chain_socks5_reply(ok4, 10, &code), CHAIN_OK);
    CHECK_EQ(code, 0);
    CHECK_EQ(chain_socks5_reply(ok6, 22, &code), CHAIN_OK);
    CHECK_EQ(chain_socks5_reply(okn, 10, &code), CHAIN_OK);
    CHECK_EQ(chain_socks5_reply(ok4, 9, &code), CHAIN_BAD);       /* not the announced length */
    for (size_t n = 0; n < 5; n++) {                              /* too short to tell: never OK */
        CHECK_EQ(chain_socks5_reply(ok4, n, &code), CHAIN_BAD);
        CHECK_EQ(code, 0);
    }
    CHECK_EQ(code, 0);
    uint8_t r[22];
    memcpy(r, ok4, 10);
    for (int c = 1; c <= 8; c++) {
        r[1] = (uint8_t)c;
        CHECK_EQ(chain_socks5_reply(r, 10, &code), CHAIN_BAD);
        CHECK_EQ(code, c);
    }
    r[1] = 0;
    r[0] = 4;
    CHECK_EQ(chain_socks5_reply_len(r, 5), -1);                   /* version */
    r[0] = 5;
    r[2] = 1;
    CHECK_EQ(chain_socks5_reply_len(r, 5), -1);                   /* reserved byte */
    r[2] = 0;
    int atyp_ok = 0;
    for (int a = 0; a < 256; a++) {
        r[3] = (uint8_t)a;
        atyp_ok += chain_socks5_reply_len(r, 5) > 0;
    }
    CHECK_EQ(atyp_ok, 3);                                         /* 1, 3 and 4 */
    r[3] = 3;
    r[4] = 0;
    CHECK_EQ(chain_socks5_reply_len(r, 5), -1);                   /* empty name */
    r[4] = 255;
    CHECK_EQ(chain_socks5_reply_len(r, 5), 4 + 1 + 255 + 2);
}

static void http(void)
{
    /* proves: F-VIA-HTTP */
    uint8_t b[CHAIN_REQ_MAX];
    struct sockaddr_storage v4 = ip("192.0.2.7", 443), v6 = ip("2001:db8::1", 8443);
    chain_target t = { .host = "www.example.com", .ip = &v4, .port = 443 };
    MEMEQ(b, chain_http_request(&t, NULL, NULL, b, sizeof b),
          "CONNECT www.example.com:443 HTTP/1.1\r\nHost: www.example.com:443\r\n\r\n");
    t.host = NULL;
    MEMEQ(b, chain_http_request(&t, NULL, NULL, b, sizeof b), "CONNECT 192.0.2.7:443 HTTP/1.1\r\nHost: 192.0.2.7:443\r\n\r\n");
    t.ip = &v6;
    t.port = 8443;
    MEMEQ(b, chain_http_request(&t, NULL, NULL, b, sizeof b),
          "CONNECT [2001:db8::1]:8443 HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n");
    t.ip = NULL;
    CHECK_EQ(chain_http_request(&t, NULL, NULL, b, sizeof b), 0);
    /* proves: F-SELF-VIA */
    t.host = "www.example.com";
    MEMEQ(b, chain_http_request(&t, NULL, "titer-1", b, sizeof b),
          "CONNECT www.example.com:8443 HTTP/1.1\r\nHost: www.example.com:8443\r\nVia: 1.1 titer-1\r\n\r\n");
    MEMEQ(b, chain_http_request(&t, "", "titer-1", b, sizeof b),
          "CONNECT www.example.com:8443 HTTP/1.1\r\nHost: www.example.com:8443\r\nVia: 1.1 titer-1\r\n\r\n");
    MEMEQ(b, chain_http_request(&t, "1.0 a, 1.1 b (c)", "titer-1", b, sizeof b),
          "CONNECT www.example.com:8443 HTTP/1.1\r\nHost: www.example.com:8443\r\nVia: 1.0 a, 1.1 b (c), 1.1 titer-1\r\n\r\n");
    t.host = NULL;
    char name[300];
    memset(name, 'a', sizeof name);
    name[253] = '\0';
    t.host = name;
    CHECK(chain_http_request(&t, NULL, NULL, b, sizeof b) > 0);
    CHECK_EQ(chain_http_request(&t, NULL, NULL, b, 40), 0);                   /* too small: nothing, not a cut request */
    /* the exact room: the request and its terminating NUL */
    t.host = "a.example";
    t.port = 443;
    size_t full = chain_http_request(&t, NULL, NULL, b, sizeof b);
    CHECK_EQ(full, strlen("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n"));
    CHECK_EQ(chain_http_request(&t, NULL, NULL, b, full + 1), full);
    CHECK_EQ(chain_http_request(&t, NULL, NULL, b, full), 0);
    /* an authority of 299 characters fits the 300-byte buffer, one of 300 does not */
    memset(name, 'b', sizeof name);
    name[295] = '\0';                                             /* 295 + ":443" = 299 */
    t.host = name;
    uint8_t big[1024];                                            /* room for the request itself */
    CHECK_EQ(chain_http_request(&t, NULL, NULL, big, sizeof big), 8 + 299 + 11 + 6 + 299 + 4);
    char via[64];                                                 /* the longest proxy_name fits CHAIN_REQ_MAX */
    memset(via, 'v', 63);
    via[63] = '\0';
    CHECK_EQ(chain_http_request(&t, NULL, via, b, sizeof b), 8 + 299 + 11 + 6 + 299 + 2 + 9 + 63 + 2 + 2);
    char prior[1024];                                             /* and before it the longest prior Via list */
    memset(prior, 'p', 1023);
    prior[1023] = '\0';
    CHECK_EQ(chain_http_request(&t, prior, via, b, sizeof b), 8 + 299 + 11 + 6 + 299 + 2 + 5 + 1023 + 2 + 4 + 63 + 2 + 2);
    CHECK_EQ(chain_http_request(&t, prior, NULL, big, sizeof big), 8 + 299 + 11 + 6 + 299 + 4);   /* no Via: none */
    name[295] = 'b';
    name[296] = '\0';                                             /* 300: refused, not cut */
    CHECK_EQ(chain_http_request(&t, NULL, NULL, big, sizeof big), 0);

    const char *h = "HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\nDATA";
    size_t hl = strlen(h);
    CHECK_EQ(chain_http_head_end((const uint8_t *)h, hl), hl - 4);
    for (size_t n = 0; n < hl - 4; n++)
        CHECK_EQ(chain_http_head_end((const uint8_t *)h, n), 0);
    CHECK_EQ(chain_http_head_end((const uint8_t *)"\r\n\r\n", 4), 4);
    CHECK_EQ(chain_http_head_end((const uint8_t *)"a\n\r\n\r", 5), 0);
    CHECK_EQ(chain_http_head_end((const uint8_t *)"a\r\n\n", 4), 0);               /* bare LF is not the end */
    int st;
    static const struct { const char *s; int rc, status; } R[] = {
        { "HTTP/1.1 200 Connection established\r\n\r\n", CHAIN_OK, 200 },
        { "HTTP/1.0 200 OK\r\n\r\n", CHAIN_OK, 200 },
        { "HTTP/1.1 200\r\n\r\n", CHAIN_OK, 200 },
        { "HTTP/1.1 299 x\r\n\r\n", CHAIN_OK, 299 },
        { "HTTP/1.1 204 x\r\n\r\n", CHAIN_OK, 204 },
        { "HTTP/1.1 199 x\r\n\r\n", CHAIN_BAD, 199 },
        { "HTTP/1.1 300 x\r\n\r\n", CHAIN_BAD, 300 },
        { "HTTP/1.1 403 Forbidden\r\n\r\n", CHAIN_BAD, 403 },
        { "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", CHAIN_BAD, 407 },
        { "HTTP/1.1 502 Bad Gateway\r\n\r\n", CHAIN_BAD, 502 },
        { "HTTP/1.1 999 x\r\n\r\n", CHAIN_BAD, 999 },
        { "HTTP/1.1 099 x\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/1.2 200 x\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/2 200 x\r\n\r\n\r\n", CHAIN_BAD, 0 },
        { "http/1.1 200 x\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/1.1  200 x\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/1.1 20 x\r\n\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/1.1 2000 x\r\n\r\n", CHAIN_BAD, 0 },
        { "HTTP/1.1 2x0 x\r\n\r\n", CHAIN_BAD, 0 },
        { "SSH-2.0-OpenSSH\r\n\r\n", CHAIN_BAD, 0 },
    };
    for (size_t i = 0; i < sizeof R / sizeof R[0]; i++) {
        int rc = chain_http_reply((const uint8_t *)R[i].s, strlen(R[i].s), &st);
        CHECK(rc == R[i].rc || (fprintf(stderr, "  '%s': rc %d\n", R[i].s, rc), 0));
        CHECK(st == R[i].status || (fprintf(stderr, "  '%s': status %d\n", R[i].s, st), 0));
    }
}

static void hello(void)
{
    /* proves: F-HEALTH-TLS */
    uint8_t b[600];
    tls_hello th;
    size_t n = health_client_hello("api.example.com", b, sizeof b);
    CHECK(n > 0);
    CHECK_EQ(tls_hello_parse(b, n, &th), TLS_HELLO_OK);
    CHECK(th.sni_valid);
    CHECK_STR(th.sni, "api.example.com");
    CHECK_EQ(th.best_version, 0x0304);
    CHECK(!th.has_alpn);
    for (size_t k = 1; k < n; k++)                     /* each prefix is incomplete, never wrong */
        CHECK_EQ(tls_hello_parse(b, k, &th), TLS_HELLO_MORE);
    n = health_client_hello(NULL, b, sizeof b);
    CHECK_EQ(tls_hello_parse(b, n, &th), TLS_HELLO_OK);
    CHECK(!th.sni_valid);
    CHECK_EQ(health_client_hello(NULL, b, n - 1), 0);  /* too small: nothing */
    CHECK_EQ(health_client_hello(NULL, b, n), n);
    char name[260];
    memset(name, 'a', sizeof name);
    for (int i = 63; i < 253; i += 64)
        name[i] = '.';
    name[253] = '\0';
    n = health_client_hello(name, b, sizeof b);
    CHECK_EQ(tls_hello_parse(b, n, &th), TLS_HELLO_OK);
    CHECK_STR(th.sni, name);
    name[253] = 'a';
    name[254] = '\0';
    CHECK_EQ(health_client_hello(name, b, sizeof b), 0);
}

int main(void)
{
    socks5();
    http();
    hello();
    return T_DONE();
}
