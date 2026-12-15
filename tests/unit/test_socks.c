/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The SOCKS5 server's messages (socks.c): the greeting and the method chosen, RFC 1929
 * user/password, requests with IPv4, IPv6 and names, what is refused and with which reply code,
 * messages that are not complete yet, and the reply; SOCKS 4 and 4a requests (every version byte,
 * the user-id and name limits on both sides, what is refused) and their reply.
 */
#include <arpa/inet.h>
#include "t.h"
#include "socks.h"
#include "util.h"

#define B(...) (const uint8_t[]){ __VA_ARGS__ }, sizeof((const uint8_t[]){ __VA_ARGS__ })

static void greeting(void)
{
    /* proves: F-SOCKS */
    uint8_t m = 0x55;
    CHECK(sk_greeting(B(5, 1, 0), false, &m) == 3 && m == 0);
    CHECK(sk_greeting(B(5, 2, 0, 2), true, &m) == 4 && m == 2);
    CHECK(sk_greeting(B(5, 2, 2, 0), false, &m) == 4 && m == 0);
    CHECK(sk_greeting(B(5, 1, 0), true, &m) == 3 && m == 0xff);       /* login needed, not offered */
    CHECK(sk_greeting(B(5, 1, 2), false, &m) == 3 && m == 0xff);
    CHECK(sk_greeting(B(5, 3, 1, 3, 2), true, &m) == 5 && m == 2);    /* last method */
    m = 0x55;
    CHECK(sk_greeting(B(5, 2, 0), false, &m) == SK_MORE && m == 0x55);
    CHECK(sk_greeting(B(5), false, &m) == SK_MORE);
    CHECK(sk_greeting(NULL, 0, false, &m) == SK_MORE);
    CHECK(sk_greeting(B(4), false, &m) == SK_BAD);                    /* SOCKS4 */
    CHECK(sk_greeting(B(4, 1, 0), false, &m) == SK_BAD);
    CHECK(sk_greeting(B(5, 0), false, &m) == SK_BAD);                 /* no methods */
    CHECK(sk_greeting(B(0x16, 3, 1), false, &m) == SK_BAD);           /* TLS to a SOCKS port */
    uint8_t g[257] = { 5, 255 };
    for (int i = 0; i < 255; i++)
        g[2 + i] = (uint8_t)(i == 254 ? 2 : 0x80);
    CHECK(sk_greeting(g, sizeof g, true, &m) == 257 && m == 2);
    CHECK(sk_greeting(g, sizeof g - 1, true, &m) == SK_MORE);
}

static void login(void)
{
    char u[PX_USER_MAX], p[PX_PASS_MAX];
    CHECK(sk_login(B(1, 3, 'b', 'o', 'b', 2, 's', '3'), u, p) == 8 && !strcmp(u, "bob") && !strcmp(p, "s3"));
    CHECK(sk_login(B(1, 1, 'a', 1, 'b'), u, p) == 5 && !strcmp(u, "a") && !strcmp(p, "b"));
    CHECK(sk_login(B(1, 3, 'b', 'o', 'b', 2, 's'), u, p) == SK_MORE);
    CHECK(sk_login(B(1, 3, 'b', 'o', 'b'), u, p) == SK_MORE);
    CHECK(sk_login(B(1, 3, 'b'), u, p) == SK_MORE);
    CHECK(sk_login(B(1), u, p) == SK_MORE);
    CHECK(sk_login(B(5, 1, 'a', 1, 'b'), u, p) == SK_BAD);            /* version 1 only */
    CHECK(sk_login(B(2), u, p) == SK_BAD);
    CHECK(sk_login(B(1, 0, 1, 'b'), u, p) == SK_BAD);                 /* empty name */
    CHECK(sk_login(B(1, 0), u, p) == SK_BAD);                         /* known as soon as it is there */
    CHECK(sk_login(B(1, 1, 'a', 0), u, p) == SK_BAD);                 /* empty password */
    /* a NUL inside, or longer than any user: consumed, and cannot match */
    str_copy(u, "x"); str_copy(p, "y");
    CHECK(sk_login(B(1, 3, 'b', 0, 'b', 1, 'p'), u, p) == 7 && !u[0] && !p[0]);
    str_copy(u, "x"); str_copy(p, "y");
    CHECK(sk_login(B(1, 1, 'a', 2, 'p', 0), u, p) == 6 && !u[0] && !p[0]);
    uint8_t l[3 + 255 + 1] = { 1, 63 };
    memset(l + 2, 'u', 63);
    l[65] = 1;
    l[66] = 'p';
    CHECK(sk_login(l, 67, u, p) == 67 && strlen(u) == 63 && !strcmp(p, "p"));   /* longest name */
    l[1] = 64;
    memset(l + 2, 'u', 64);
    l[66] = 1;
    l[67] = 'p';
    CHECK(sk_login(l, 68, u, p) == 68 && !u[0] && !p[0]);
    l[1] = 1;
    l[3] = 127;
    memset(l + 4, 'p', 127);
    CHECK(sk_login(l, 131, u, p) == 131 && !strcmp(u, "u") && strlen(p) == 127);  /* longest password */
    l[3] = 128;
    memset(l + 4, 'p', 128);
    CHECK(sk_login(l, 132, u, p) == 132 && !u[0] && !p[0]);
    CHECK(sk_login(l, 131, u, p) == SK_MORE);
}

static void request(void)
{
    sk_req q;
    CHECK(sk_request(B(5, 1, 0, 1, 192, 0, 2, 7, 0x01, 0xbb), &q) == 10);
    CHECK(q.cmd == 1 && q.is_ip && !strcmp(q.target, "192.0.2.7") && q.port == 443);
    CHECK(sk_request(B(5, 1, 0, 4, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x20, 0xfb), &q) == 22);
    CHECK(q.is_ip && !strcmp(q.target, "2001:db8::1") && q.port == 8443);
    CHECK(sk_request(B(5, 1, 0, 3, 9, 'W', 'w', 'w', '.', 'E', 'x', '.', 'C', 'o', 0, 80), &q) == 16);
    CHECK(!q.is_ip && !strcmp(q.target, "www.ex.co") && q.port == 80);
    CHECK(sk_request(B(5, 3, 0, 1, 0, 0, 0, 0, 0, 0), &q) == 10 && q.cmd == 3 && q.port == 0);   /* UDP: port 0 allowed */
    /* not complete yet */
    CHECK(sk_request(B(5, 1, 0, 1, 192, 0, 2, 7, 0x01), &q) == SK_MORE);
    CHECK(sk_request(B(5, 1, 0, 3, 9, 'w', 'w', 'w', '.', 'e', 'x', '.', 'c', 'o', 0), &q) == SK_MORE);
    CHECK(sk_request(B(5, 1, 0, 3), &q) == SK_MORE);
    CHECK(sk_request(B(5), &q) == SK_MORE);
    CHECK(sk_request(NULL, 0, &q) == SK_MORE);
    /* refused, and the code the client gets */
    CHECK(sk_request(B(4, 1, 0, 1, 1, 2, 3, 4, 0, 80), &q) == SK_BAD && q.reply == SK_FAIL);
    CHECK(sk_request(B(4), &q) == SK_BAD);
    CHECK(sk_request(B(5, 1, 1, 1, 1, 2, 3, 4, 0, 80), &q) == SK_BAD && q.reply == SK_FAIL);    /* RSV */
    CHECK(sk_request(B(5, 2, 0, 1, 1, 2, 3, 4, 0, 80), &q) == SK_BAD && q.reply == SK_CMD_UNSUPPORTED);  /* BIND */
    CHECK(sk_request(B(5, 0, 0, 1, 1, 2, 3, 4, 0, 80), &q) == SK_BAD && q.reply == SK_CMD_UNSUPPORTED);
    CHECK(sk_request(B(5, 1, 0, 2, 1, 2, 3, 4, 0, 80), &q) == SK_BAD && q.reply == SK_ATYP_UNSUPPORTED);
    CHECK(sk_request(B(5, 1, 0, 5, 1), &q) == SK_BAD && q.reply == SK_ATYP_UNSUPPORTED);
    CHECK(sk_request(B(5, 1, 0, 1, 1, 2, 3, 4, 0, 0), &q) == SK_BAD && q.reply == SK_HOST_UNREACH);    /* port 0 */
    CHECK(sk_request(B(5, 1, 0, 3, 0, 0, 80), &q) == SK_BAD && q.reply == SK_HOST_UNREACH);           /* empty name */
    CHECK(sk_request(B(5, 1, 0, 3, 3, 'a', '.', '.', 0, 80), &q) == SK_BAD && q.reply == SK_HOST_UNREACH);
    CHECK(sk_request(B(5, 1, 0, 3, 3, 'a', 0, 'b', 0, 80), &q) == SK_BAD && q.reply == SK_HOST_UNREACH);
    uint8_t r[4 + 1 + 255 + 2] = { 5, 1, 0, 3, 255 };
    memset(r + 5, 'a', 255);
    r[260] = 0; r[261] = 80;
    CHECK(sk_request(r, sizeof r, &q) == SK_BAD && q.reply == SK_HOST_UNREACH);   /* longer than a DNS name */
    r[4] = 253;
    for (int i = 0; i < 253; i++)
        r[5 + i] = (uint8_t)(i % 62 == 61 ? '.' : 'a');
    r[258] = 0; r[259] = 80;
    CHECK(sk_request(r, 260, &q) == 260 && strlen(q.target) == 253);
    CHECK(sk_request(r, 259, &q) == SK_MORE);
}

static void reply(void)
{
    uint8_t o[10];
    sk_reply(o, SK_OK);
    CHECK(!memcmp(o, "\x05\x00\x00\x01\0\0\0\0\0\0", 10));
    sk_reply(o, SK_NOT_ALLOWED);
    CHECK(!memcmp(o, "\x05\x02\x00\x01\0\0\0\0\0\0", 10));
}

static void udp(void)
{
    sk_req q;
    CHECK(sk_udp_header(B(0, 0, 0, 1, 192, 0, 2, 7, 0, 53, 'x', 'y'), &q) == 10 && q.is_ip &&
          !strcmp(q.target, "192.0.2.7") && q.port == 53);
    CHECK(sk_udp_header(B(0, 0, 0, 3, 3, 'A', '.', 'b', 0, 53, 'x'), &q) == 10 && !q.is_ip && !strcmp(q.target, "a.b"));
    CHECK(sk_udp_header(B(0, 0, 0, 4, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0), &q) == 22 &&
          !strcmp(q.target, "fd00::2") && q.port == 256);
    CHECK(sk_udp_header(B(0, 0, 0, 1, 192, 0, 2, 7, 0, 53), &q) == 10);     /* no data: still a datagram */
    CHECK(sk_udp_header(B(0, 0, 1, 1, 192, 0, 2, 7, 0, 53, 'x'), &q) == SK_BAD);   /* a fragment */
    CHECK(sk_udp_header(B(0, 1, 0, 1, 192, 0, 2, 7, 0, 53), &q) == SK_BAD);  /* RSV */
    CHECK(sk_udp_header(B(1, 0, 0, 1, 192, 0, 2, 7, 0, 53), &q) == SK_BAD);
    CHECK(sk_udp_header(B(0, 0, 0, 1, 192, 0, 2, 7, 0, 0), &q) == SK_BAD);   /* port 0 */
    CHECK(sk_udp_header(B(0, 0, 0, 1, 192, 0, 2, 7, 0), &q) == SK_BAD);      /* not complete: no more comes */
    CHECK(sk_udp_header(B(0, 0, 0, 2, 1, 2, 3, 4, 0, 53), &q) == SK_BAD);
    CHECK(sk_udp_header(B(0, 0, 0, 3, 2, '.', '.', 0, 53), &q) == SK_BAD);
    CHECK(sk_udp_header(B(0, 0, 0), &q) == SK_BAD);
    CHECK(sk_udp_header(NULL, 0, &q) == SK_BAD);
    struct sockaddr_storage a = { 0 };
    struct sockaddr_in *a4 = (struct sockaddr_in *)&a;
    a4->sin_family = AF_INET;
    a4->sin_port = htons(5353);
    inet_pton(AF_INET, "10.1.0.1", &a4->sin_addr);
    uint8_t o[22];
    CHECK(sk_udp_prefix(o, &a) == 10 && !memcmp(o, "\0\0\0\x01\x0a\x01\x00\x01\x14\xe9", 10));
    CHECK(sk_reply_addr(o, SK_OK, &a) == 10 && !memcmp(o, "\x05\x00\x00\x01\x0a\x01\x00\x01\x14\xe9", 10));
    struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)&a;
    memset(&a, 0, sizeof a);
    a6->sin6_family = AF_INET6;
    a6->sin6_port = htons(1080);
    inet_pton(AF_INET6, "fd01::1", &a6->sin6_addr);
    CHECK(sk_reply_addr(o, SK_OK, &a) == 22 && o[3] == 4 && o[4] == 0xfd && o[5] == 1 && o[19] == 1 &&
          o[20] == 0x04 && o[21] == 0x38);
    /* what a prefix says, the header parser reads back */
    CHECK(sk_udp_prefix(o, &a) == 22 && sk_udp_header(o, 22, &q) == 22 && !strcmp(q.target, "fd01::1") && q.port == 1080);
}

/* a SOCKS 4 request: CD, port, address, user-id (id_len bytes of 'u'), and for 4a a name (name_len
 * bytes: labels of 'a' split by dots), each with its NUL; the bytes in out, the length returned */
static size_t s4(uint8_t *out, uint8_t cd, uint16_t port, const uint8_t ip[4], size_t id_len, size_t name_len)
{
    size_t n = 0;
    out[n++] = 4;
    out[n++] = cd;
    out[n++] = (uint8_t)(port >> 8);
    out[n++] = (uint8_t)port;
    memcpy(out + n, ip, 4);
    n += 4;
    memset(out + n, 'u', id_len);
    n += id_len;
    out[n++] = 0;
    if (name_len) {
        for (size_t i = 0; i < name_len; i++)
            out[n + i] = (uint8_t)(i % 62 == 61 ? '.' : 'a');
        n += name_len;
        out[n++] = 0;
    }
    return n;
}

static void socks4(void)
{
    /* proves: F-SOCKS4 */
    sk_req q;
    static const uint8_t ip[4] = { 192, 0, 2, 7 }, ip4a[4] = { 0, 0, 0, 1 }, ip0[4] = { 0 };
    uint8_t b[8 + SK4_ID_MAX + 1 + SK4_NAME_MAX + 2];
    /* SOCKS 4: an address, an empty user-id (Firefox) or a user-id (curl -U) */
    CHECK(sk4_request(B(4, 1, 0x01, 0xbb, 192, 0, 2, 7, 0), &q) == 9);
    CHECK(q.cmd == 1 && q.is_ip && !strcmp(q.target, "192.0.2.7") && q.port == 443);
    CHECK(sk4_request(B(4, 1, 0, 80, 10, 2, 0, 2, 'b', 'o', 'b', 0), &q) == 12 && q.is_ip &&
          !strcmp(q.target, "10.2.0.2") && q.port == 80);
    /* SOCKS 4a: 0.0.0.x with x not 0, then the name (normalized) */
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, 'W', 'w', 'w', '.', 'E', 'x', '.', 'C', 'o', 0), &q) == 19);
    CHECK(q.cmd == 1 && !q.is_ip && !strcmp(q.target, "www.ex.co") && q.port == 80);
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 255, 'i', 'd', 0, 'a', '.', 'b', 0), &q) == 15 && !strcmp(q.target, "a.b"));
    /* 0.0.0.x with a byte above the last one set is an address, not 4a */
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 1, 1, 0), &q) == 9 && q.is_ip && !strcmp(q.target, "0.0.1.1"));
    CHECK(sk4_request(B(4, 1, 0, 80, 1, 0, 0, 1, 0), &q) == 9 && q.is_ip && !strcmp(q.target, "1.0.0.1"));
    /* bytes after the request are not part of it (the tunnel's first bytes) */
    CHECK(sk4_request(B(4, 1, 0, 80, 192, 0, 2, 7, 0, 0x16, 3, 1), &q) == 9);
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, 'a', 0, 'G', 'E', 'T'), &q) == 11);
    /* not complete yet: every prefix of a 4 and a 4a request */
    size_t n = s4(b, 1, 80, ip, 3, 0);
    for (size_t i = 0; i < n; i++)
        CHECK(sk4_request(b, i, &q) == SK_MORE);
    CHECK(sk4_request(b, n, &q) == (int)n);
    n = s4(b, 1, 80, ip4a, 2, 5);
    for (size_t i = 0; i < n; i++)
        CHECK(sk4_request(b, i, &q) == SK_MORE);
    CHECK(sk4_request(b, n, &q) == (int)n);
    CHECK(sk4_request(NULL, 0, &q) == SK_MORE);
    /* every version byte but 4: refused at once, from the first byte on */
    for (int v = 0; v < 256; v++) {
        uint8_t m[9] = { (uint8_t)v, 1, 0, 80, 192, 0, 2, 7, 0 };
        int one = sk4_request(m, 1, &q), all = sk4_request(m, sizeof m, &q);
        CHECK(v == 4 ? one == SK_MORE && all == 9 : one == SK_BAD && all == SK_BAD && q.reply == SK4_REJECTED);
    }
    /* the user-id: SK4_ID_MAX bytes with their NUL taken, one more refused; without its NUL more is
     * waited for up to SK4_ID_MAX bytes, refused beyond */
    n = s4(b, 1, 80, ip, SK4_ID_MAX, 0);
    CHECK(n == 8 + SK4_ID_MAX + 1 && sk4_request(b, n, &q) == (int)n && q.is_ip);
    CHECK(sk4_request(b, n - 1, &q) == SK_MORE);                  /* 255 bytes, no NUL yet */
    n = s4(b, 1, 80, ip, SK4_ID_MAX + 1, 0);
    CHECK(sk4_request(b, n, &q) == SK_BAD && q.reply == SK4_REJECTED);
    CHECK(sk4_request(b, n - 1, &q) == SK_BAD);                   /* 256 bytes, no NUL: refused before the NUL */
    /* the name: TITER_HOST_MAX bytes taken; longer ones and those without a NUL within SK4_NAME_MAX
     * refused */
    n = s4(b, 1, 80, ip4a, 0, TITER_HOST_MAX);
    CHECK(sk4_request(b, n, &q) == (int)n && strlen(q.target) == TITER_HOST_MAX);
    CHECK(sk4_request(b, n - 1, &q) == SK_MORE);
    n = s4(b, 1, 80, ip4a, 0, TITER_HOST_MAX + 1);
    CHECK(sk4_request(b, n, &q) == SK_BAD);                       /* not a DNS name any more */
    n = s4(b, 1, 80, ip4a, SK4_ID_MAX, SK4_NAME_MAX);
    CHECK(n == sizeof b - 1 && sk4_request(b, n, &q) == SK_BAD);  /* the longest message: complete, a bad name */
    CHECK(sk4_request(b, n - 1, &q) == SK_MORE);                  /* 255 name bytes, no NUL yet */
    n = s4(b, 1, 80, ip4a, SK4_ID_MAX, SK4_NAME_MAX + 1);
    CHECK(n == sizeof b && sk4_request(b, n - 1, &q) == SK_BAD);  /* 256 name bytes, no NUL */
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, 0), &q) == SK_BAD);              /* empty name */
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, 'a', '.', '.', 0), &q) == SK_BAD);
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, 'a', ' ', 'b', 0), &q) == SK_BAD);
    /* refused commands and targets, each only once the request is complete */
    CHECK(sk4_request(B(4, 2, 0, 80, 192, 0, 2, 7, 0), &q) == SK_BAD && q.reply == SK4_REJECTED);  /* BIND */
    CHECK(sk4_request(B(4, 2, 0, 80, 192, 0, 2, 7), &q) == SK_MORE);
    for (int cd = 0; cd < 256; cd++)
        CHECK(sk4_request((const uint8_t[]){ 4, (uint8_t)cd, 0, 80, 192, 0, 2, 7, 0 }, 9, &q) == (cd == 1 ? 9 : SK_BAD));
    CHECK(sk4_request(B(4, 1, 0, 0, 192, 0, 2, 7, 0), &q) == SK_BAD);                /* port 0 */
    CHECK(sk4_request(B(4, 1, 0, 0, 0, 0, 0, 1, 0, 'a', 0), &q) == SK_BAD);
    CHECK(sk4_request(B(4, 1, 0, 1, 192, 0, 2, 7, 0), &q) == 9 && q.port == 1);
    CHECK(sk4_request(B(4, 1, 0xff, 0xff, 192, 0, 2, 7, 0), &q) == 9 && q.port == 65535);
    n = s4(b, 1, 80, ip0, 0, 0);
    CHECK(sk4_request(b, n, &q) == SK_BAD);                       /* 0.0.0.0 */
    /* a 4a name that spells 0.0.0.0 in any of inet_aton's forms: refused as the address is */
    static const char *const zero[] = { "0", "0.0.0.0", "0.0.0.0.", "0x0", "00", "0.0", "0.0.0", "0X0.0" };
    for (size_t z = 0; z < sizeof zero / sizeof *zero; z++) {
        uint8_t m[64] = { 4, 1, 0, 80, 0, 0, 0, 1, 0 };
        size_t zl = strlen(zero[z]);
        memcpy(m + 9, zero[z], zl + 1);
        CHECK(sk4_request(m, 10 + zl, &q) == SK_BAD);
    }
    /* other numeric spellings are names: resolved by titer, then decided by the dst rules */
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, '1', '2', '7', '.', '1', 0), &q) == 15 && !strcmp(q.target, "127.1"));
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, '0', 'x', '1', 0), &q) == 13 && !strcmp(q.target, "0x1"));
    CHECK(sk4_request(B(4, 1, 0, 80, 0, 0, 0, 1, 0, '0', 'a', 0), &q) == 12 && !strcmp(q.target, "0a"));
    /* the reply */
    uint8_t o[8];
    sk4_reply(o, SK4_GRANTED);
    CHECK(!memcmp(o, "\x00\x5a\0\0\0\0\0\0", 8));
    sk4_reply(o, SK4_REJECTED);
    CHECK(!memcmp(o, "\x00\x5b\0\0\0\0\0\0", 8));
}

int main(void)
{
    socks4();
    udp();
    greeting();
    login();
    request();
    reply();
    return T_DONE();
}
