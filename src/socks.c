/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>

#include "socks.h"

int sk_greeting(const uint8_t *b, size_t n, bool want_login, uint8_t *method)
{
    if (n < 2)
        return n && b[0] != 5 ? SK_BAD : SK_MORE;
    if (b[0] != 5 || b[1] == 0)
        return SK_BAD;
    if (n < (size_t)2 + b[1])
        return SK_MORE;
    uint8_t want = want_login ? 2 : 0;
    *method = 0xff;
    for (int i = 0; i < b[1]; i++)
        if (b[2 + i] == want)
            *method = want;
    return 2 + b[1];
}

int sk_login(const uint8_t *b, size_t n, char user[PX_USER_MAX], char pass[PX_PASS_MAX])
{
    if (n < 2)
        return n && b[0] != 1 ? SK_BAD : SK_MORE;
    if (b[0] != 1 || b[1] == 0)
        return SK_BAD;
    size_t ul = b[1];
    if (n < 2 + ul + 1)
        return SK_MORE;
    size_t pl = b[2 + ul];
    if (pl == 0)
        return SK_BAD;
    if (n < 3 + ul + pl)
        return SK_MORE;
    if (ul >= PX_USER_MAX || pl >= PX_PASS_MAX || memchr(b + 2, 0, ul) || memchr(b + 3 + ul, 0, pl)) {
        user[0] = pass[0] = '\0';           /* cannot be one of the users: the login fails */
        return (int)(3 + ul + pl);
    }
    memcpy(user, b + 2, ul);
    user[ul] = '\0';
    memcpy(pass, b + 3 + ul, pl);
    pass[pl] = '\0';
    return (int)(3 + ul + pl);
}

/* ATYP, ADDR, PORT at b: the length of the three, SK_MORE, or SK_BAD with q->reply set. */
static int sk_addr(const uint8_t *b, size_t n, sk_req *q)
{
    size_t al;
    if (n < 2)
        return SK_MORE;
    switch (b[0]) {
    case 1: al = 4; break;
    case 4: al = 16; break;
    case 3: al = (size_t)1 + b[1]; break;
    default:
        q->reply = SK_ATYP_UNSUPPORTED;
        return SK_BAD;
    }
    if (n < 1 + al + 2)
        return SK_MORE;
    q->port = (uint16_t)(b[1 + al] << 8 | b[2 + al]);
    if (b[0] == 3) {
        if (b[1] == 0 || hostname_normalize(b + 2, b[1], q->target) <= 0) {
            q->reply = SK_HOST_UNREACH;     /* not a host name */
            return SK_BAD;
        }
    } else {
        q->is_ip = true;
        inet_ntop(b[0] == 1 ? AF_INET : AF_INET6, b + 1, q->target, sizeof q->target);
    }
    return (int)(1 + al + 2);
}

int sk_request(const uint8_t *b, size_t n, sk_req *q)
{
    memset(q, 0, sizeof *q);
    q->reply = SK_FAIL;
    if (n < 5)
        return n && b[0] != 5 ? SK_BAD : SK_MORE;
    if (b[0] != 5 || b[2] != 0)
        return SK_BAD;
    int al = sk_addr(b + 3, n - 3, q);
    if (al <= 0)
        return al;
    q->cmd = b[1];
    if (q->cmd != 1 && q->cmd != 3) {
        q->reply = SK_CMD_UNSUPPORTED;      /* BIND */
        return SK_BAD;
    }
    if (q->port == 0 && q->cmd == 1) {
        q->reply = SK_HOST_UNREACH;
        return SK_BAD;
    }
    return 3 + al;
}

int sk4_request(const uint8_t *b, size_t n, sk_req *q)
{
    memset(q, 0, sizeof *q);
    q->reply = SK4_REJECTED;
    if (n && b[0] != 4)
        return SK_BAD;
    if (n < 9)
        return SK_MORE;
    /* the user-id: up to its NUL, which must come within SK4_ID_MAX + 1 bytes */
    size_t room = n - 8;
    const uint8_t *e = memchr(b + 8, 0, room < SK4_ID_MAX + 1 ? room : SK4_ID_MAX + 1);
    if (!e)
        return room > SK4_ID_MAX ? SK_BAD : SK_MORE;
    size_t len = (size_t)(e - b) + 1;
    if (!b[4] && !b[5] && !b[6] && b[7]) {              /* 4a: the name follows */
        const uint8_t *h = b + len;
        room = n - len;
        e = memchr(h, 0, room < SK4_NAME_MAX + 1 ? room : SK4_NAME_MAX + 1);
        if (!e)
            return room > SK4_NAME_MAX ? SK_BAD : SK_MORE;
        size_t hl = (size_t)(e - h);
        len += hl + 1;
        struct in_addr any;
        if (!hl || hostname_normalize(h, hl, q->target) <= 0 ||
            (inet_aton(q->target, &any) && any.s_addr == 0))   /* "0", "0.0.0.0.", "0x0": no destination */
            return SK_BAD;
    } else {
        q->is_ip = true;
        inet_ntop(AF_INET, b + 4, q->target, sizeof q->target);
    }
    q->cmd = b[1];
    q->port = (uint16_t)(b[2] << 8 | b[3]);
    if (q->cmd != 1 || !q->port || (q->is_ip && !(b[4] | b[5] | b[6] | b[7])))
        return SK_BAD;                                  /* BIND, port 0, 0.0.0.0 */
    return (int)len;
}

void sk4_reply(uint8_t out[8], uint8_t cd)
{
    memset(out, 0, 8);
    out[1] = cd;
}

void sk_reply(uint8_t out[10], uint8_t rep)
{
    static const uint8_t r[10] = { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    memcpy(out, r, 10);
    out[1] = rep;
}

/* ATYP, ADDR, PORT of a after the three bytes already in out */
static size_t put_addr(uint8_t out[22], const struct sockaddr_storage *a)
{
    if (a->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)a;
        out[3] = 4;
        memcpy(out + 4, &s6->sin6_addr, 16);
        memcpy(out + 20, &s6->sin6_port, 2);
        return 22;
    }
    const struct sockaddr_in *s4 = (const struct sockaddr_in *)a;
    out[3] = 1;
    if (a->ss_family == AF_INET) {
        memcpy(out + 4, &s4->sin_addr, 4);
        memcpy(out + 8, &s4->sin_port, 2);
    } else {
        memset(out + 4, 0, 6);
    }
    return 10;
}

size_t sk_reply_addr(uint8_t out[22], uint8_t rep, const struct sockaddr_storage *a)
{
    out[0] = 5;
    out[1] = rep;
    out[2] = 0;
    return put_addr(out, a);
}

int sk_udp_header(const uint8_t *b, size_t n, sk_req *q)
{
    memset(q, 0, sizeof *q);
    if (n < 4 || b[0] || b[1] || b[2])
        return SK_BAD;
    int al = sk_addr(b + 3, n - 3, q);
    if (al <= 0 || q->port == 0)
        return SK_BAD;
    return 3 + al;
}

size_t sk_udp_prefix(uint8_t out[22], const struct sockaddr_storage *a)
{
    out[0] = out[1] = out[2] = 0;
    return put_addr(out, a);
}
