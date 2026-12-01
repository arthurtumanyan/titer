/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "chain.h"

size_t chain_socks5_greeting(uint8_t out[3])
{
    out[0] = 5;
    out[1] = 1;
    out[2] = 0;
    return 3;
}

int chain_socks5_method(const uint8_t *b, size_t n)
{
    if (n < 2)
        return CHAIN_MORE;
    return b[0] == 5 && b[1] == 0 ? CHAIN_OK : CHAIN_BAD;
}

size_t chain_socks5_request(const chain_target *t, uint8_t *out, size_t cap)
{
    size_t n = 0;
    if (cap < 4 + 1 + 255 + 2)
        return 0;
    out[n++] = 5;                                  /* version */
    out[n++] = 1;                                  /* CONNECT */
    out[n++] = 0;
    if (t->host && t->host[0]) {
        size_t hl = strlen(t->host);
        if (hl > 255)
            return 0;
        out[n++] = 3;                              /* domain name */
        out[n++] = (uint8_t)hl;
        memcpy(out + n, t->host, hl);
        n += hl;
    } else if (t->ip && t->ip->ss_family == AF_INET) {
        out[n++] = 1;
        memcpy(out + n, &((const struct sockaddr_in *)t->ip)->sin_addr, 4);
        n += 4;
    } else if (t->ip && t->ip->ss_family == AF_INET6) {
        out[n++] = 4;
        memcpy(out + n, &((const struct sockaddr_in6 *)t->ip)->sin6_addr, 16);
        n += 16;
    } else {
        return 0;
    }
    out[n++] = (uint8_t)(t->port >> 8);
    out[n++] = (uint8_t)t->port;
    return n;
}

int chain_socks5_reply_len(const uint8_t *b, size_t n)
{
    if (n < 5)
        return 0;
    if (b[0] != 5 || b[2] != 0)
        return -1;
    switch (b[3]) {
    case 1: return 4 + 4 + 2;
    case 4: return 4 + 16 + 2;
    case 3: return b[4] ? 4 + 1 + b[4] + 2 : -1;
    default: return -1;
    }
}

int chain_socks5_reply(const uint8_t *b, size_t n, int *code)
{
    int l = chain_socks5_reply_len(b, n);
    if (l <= 0 || (size_t)l != n) {
        *code = 0;
        return CHAIN_BAD;
    }
    *code = b[1];
    return b[1] == 0 ? CHAIN_OK : CHAIN_BAD;
}

/* "host:port", "a.b.c.d:port" or "[v6]:port"; snprintf's result, or -1 without a target. */
static int authority(const chain_target *t, char *out, size_t cap)
{
    char ip[INET6_ADDRSTRLEN];
    int n = -1;
    if (t->host && t->host[0])
        n = snprintf(out, cap, "%s:%u", t->host, t->port);
    else if (t->ip && t->ip->ss_family == AF_INET &&
             inet_ntop(AF_INET, &((const struct sockaddr_in *)t->ip)->sin_addr, ip, sizeof ip))
        n = snprintf(out, cap, "%s:%u", ip, t->port);
    else if (t->ip && t->ip->ss_family == AF_INET6 &&
             inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)t->ip)->sin6_addr, ip, sizeof ip))
        n = snprintf(out, cap, "[%s]:%u", ip, t->port);
    return n;
}

size_t chain_http_request(const chain_target *t, const char *prior, const char *via, uint8_t *out, size_t cap)
{
    char a[300];
    int al = authority(t, a, sizeof a);
    if (al <= 0 || (size_t)al >= sizeof a)
        return 0;
    bool pr = prior && prior[0];
    int n = via ? snprintf((char *)out, cap, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nVia: %s%s1.1 %s\r\n\r\n", a, a,
                           pr ? prior : "", pr ? ", " : "", via)
                : snprintf((char *)out, cap, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", a, a);
    return n > 0 && (size_t)n < cap ? (size_t)n : 0;
}

size_t chain_http_head_end(const uint8_t *b, size_t n)
{
    for (size_t i = 3; i < n; i++)
        if (b[i] == '\n' && b[i - 1] == '\r' && b[i - 2] == '\n' && b[i - 3] == '\r')
            return i + 1;
    return 0;
}

int chain_http_reply(const uint8_t *b, size_t n, int *status)
{
    *status = 0;
    /* "HTTP/1.x SSS" followed by a space or the end of the line */
    if (n < 14 || memcmp(b, "HTTP/1.", 7) || (b[7] != '0' && b[7] != '1') || b[8] != ' ')
        return CHAIN_BAD;
    for (int i = 9; i < 12; i++)
        if (b[i] < '0' || b[i] > '9')
            return CHAIN_BAD;
    if (b[12] != ' ' && b[12] != '\r')
        return CHAIN_BAD;
    if (b[9] == '0')
        return CHAIN_BAD;
    *status = (b[9] - '0') * 100 + (b[10] - '0') * 10 + (b[11] - '0');
    return *status >= 200 && *status <= 299 ? CHAIN_OK : CHAIN_BAD;
}
