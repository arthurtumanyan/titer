/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>

#include "proxyproto.h"
#include "util.h"

static const uint8_t SIG2[12] = { 0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a };

/* v1: "PROXY TCP4|TCP6|UNKNOWN src dst sport dport\r\n" */
static int parse_v1(const uint8_t *d, size_t len, pp_info *out)
{
    size_t n = len < PP_V1_MAX ? len : PP_V1_MAX;
    const uint8_t *crlf = NULL;
    for (size_t i = 0; i + 1 < n; i++)
        if (d[i] == '\r' && d[i + 1] == '\n') {
            crlf = d + i;
            break;
        }
    if (!crlf) {
        for (size_t i = 0; i < n; i++)
            if (d[i] == '\n' || (d[i] == '\r' && i + 1 < n))
                return -1;               /* line break in the wrong form */
        return len >= PP_V1_MAX ? -1 : 0;
    }
    size_t hl = (size_t)(crlf - d) + 2;
    char line[PP_V1_MAX + 1];
    memcpy(line, d, hl - 2);
    line[hl - 2] = '\0';
    for (size_t i = 0; i < hl - 2; i++)
        if ((unsigned char)line[i] < 0x20 || (unsigned char)line[i] > 0x7e)
            return -1;
    memset(out, 0, sizeof *out);
    out->version = 1;
    if (!strncmp(line, "PROXY UNKNOWN", 13) && (line[13] == '\0' || line[13] == ' ')) {
        out->local = true;               /* the rest of the line is to be ignored */
        return (int)hl;
    }
    /* exactly six fields separated by single spaces: "PROXY", protocol, source, destination,
     * source port, destination port */
    char *f[7];
    int nf = 0;
    for (char *p = line;;) {
        char *sp_ = strchr(p, ' ');
        if (nf == 6 || !*p)
            return -1;                   /* too many fields, or an empty one (double space) */
        f[nf++] = p;
        if (!sp_)
            break;
        *sp_ = '\0';
        p = sp_ + 1;
    }
    if (nf != 6)
        return -1;
    const char *proto = f[1], *src = f[2], *dst = f[3], *sp = f[4], *dp = f[5];
    int fam = !strcmp(proto, "TCP4") ? AF_INET : !strcmp(proto, "TCP6") ? AF_INET6 : 0;
    if (!fam)
        return -1;
    uint64_t a, b;
    /* ports: plain decimal, no leading zeros (this also excludes "0x...") */
    if (!parse_uint(sp, 65535, &a) || !parse_uint(dp, 65535, &b) || (sp[0] == '0' && sp[1]) || (dp[0] == '0' && dp[1]))
        return -1;
    socklen_t l;
    if (!parse_ip(src, &out->src, &l) || !parse_ip(dst, &out->dst, &l) ||
        out->src.ss_family != fam || out->dst.ss_family != fam)
        return -1;
    if (fam == AF_INET) {
        ((struct sockaddr_in *)&out->src)->sin_port = htons((uint16_t)a);
        ((struct sockaddr_in *)&out->dst)->sin_port = htons((uint16_t)b);
    } else {
        ((struct sockaddr_in6 *)&out->src)->sin6_port = htons((uint16_t)a);
        ((struct sockaddr_in6 *)&out->dst)->sin6_port = htons((uint16_t)b);
    }
    return (int)hl;
}

static int parse_v2(const uint8_t *d, size_t len, pp_info *out)
{
    if (len < 16)
        return 0;
    uint8_t ver = d[12] >> 4, cmd = d[12] & 0x0f, fam = d[13];
    size_t alen = (size_t)d[14] << 8 | d[15];
    if (ver != 2 || cmd > 1 || 16 + alen > PP_V2_MAX)
        return -1;
    if (len < 16 + alen)
        return 0;
    memset(out, 0, sizeof *out);
    out->version = 2;
    if (cmd == 0) {                      /* LOCAL: health checks of the sender itself */
        out->local = true;
        return (int)(16 + alen);
    }
    const uint8_t *a = d + 16;
    if (fam == 0x11) {                   /* TCP over IPv4 */
        if (alen < 12)
            return -1;
        struct sockaddr_in *s = (struct sockaddr_in *)&out->src, *t = (struct sockaddr_in *)&out->dst;
        s->sin_family = t->sin_family = AF_INET;
        memcpy(&s->sin_addr, a, 4);
        memcpy(&t->sin_addr, a + 4, 4);
        memcpy(&s->sin_port, a + 8, 2);
        memcpy(&t->sin_port, a + 10, 2);
    } else if (fam == 0x21) {            /* TCP over IPv6 */
        if (alen < 36)
            return -1;
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)&out->src, *t = (struct sockaddr_in6 *)&out->dst;
        s->sin6_family = t->sin6_family = AF_INET6;
        memcpy(&s->sin6_addr, a, 16);
        memcpy(&t->sin6_addr, a + 16, 16);
        memcpy(&s->sin6_port, a + 32, 2);
        memcpy(&t->sin6_port, a + 34, 2);
    } else if (fam == 0x00) {            /* UNSPEC: keep the connection's own addresses */
        out->local = true;
    } else {
        return -1;                       /* UDP and unix sockets make no sense for a TCP proxy */
    }
    return (int)(16 + alen);             /* TLVs after the addresses are skipped */
}

int pp_parse(const uint8_t *d, size_t len, pp_info *out)
{
    size_t k = len < 12 ? len : 12;
    if (!memcmp(d, SIG2, k))
        return k < 12 ? 0 : parse_v2(d, len, out);
    k = len < 6 ? len : 6;
    if (!memcmp(d, "PROXY ", k))
        return k < 6 ? 0 : parse_v1(d, len, out);
    return -1;
}

static int fam_of(const struct sockaddr_storage *ss, uint8_t a16[16])
{
    sockaddr_to16(ss, a16);
    static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
    if (ss->ss_family != AF_INET && ss->ss_family != AF_INET6)
        return 0;
    return memcmp(a16, mapped, 12) ? AF_INET6 : AF_INET;
}

size_t pp_build(int version, const struct sockaddr_storage *src, const struct sockaddr_storage *dst,
                uint8_t *out, size_t cap)
{
    uint8_t s[16], t[16];
    int fs = fam_of(src, s), ft = fam_of(dst, t);
    if (!fs || fs != ft) {
        /* the protocol cannot carry addresses of different families (or none):
         * v1 "UNKNOWN", v2 PROXY with family UNSPEC, as the specification says */
        if (version == 1 && cap >= 15) {
            memcpy(out, "PROXY UNKNOWN\r\n", 15);
            return 15;
        }
        if (version == 2 && cap >= 16) {
            memcpy(out, SIG2, 12);
            out[12] = 0x21;
            out[13] = out[14] = out[15] = 0;
            return 16;
        }
        return 0;
    }
    uint16_t sp = src->ss_family == AF_INET ? ((const struct sockaddr_in *)src)->sin_port
                                            : ((const struct sockaddr_in6 *)src)->sin6_port;
    uint16_t dp = dst->ss_family == AF_INET ? ((const struct sockaddr_in *)dst)->sin_port
                                            : ((const struct sockaddr_in6 *)dst)->sin6_port;
    if (version == 1) {
        char a[INET6_ADDRSTRLEN], b[INET6_ADDRSTRLEN], line[PP_V1_MAX + 1];
        if (fs == AF_INET) {
            inet_ntop(AF_INET, s + 12, a, sizeof a);
            inet_ntop(AF_INET, t + 12, b, sizeof b);
        } else {
            inet_ntop(AF_INET6, s, a, sizeof a);
            inet_ntop(AF_INET6, t, b, sizeof b);
        }
        int n = snprintf(line, sizeof line, "PROXY %s %s %s %u %u\r\n", fs == AF_INET ? "TCP4" : "TCP6",
                         a, b, ntohs(sp), ntohs(dp));
        if (n < 0 || (size_t)n > cap)
            return 0;
        memcpy(out, line, (size_t)n);
        return (size_t)n;
    }
    size_t alen = fs == AF_INET ? 12 : 36;
    if (version != 2 || cap < 16 + alen)
        return 0;
    memcpy(out, SIG2, 12);
    out[12] = 0x21;                      /* version 2, PROXY */
    out[13] = fs == AF_INET ? 0x11 : 0x21;
    out[14] = 0;
    out[15] = (uint8_t)alen;
    uint8_t *a = out + 16;
    if (fs == AF_INET) {
        memcpy(a, s + 12, 4);
        memcpy(a + 4, t + 12, 4);
        memcpy(a + 8, &sp, 2);
        memcpy(a + 10, &dp, 2);
    } else {
        memcpy(a, s, 16);
        memcpy(a + 16, t, 16);
        memcpy(a + 32, &sp, 2);
        memcpy(a + 34, &dp, 2);
    }
    return 16 + alen;
}
