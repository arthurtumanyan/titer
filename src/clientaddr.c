/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>

#include "clientaddr.h"
#include "priv.h"
#include "util.h"

static uint8_t g_mode = CA_FULL, g_v4 = 24, g_v6 = 48;
static uint8_t g_key[16];
static uint8_t g_user_mode = LU_FULL, g_user_key[16];

void clientaddr_set(uint8_t mode, uint8_t v4_bits, uint8_t v6_bits, const uint8_t key[16])
{
    g_mode = mode;
    g_v4 = v4_bits;
    g_v6 = v6_bits;
    if (key)
        memcpy(g_key, key, 16);
}

static int hexval(int ch)
{
    return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10
         : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1;
}

bool clientaddr_init(const config *c, char *err, size_t errlen)
{
    uint8_t key[16];
    if (c->client_address == CA_HASH && c->client_key[0]) {
        char e[256];
        /* a secret: a regular file of root or titer's user, readable by its owner only (as the other key files) */
        char *t = secret_file_read(c->client_key, "key file", priv_uid(c), 4096, e, sizeof e);
        if (!t) {
            snprintf(err, errlen, "client_address hash: %s", e);
            return false;
        }
        const char *p = t;
        while (isspace((unsigned char)*p))
            p++;
        int i = 0;
        for (; i < 32 && hexval(p[i]) >= 0; i++)
            if (i & 1)
                key[i / 2] = (uint8_t)(key[i / 2] << 4 | hexval(p[i]));
            else
                key[i / 2] = (uint8_t)hexval(p[i]);
        p += i;
        while (isspace((unsigned char)*p))
            p++;
        bool ok = i == 32 && !*p;
        explicit_bzero(t, strlen(t));
        free(t);
        if (!ok) {
            snprintf(err, errlen, "client_address hash: %s: expected 32 hex digits (16 random bytes)", c->client_key);
            return false;
        }
    } else if (c->client_address == CA_HASH && getrandom(key, sizeof key, 0) != (ssize_t)sizeof key) {
        snprintf(err, errlen, "client_address hash: no random key: %s", strerror(errno));
        return false;
    }
    clientaddr_set(c->client_address, c->client_v4_bits, c->client_v6_bits, c->client_address == CA_HASH ? key : NULL);
    /* log_user hash: under the key of client_address hash, else a key drawn for this run */
    g_user_mode = c->log_user;
    if (c->log_user == LU_HASH) {
        if (c->client_address == CA_HASH)
            memcpy(g_user_key, key, sizeof key);
        else if (getrandom(g_user_key, sizeof g_user_key, 0) != (ssize_t)sizeof g_user_key) {
            snprintf(err, errlen, "log_user hash: no random key: %s", strerror(errno));
            return false;
        }
    }
    return true;
}

void clientaddr_user(const char *user, char *out, size_t n)
{
    if (!n)
        return;
    out[0] = 0;
    if (!user || !*user || g_user_mode == LU_NONE)
        return;
    if (g_user_mode == LU_FULL) {
        snprintf(out, n, "%s", user);
        return;
    }
    uint8_t b[1 + 256];
    size_t l = strlen(user);
    if (l > sizeof b - 1)
        l = sizeof b - 1;
    b[0] = 'u';                         /* never the hash of an address of the same bytes */
    memcpy(b + 1, user, l);
    snprintf(out, n, "h:%016llx", (unsigned long long)siphash24(g_user_key, b, 1 + l));
}

void clientaddr_set_user(uint8_t mode, const uint8_t key[16])
{
    g_user_mode = mode;
    if (key)
        memcpy(g_user_key, key, 16);
}

static void mask(uint8_t *b, unsigned len, unsigned bits)
{
    for (unsigned i = 0; i < len; i++, bits = bits > 8 ? bits - 8 : 0)
        b[i] &= bits >= 8 ? 0xff : (uint8_t)(0xff00 >> bits);
}

void clientaddr_text(const struct sockaddr_storage *a, bool port, char *out, size_t n)
{
    if (a->ss_family != AF_INET && a->ss_family != AF_INET6) {
        snprintf(out, n, "-");
        return;
    }
    uint8_t b[16];
    sockaddr_to16(a, b);
    bool v4 = !memcmp(b, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12);
    if (g_mode == CA_FULL) {
        if (port)
            sockaddr_format(a, out, n);
        else
            sockaddr_ip(a, out, n);
    } else if (g_mode == CA_HASH) {
        snprintf(out, n, "h:%016llx", (unsigned long long)siphash24(g_key, b, 16));
    } else {
        char ip[INET6_ADDRSTRLEN];
        mask(v4 ? b + 12 : b, v4 ? 4 : 16, v4 ? g_v4 : g_v6);
        inet_ntop(v4 ? AF_INET : AF_INET6, v4 ? b + 12 : b, ip, sizeof ip);
        snprintf(out, n, "%s/%u", ip, v4 ? g_v4 : g_v6);
    }
}

/* ---- SipHash-2-4, from the reference implementation (CC0) ------------------------------------ */
#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND                                                         \
    do {                                                                 \
        v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32);        \
        v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2;                           \
        v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0;                           \
        v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32);        \
    } while (0)

static uint64_t le64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = v << 8 | p[i];
    return v;
}

uint64_t siphash24(const uint8_t key[16], const void *data, size_t len)
{
    const uint8_t *in = data;
    uint64_t k0 = le64(key), k1 = le64(key + 8);
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0, v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0, v3 = 0x7465646279746573ULL ^ k1;
    size_t whole = len - len % 8;
    for (size_t i = 0; i < whole; i += 8) {
        uint64_t m = le64(in + i);
        v3 ^= m;
        SIPROUND;
        SIPROUND;
        v0 ^= m;
    }
    uint64_t last = (uint64_t)len << 56;
    for (size_t i = 0; i < len % 8; i++)
        last |= (uint64_t)in[whole + i] << (8 * i);
    v3 ^= last;
    SIPROUND;
    SIPROUND;
    v0 ^= last;
    v2 ^= 0xff;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    SIPROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}
