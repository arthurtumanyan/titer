/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * JA4 TLS client fingerprint, following the FoxIO JA4 specification
 * (https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md).
 * Format: a_b_c where
 *   a = proto, version, d|i (SNI), cipher count, extension count, ALPN first+last char
 *   b = first 12 hex of SHA-256 over the sorted cipher list
 *   c = first 12 hex of SHA-256 over the sorted extension list (without SNI and ALPN),
 *       '_', and the signature algorithms in wire order
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tls_hello.h"
#include "vendor/sha256.h"

static const char HEX[] = "0123456789abcdef";

static const char *version_code(uint16_t v)
{
    switch (v) {
    case 0x0304: return "13";
    case 0x0303: return "12";
    case 0x0302: return "11";
    case 0x0301: return "10";
    case 0x0300: return "s3";
    case 0x0002: return "s2";
    case 0xfeff: return "d1";
    case 0xfefd: return "d2";
    case 0xfefc: return "d3";
    default:     return "00";
    }
}

static int cmp_u16(const void *a, const void *b)
{
    uint16_t x = *(const uint16_t *)a, y = *(const uint16_t *)b;
    return (x > y) - (x < y);
}

static void put_u16(sha256_ctx *c, uint16_t v, bool comma)
{
    char s[5] = { HEX[v >> 12], HEX[(v >> 8) & 15], HEX[(v >> 4) & 15], HEX[v & 15], ',' };
    sha256_update(c, s, comma ? 5 : 4);
}

static void hash12(sha256_ctx *c, char out[12])
{
    uint8_t d[SHA256_DIGEST_LEN];
    sha256_final(c, d);
    for (int i = 0; i < 6; i++) {
        out[2 * i] = HEX[d[i] >> 4];
        out[2 * i + 1] = HEX[d[i] & 15];
    }
}

static bool is_alnum(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

void ja4_compute(const tls_hello *h, char out[JA4_LEN + 1])
{
    char *o = out;
    *o++ = h->proto ? h->proto : 't';
    memcpy(o, version_code(h->best_version), 2);
    o += 2;
    *o++ = h->has_sni_ext ? 'd' : 'i';
    unsigned nc = h->n_ciphers > 99 ? 99 : h->n_ciphers;
    unsigned ne = h->n_exts > 99 ? 99 : h->n_exts;
    *o++ = (char)('0' + nc / 10); *o++ = (char)('0' + nc % 10);
    *o++ = (char)('0' + ne / 10); *o++ = (char)('0' + ne % 10);

    size_t an = 0;
    const uint8_t *a = tls_hello_alpn_first(h, &an);
    if (!a || an == 0) {
        *o++ = '0'; *o++ = '0';
    } else if (is_alnum(a[0]) && is_alnum(a[an - 1])) {
        *o++ = (char)a[0]; *o++ = (char)a[an - 1];
    } else {
        *o++ = HEX[a[0] >> 4]; *o++ = HEX[a[an - 1] & 15];
    }
    *o++ = '_';

    sha256_ctx c;
    uint16_t sorted[TLS_HELLO_MAX_CIPH > TLS_HELLO_MAX_EXT ? TLS_HELLO_MAX_CIPH : TLS_HELLO_MAX_EXT];

    if (h->n_ciphers == 0) {
        memset(o, '0', 12);
    } else {
        memcpy(sorted, h->ciphers, h->n_ciphers * sizeof *sorted);
        qsort(sorted, h->n_ciphers, sizeof *sorted, cmp_u16);
        sha256_init(&c);
        for (uint16_t i = 0; i < h->n_ciphers; i++)
            put_u16(&c, sorted[i], i + 1 < h->n_ciphers);
        hash12(&c, o);
    }
    o += 12;
    *o++ = '_';

    size_t n = 0;
    for (uint16_t i = 0; i < h->n_exts; i++)
        if (h->exts[i] != 0x0000 && h->exts[i] != 0x0010)
            sorted[n++] = h->exts[i];
    if (n == 0) {
        memset(o, '0', 12);
    } else {
        qsort(sorted, n, sizeof *sorted, cmp_u16);
        sha256_init(&c);
        for (size_t i = 0; i < n; i++)
            put_u16(&c, sorted[i], i + 1 < n);
        if (h->n_sigalgs) {
            sha256_update(&c, "_", 1);
            for (uint16_t i = 0; i < h->n_sigalgs; i++)
                put_u16(&c, h->sigalgs[i], i + 1 < h->n_sigalgs);
        }
        hash12(&c, o);
    }
    o += 12;
    *o = '\0';
}
