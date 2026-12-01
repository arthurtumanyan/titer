/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES-128-GCM, written from NIST SP 800-38D sections 6.3 (Algorithm 1, multiplication in
 * GF(2^128)), 6.4 (GHASH), 6.5 (GCTR) and 7.1/7.2 (encryption and decryption, 96-bit IV).
 */
#include <string.h>

#include "gcm.h"

/* X = X * Y in GF(2^128), bit 0 being the most significant bit of byte 0 */
static void gf_mul(uint8_t x[16], const uint8_t y[16])
{
    uint8_t z[16] = { 0 }, v[16];
    memcpy(v, y, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i >> 3] >> (7 - (i & 7)) & 1)
            for (int j = 0; j < 16; j++)
                z[j] ^= v[j];
        uint8_t lsb = v[15] & 1;
        for (int j = 15; j > 0; j--)
            v[j] = (uint8_t)(v[j] >> 1 | v[j - 1] << 7);
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}

static void ghash_update(uint8_t y[16], const uint8_t h[16], const uint8_t *p, size_t len)
{
    while (len) {
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++)
            y[i] ^= p[i];
        gf_mul(y, h);
        p += n;
        len -= n;
    }
}

/* counter mode from J0 + 1; the counter is the last 32 bits of the block */
static void gctr(const aes128_ctx *c, const uint8_t j0[16], const uint8_t *in, size_t len, uint8_t *out)
{
    uint8_t cb[16], ks[16];
    memcpy(cb, j0, 16);
    while (len) {
        for (int i = 15; i >= 12 && ++cb[i] == 0; i--)
            ;
        aes128_encrypt(c, cb, ks);
        size_t n = len < 16 ? len : 16;
        for (size_t i = 0; i < n; i++)
            out[i] = in[i] ^ ks[i];
        in += n;
        out += n;
        len -= n;
    }
}

static void tag_of(const aes128_ctx *c, const uint8_t j0[16], const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t len, uint8_t tag[16])
{
    uint8_t h[16] = { 0 }, y[16] = { 0 }, lens[16];
    aes128_encrypt(c, h, h);
    ghash_update(y, h, aad, aad_len);
    ghash_update(y, h, ct, len);
    uint64_t abits = (uint64_t)aad_len * 8, cbits = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t)(abits >> (56 - 8 * i));
        lens[8 + i] = (uint8_t)(cbits >> (56 - 8 * i));
    }
    ghash_update(y, h, lens, 16);
    aes128_encrypt(c, j0, tag);
    for (int i = 0; i < 16; i++)
        tag[i] ^= y[i];
}

static void j0_of(const uint8_t iv[GCM_IV_LEN], uint8_t j0[16])
{
    memcpy(j0, iv, GCM_IV_LEN);
    j0[12] = j0[13] = j0[14] = 0;
    j0[15] = 1;
}

bool aes128_gcm_open(const aes128_ctx *c, const uint8_t iv[GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, const uint8_t tag[GCM_TAG_LEN], uint8_t *out)
{
    uint8_t j0[16], t[16], diff = 0;
    j0_of(iv, j0);
    tag_of(c, j0, aad, aad_len, in, len, t);
    for (int i = 0; i < GCM_TAG_LEN; i++)
        diff |= t[i] ^ tag[i];
    if (diff) {
        memset(out, 0, len);
        return false;
    }
    gctr(c, j0, in, len, out);
    return true;
}

void aes128_gcm_seal(const aes128_ctx *c, const uint8_t iv[GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[GCM_TAG_LEN])
{
    uint8_t j0[16];
    j0_of(iv, j0);
    gctr(c, j0, in, len, out);
    tag_of(c, j0, aad, aad_len, out, len, tag);
}
