/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES-GCM, written from NIST SP 800-38D sections 6.3 (Algorithm 1, multiplication in
 * GF(2^128)), 6.4 (GHASH), 6.5 (GCTR) and 7.1/7.2 (encryption and decryption, 96-bit IV).
 */
#include <string.h>

#include "gcm.h"

/* Carry-less products without branches or lookups that depend on the operands. Two 32-bit numbers:
 * integer products of their bits taken four apart (masks m), so that a sum of at most eight bits never
 * carries out of its four-bit lane; each lane class is kept from the product that fills it. */
static uint64_t clmul32(uint32_t a, uint32_t b)
{
    const uint64_t m0 = 0x1111111111111111ull, m1 = m0 << 1, m2 = m0 << 2, m3 = m0 << 3;
    uint64_t a0 = a & (uint32_t)m0, a1 = a & (uint32_t)m1, a2 = a & (uint32_t)m2, a3 = a & (uint32_t)m3;
    uint64_t b0 = b & (uint32_t)m0, b1 = b & (uint32_t)m1, b2 = b & (uint32_t)m2, b3 = b & (uint32_t)m3;
    return (((a0 * b0) ^ (a1 * b3) ^ (a2 * b2) ^ (a3 * b1)) & m0) |
           (((a0 * b1) ^ (a1 * b0) ^ (a2 * b3) ^ (a3 * b2)) & m1) |
           (((a0 * b2) ^ (a1 * b1) ^ (a2 * b0) ^ (a3 * b3)) & m2) |
           (((a0 * b3) ^ (a1 * b2) ^ (a2 * b1) ^ (a3 * b0)) & m3);
}

/* 64 x 64 -> 128 bits (Karatsuba over the 32-bit halves) */
static void clmul64(uint64_t a, uint64_t b, uint64_t *hi, uint64_t *lo)
{
    uint32_t a0 = (uint32_t)a, a1 = (uint32_t)(a >> 32), b0 = (uint32_t)b, b1 = (uint32_t)(b >> 32);
    uint64_t l = clmul32(a0, b0), h = clmul32(a1, b1), m = clmul32(a0 ^ a1, b0 ^ b1) ^ l ^ h;
    *lo = l ^ m << 32;
    *hi = h ^ m >> 32;
}

static uint64_t rev64(uint64_t x)
{
    x = (x & 0x5555555555555555ull) << 1 | (x >> 1 & 0x5555555555555555ull);
    x = (x & 0x3333333333333333ull) << 2 | (x >> 2 & 0x3333333333333333ull);
    x = (x & 0x0F0F0F0F0F0F0F0Full) << 4 | (x >> 4 & 0x0F0F0F0F0F0F0F0Full);
    x = (x & 0x00FF00FF00FF00FFull) << 8 | (x >> 8 & 0x00FF00FF00FF00FFull);
    x = (x & 0x0000FFFF0000FFFFull) << 16 | (x >> 16 & 0x0000FFFF0000FFFFull);
    return x << 32 | x >> 32;
}

static uint64_t be64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | p[i];
    return v;
}

/* X = X * Y in GF(2^128) modulo x^128 + x^7 + x^2 + x + 1. GCM numbers the coefficients from the most
 * significant bit of byte 0 (x^0) on: the operands are bit-reversed into the usual order (x^i at bit
 * i), multiplied (Karatsuba over the 64-bit halves), reduced and reversed back. */
static void gf_mul(uint8_t x[16], const uint8_t y[16])
{
    uint64_t al = rev64(be64(x)), ah = rev64(be64(x + 8)), bl = rev64(be64(y)), bh = rev64(be64(y + 8));
    uint64_t l1, l0, h1, h0, m1, m0;
    clmul64(al, bl, &l1, &l0);
    clmul64(ah, bh, &h1, &h0);
    clmul64(al ^ ah, bl ^ bh, &m1, &m0);
    m1 ^= l1 ^ h1;
    m0 ^= l0 ^ h0;
    /* the product c3:c2:c1:c0 (c3 the highest word) */
    uint64_t c0 = l0, c1 = l1 ^ m0, c2 = h0 ^ m1, c3 = h1;
    /* x^128 = x^7 + x^2 + x + 1: the high half c3:c2 folded into the low one, then the bits it pushed
     * past x^127 (at most 7) once more */
    uint64_t o = c3 >> 63 ^ c3 >> 62 ^ c3 >> 57;
    c2 ^= o;
    c0 ^= c2 ^ c2 << 1 ^ c2 << 2 ^ c2 << 7;
    c1 ^= c3 ^ (c3 << 1 | c2 >> 63) ^ (c3 << 2 | c2 >> 62) ^ (c3 << 7 | c2 >> 57);
    uint64_t rh = rev64(c0), rl = rev64(c1);
    for (int i = 0; i < 8; i++) {
        x[i] = (uint8_t)(rh >> (56 - 8 * i));
        x[8 + i] = (uint8_t)(rl >> (56 - 8 * i));
    }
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
