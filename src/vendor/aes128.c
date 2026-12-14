/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES-128 and AES-256, written from FIPS 197 sections 5.1 (Cipher) and 5.2 (KeyExpansion). SubBytes
 * is the S-box circuit of Boyar and Peralta ("A new combinational logic minimization technique with
 * applications to cryptology", 2009; eprint 2009/191) evaluated on bit slices: bit b of every byte of
 * the state in one word, so the 16 bytes go through the circuit together, with no table and no branch.
 */
#include <string.h>

#include "aes128.h"

/* q[b]: bit b of each of up to 32 bytes (q[0] the least significant bits); the S-box of each byte */
static void sbox_sliced(uint32_t *q)
{
    /* x0 is the most significant bit, x7 the least, as in the paper */
    uint32_t x0 = q[7], x1 = q[6], x2 = q[5], x3 = q[4], x4 = q[3], x5 = q[2], x6 = q[1], x7 = q[0];

    /* top linear transformation */
    uint32_t y14 = x3 ^ x5, y13 = x0 ^ x6, y9 = x0 ^ x3, y8 = x0 ^ x5, t0 = x1 ^ x2;
    uint32_t y1 = t0 ^ x7, y4 = y1 ^ x3, y12 = y13 ^ y14, y2 = y1 ^ x0, y5 = y1 ^ x6, y3 = y5 ^ y8;
    uint32_t t1 = x4 ^ y12, y15 = t1 ^ x5, y20 = t1 ^ x1, y6 = y15 ^ x7, y10 = y15 ^ t0, y11 = y20 ^ y9;
    uint32_t y7 = x7 ^ y11, y17 = y10 ^ y11, y19 = y10 ^ y8, y16 = t0 ^ y11, y21 = y13 ^ y16, y18 = x0 ^ y16;

    /* the non-linear part */
    uint32_t t2 = y12 & y15, t3 = y3 & y6, t4 = t3 ^ t2, t5 = y4 & x7, t6 = t5 ^ t2, t7 = y13 & y16;
    uint32_t t8 = y5 & y1, t9 = t8 ^ t7, t10 = y2 & y7, t11 = t10 ^ t7, t12 = y9 & y11, t13 = y14 & y17;
    uint32_t t14 = t13 ^ t12, t15 = y8 & y10, t16 = t15 ^ t12, t17 = t4 ^ t14, t18 = t6 ^ t16, t19 = t9 ^ t14;
    uint32_t t20 = t11 ^ t16, t21 = t17 ^ y20, t22 = t18 ^ y19, t23 = t19 ^ y21, t24 = t20 ^ y18;
    uint32_t t25 = t21 ^ t22, t26 = t21 & t23, t27 = t24 ^ t26, t28 = t25 & t27, t29 = t28 ^ t22;
    uint32_t t30 = t23 ^ t24, t31 = t22 ^ t26, t32 = t31 & t30, t33 = t32 ^ t24, t34 = t23 ^ t33;
    uint32_t t35 = t27 ^ t33, t36 = t24 & t35, t37 = t36 ^ t34, t38 = t27 ^ t36, t39 = t29 & t38;
    uint32_t t40 = t25 ^ t39, t41 = t40 ^ t37, t42 = t29 ^ t33, t43 = t29 ^ t40, t44 = t33 ^ t37, t45 = t42 ^ t41;
    uint32_t z0 = t44 & y15, z1 = t37 & y6, z2 = t33 & x7, z3 = t43 & y16, z4 = t40 & y1, z5 = t29 & y7;
    uint32_t z6 = t42 & y11, z7 = t45 & y17, z8 = t41 & y10, z9 = t44 & y12, z10 = t37 & y3, z11 = t33 & y4;
    uint32_t z12 = t43 & y13, z13 = t40 & y5, z14 = t29 & y2, z15 = t42 & y9, z16 = t45 & y14, z17 = t41 & y8;

    /* bottom linear transformation */
    uint32_t t46 = z15 ^ z16, t47 = z10 ^ z11, t48 = z5 ^ z13, t49 = z9 ^ z10, t50 = z2 ^ z12, t51 = z2 ^ z5;
    uint32_t t52 = z7 ^ z8, t53 = z0 ^ z3, t54 = z6 ^ z7, t55 = z16 ^ z17, t56 = z12 ^ t48, t57 = t50 ^ t53;
    uint32_t t58 = z4 ^ t46, t59 = z3 ^ t54, t60 = t46 ^ t57, t61 = z14 ^ t57, t62 = t52 ^ t58, t63 = t49 ^ t58;
    uint32_t t64 = z4 ^ t59, t65 = t61 ^ t62, t66 = z1 ^ t63;
    uint32_t s0 = t59 ^ t63, s6 = t56 ^ ~t62, s7 = t48 ^ ~t60, t67 = t64 ^ t65, s3 = t53 ^ t66, s4 = t51 ^ t66;
    uint32_t s5 = t47 ^ t65, s1 = t64 ^ ~s3, s2 = t55 ^ ~t67;

    q[7] = s0; q[6] = s1; q[5] = s2; q[4] = s3; q[3] = s4; q[2] = s5; q[1] = s6; q[0] = s7;
}

/* An 8x8 bit matrix in x (row r: byte r, column c: bit c) transposed (Hacker's Delight 7-3): byte b of
 * the result holds bit b of each of the eight bytes */
static uint64_t transpose8(uint64_t x)
{
    uint64_t t;
    t = (x ^ (x >> 7)) & 0x00AA00AA00AA00AAull;
    x = x ^ t ^ (t << 7);
    t = (x ^ (x >> 14)) & 0x0000CCCC0000CCCCull;
    x = x ^ t ^ (t << 14);
    t = (x ^ (x >> 28)) & 0x00000000F0F0F0F0ull;
    return x ^ t ^ (t << 28);
}

/* SubBytes of 16 bytes in place */
static void sub_bytes(uint8_t s[16])
{
    uint64_t lo = 0, hi = 0;
    for (int j = 7; j >= 0; j--) {
        lo = lo << 8 | s[j];
        hi = hi << 8 | s[8 + j];
    }
    lo = transpose8(lo);
    hi = transpose8(hi);
    uint32_t q[8];
    for (int b = 0; b < 8; b++)
        q[b] = (uint32_t)(lo >> (8 * b) & 0xff) | (uint32_t)(hi >> (8 * b) & 0xff) << 8;
    sbox_sliced(q);
    lo = hi = 0;
    for (int b = 7; b >= 0; b--) {
        lo = lo << 8 | (q[b] & 0xff);
        hi = hi << 8 | (q[b] >> 8 & 0xff);
    }
    lo = transpose8(lo);
    hi = transpose8(hi);
    for (int j = 0; j < 8; j++) {
        s[j] = (uint8_t)(lo >> (8 * j));
        s[8 + j] = (uint8_t)(hi >> (8 * j));
    }
}

/* SubWord: a key word through the same circuit */
static void sub_word(uint8_t t[4])
{
    uint8_t s[16] = { 0 };
    memcpy(s, t, 4);
    sub_bytes(s);
    memcpy(t, s, 4);
}

static inline uint8_t xtime(uint8_t x) { return (uint8_t)(x << 1 ^ (x >> 7) * 0x1b); }

/* KeyExpansion for Nk words of key (4 or 8) into Nr + 1 round keys */
static void expand(aes128_ctx *c, const uint8_t *key, int nk)
{
    int nr = nk + 6, words = 4 * (nr + 1);
    uint8_t w[60][4], rcon = 1;
    memcpy(w, key, (size_t)nk * 4);
    for (int i = nk; i < words; i++) {
        uint8_t t[4];
        memcpy(t, w[i - 1], 4);
        if (i % nk == 0) {                              /* RotWord, SubWord, Rcon */
            uint8_t r = t[0];
            t[0] = t[1]; t[1] = t[2]; t[2] = t[3]; t[3] = r;
            sub_word(t);
            t[0] ^= rcon;
            rcon = xtime(rcon);
        } else if (nk > 6 && i % nk == 4) {             /* SubWord (256-bit keys) */
            sub_word(t);
        }
        for (int j = 0; j < 4; j++)
            w[i][j] = w[i - nk][j] ^ t[j];
    }
    memcpy(c->rk, w, (size_t)words * 4);
    c->nr = (uint8_t)nr;
    memset(w, 0, sizeof w);
}

void aes128_init(aes128_ctx *c, const uint8_t key[AES128_KEY_LEN]) { expand(c, key, 4); }

void aes256_init(aes128_ctx *c, const uint8_t key[AES256_KEY_LEN]) { expand(c, key, 8); }

void aes128_encrypt(const aes128_ctx *c, const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++)
        s[i] = in[i] ^ c->rk[0][i];
    for (int r = 1; r <= c->nr; r++) {
        sub_bytes(s);
        /* ShiftRows: the state is column-major, row i shifts left by i */
        for (int col = 0; col < 4; col++)
            for (int row = 0; row < 4; row++)
                t[4 * col + row] = s[4 * ((col + row) & 3) + row];
        if (r < c->nr) {                                /* MixColumns */
            for (int col = 0; col < 4; col++) {
                uint8_t *a = t + 4 * col;
                uint8_t all = a[0] ^ a[1] ^ a[2] ^ a[3], a0 = a[0];
                a[0] ^= all ^ xtime(a[0] ^ a[1]);
                a[1] ^= all ^ xtime(a[1] ^ a[2]);
                a[2] ^= all ^ xtime(a[2] ^ a[3]);
                a[3] ^= all ^ xtime(a[3] ^ a0);
            }
        }
        for (int i = 0; i < 16; i++)
            s[i] = t[i] ^ c->rk[r][i];
    }
    memcpy(out, s, 16);
}
