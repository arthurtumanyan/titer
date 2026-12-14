/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES block encryption as specified in FIPS 197, with 128-bit keys (QUIC Initial protection: header
 * protection, one block in ECB, and the counter mode inside GCM) and 256-bit keys. Only the forward
 * cipher is provided. The S-box is computed by a Boolean circuit on bit slices instead of a table
 * lookup: no memory access depends on the key or the data, so the time taken reveals neither, also for
 * a secret key. The file keeps its name from its first use; a context holds the round keys of either
 * size.
 */
#ifndef TITER_AES128_H
#define TITER_AES128_H

#include <stdint.h>

#define AES128_KEY_LEN   16
#define AES256_KEY_LEN   32
#define AES128_BLOCK_LEN 16

typedef struct {
    uint8_t rk[15][16];    /* round keys: 11 used for AES-128, 15 for AES-256 */
    uint8_t nr;            /* rounds: 10 or 14 */
} aes128_ctx;

void aes128_init(aes128_ctx *c, const uint8_t key[AES128_KEY_LEN]);
void aes256_init(aes128_ctx *c, const uint8_t key[AES256_KEY_LEN]);
/* one block with the key of c (either size) */
void aes128_encrypt(const aes128_ctx *c, const uint8_t in[16], uint8_t out[16]);

#endif
