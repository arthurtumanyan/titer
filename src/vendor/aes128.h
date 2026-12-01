/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES-128 block encryption as specified in FIPS 197. Only the forward cipher is provided:
 * QUIC Initial protection needs it for header protection (ECB of one block) and for the
 * counter mode inside GCM. The keys used with it are public (derived from a connection ID
 * sent in clear), so the table lookups are not hardened against timing.
 */
#ifndef TITER_AES128_H
#define TITER_AES128_H

#include <stdint.h>

#define AES128_KEY_LEN   16
#define AES128_BLOCK_LEN 16

typedef struct {
    uint8_t rk[11][16];    /* round keys */
} aes128_ctx;

void aes128_init(aes128_ctx *c, const uint8_t key[AES128_KEY_LEN]);
void aes128_encrypt(const aes128_ctx *c, const uint8_t in[16], uint8_t out[16]);

#endif
