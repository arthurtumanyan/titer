/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * AES-GCM (NIST SP 800-38D) with a 96-bit IV and a 128-bit tag: AES-128-GCM, the AEAD of QUIC
 * Initial packets (RFC 9001 section 5.3), and AES-256-GCM (the key size is the context's: aes128_init
 * or aes256_init). GHASH multiplies without branches or lookups that depend on the hash key or the
 * data.
 */
#ifndef TITER_GCM_H
#define TITER_GCM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "aes128.h"

#define GCM_IV_LEN  12
#define GCM_TAG_LEN 16

/* Decrypt len bytes of in into out (may be the same buffer) and check the tag.
 * false = authentication failed; out is then zeroed. */
bool aes128_gcm_open(const aes128_ctx *c, const uint8_t iv[GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, const uint8_t tag[GCM_TAG_LEN], uint8_t *out);

/* Encrypt len bytes of in into out (may be the same buffer) and write the tag. */
void aes128_gcm_seal(const aes128_ctx *c, const uint8_t iv[GCM_IV_LEN], const uint8_t *aad, size_t aad_len,
                     const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[GCM_TAG_LEN]);

#endif
