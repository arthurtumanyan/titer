/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * HMAC-SHA256 (RFC 2104) and HKDF-SHA256 (RFC 5869), used to derive QUIC Initial keys.
 */
#ifndef TITER_HKDF_H
#define TITER_HKDF_H

#include <stddef.h>
#include <stdint.h>

#include "sha256.h"

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                 uint8_t out[SHA256_DIGEST_LEN]);
void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                  uint8_t prk[SHA256_DIGEST_LEN]);
/* out_len <= 255 * 32 */
void hkdf_expand(const uint8_t prk[SHA256_DIGEST_LEN], const uint8_t *info, size_t info_len,
                 uint8_t *out, size_t out_len);

#endif
