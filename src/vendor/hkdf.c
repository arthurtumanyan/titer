/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * HMAC-SHA256 written from RFC 2104 section 2, HKDF from RFC 5869 section 2.
 */
#include <string.h>

#include "hkdf.h"

void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                 uint8_t out[SHA256_DIGEST_LEN])
{
    uint8_t k[SHA256_BLOCK_LEN] = { 0 }, pad[SHA256_BLOCK_LEN], inner[SHA256_DIGEST_LEN];
    sha256_ctx c;
    if (key_len > SHA256_BLOCK_LEN)
        sha256(key, key_len, k);
    else
        memcpy(k, key, key_len);
    for (int i = 0; i < SHA256_BLOCK_LEN; i++)
        pad[i] = k[i] ^ 0x36;
    sha256_init(&c);
    sha256_update(&c, pad, sizeof pad);
    sha256_update(&c, msg, msg_len);
    sha256_final(&c, inner);
    for (int i = 0; i < SHA256_BLOCK_LEN; i++)
        pad[i] = k[i] ^ 0x5c;
    sha256_init(&c);
    sha256_update(&c, pad, sizeof pad);
    sha256_update(&c, inner, sizeof inner);
    sha256_final(&c, out);
}

void hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                  uint8_t prk[SHA256_DIGEST_LEN])
{
    hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
}

void hkdf_expand(const uint8_t prk[SHA256_DIGEST_LEN], const uint8_t *info, size_t info_len,
                 uint8_t *out, size_t out_len)
{
    uint8_t t[SHA256_DIGEST_LEN + 255 + 1], blk[SHA256_DIGEST_LEN];
    size_t tlen = 0;
    if (info_len > 255)
        info_len = 255;           /* callers pass short TLS 1.3 labels */
    for (uint8_t i = 1; out_len; i++) {
        memcpy(t + tlen, info, info_len);
        t[tlen + info_len] = i;
        hmac_sha256(prk, SHA256_DIGEST_LEN, t, tlen + info_len + 1, blk);
        size_t n = out_len < SHA256_DIGEST_LEN ? out_len : SHA256_DIGEST_LEN;
        memcpy(out, blk, n);
        out += n;
        out_len -= n;
        memcpy(t, blk, SHA256_DIGEST_LEN);
        tlen = SHA256_DIGEST_LEN;
    }
}
