/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Bounds-checked big-endian reader for wire formats. Every accessor returns
 * false instead of reading past the end; callers never index raw buffers.
 */
#ifndef TITER_RD_H
#define TITER_RD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *p;
    size_t len;
    size_t pos;
} rd_t;

static inline rd_t rd_init(const uint8_t *p, size_t len) { rd_t r = { p, len, 0 }; return r; }
static inline size_t rd_left(const rd_t *r) { return r->len - r->pos; }
static inline const uint8_t *rd_ptr(const rd_t *r) { return r->p + r->pos; }

static inline bool rd_u8(rd_t *r, uint8_t *v)
{
    if (rd_left(r) < 1) return false;
    *v = r->p[r->pos++];
    return true;
}

static inline bool rd_u16(rd_t *r, uint16_t *v)
{
    if (rd_left(r) < 2) return false;
    *v = (uint16_t)(r->p[r->pos] << 8 | r->p[r->pos + 1]);
    r->pos += 2;
    return true;
}

static inline bool rd_u24(rd_t *r, uint32_t *v)
{
    if (rd_left(r) < 3) return false;
    *v = (uint32_t)r->p[r->pos] << 16 | (uint32_t)r->p[r->pos + 1] << 8 | r->p[r->pos + 2];
    r->pos += 3;
    return true;
}

static inline bool rd_u32(rd_t *r, uint32_t *v)
{
    if (rd_left(r) < 4) return false;
    *v = (uint32_t)r->p[r->pos] << 24 | (uint32_t)r->p[r->pos + 1] << 16 |
         (uint32_t)r->p[r->pos + 2] << 8 | r->p[r->pos + 3];
    r->pos += 4;
    return true;
}

/* QUIC variable-length integer (RFC 9000 section 16): the two top bits give the length. */
static inline bool rd_varint(rd_t *r, uint64_t *v)
{
    if (rd_left(r) < 1) return false;
    size_t n = (size_t)1 << (r->p[r->pos] >> 6);
    if (rd_left(r) < n) return false;
    uint64_t x = r->p[r->pos] & 0x3f;
    for (size_t i = 1; i < n; i++)
        x = x << 8 | r->p[r->pos + i];
    r->pos += n;
    *v = x;
    return true;
}

static inline bool rd_skip(rd_t *r, size_t n)
{
    if (rd_left(r) < n) return false;
    r->pos += n;
    return true;
}

/* Split off the next n bytes as a sub-reader. */
static inline bool rd_sub(rd_t *r, size_t n, rd_t *sub)
{
    if (rd_left(r) < n) return false;
    *sub = rd_init(r->p + r->pos, n);
    r->pos += n;
    return true;
}

/* Sub-reader whose length is an 8/16-bit prefix. */
static inline bool rd_vec8(rd_t *r, rd_t *sub)
{
    uint8_t n;
    return rd_u8(r, &n) && rd_sub(r, n, sub);
}

static inline bool rd_vec16(rd_t *r, rd_t *sub)
{
    uint16_t n;
    return rd_u16(r, &n) && rd_sub(r, n, sub);
}

#endif
