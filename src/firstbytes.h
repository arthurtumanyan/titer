/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The first bytes of a TCP stream put together from the segments that carry them (src/handover.c). The receiver may
 * keep either copy of a byte sent twice, and may not get a segment titer saw, so a stream holds one reading only: bytes
 * are taken in order from the first sequence number, and a byte sent again has to be the same.
 */
#ifndef TITER_FIRSTBYTES_H
#define TITER_FIRSTBYTES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t base;              /* the sequence number of the first byte */
    uint8_t *b;                 /* the bytes so far, without a gap */
    size_t   n;
    bool     fin;               /* the client's end of stream comes after them */
} firstbytes;

enum fb_answer {
    FB_NEW,                     /* taken: the stream has grown (or ended) */
    FB_OLD,                     /* nothing new, and the same bytes as before */
    FB_AHEAD,                   /* bytes are missing before the segment, or it lies before the stream: not taken */
    FB_DIFFERS,                 /* a byte sent again is another one, or lies after the end: not taken */
    FB_FULL,                    /* longer than max, or out of memory: not taken */
};

/* A segment of n bytes at d from sequence number seq; fin: with FIN. max: the most bytes a stream may hold. */
enum fb_answer fb_add(firstbytes *s, uint32_t seq, const uint8_t *d, size_t n, bool fin, size_t max);
void fb_free(firstbytes *s);

#endif
