/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * A growing text buffer for replies (metrics, stats, titerctl). Appending never fails
 * visibly: after an allocation failure or past max, the buffer is marked failed and keeps
 * what it had; the caller checks failed before sending.
 */
#ifndef TITER_SBUF_H
#define TITER_SBUF_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char  *p;                       /* NUL-terminated while not failed */
    size_t len, cap, max;
    bool   failed;
} sbuf;

void sbuf_init(sbuf *b, size_t max);
void sbuf_free(sbuf *b);
/* sbuf_free with the bytes overwritten first: for an answer that may hold a secret (a new token, a session). */
void sbuf_free_wipe(sbuf *b);
void sbuf_add(sbuf *b, const char *s, size_t n);
void sbuf_printf(sbuf *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* s as the inside of a JSON string ("..." added by the caller): ", \ and control bytes escaped */
void sbuf_json_str(sbuf *b, const char *s);

#endif
