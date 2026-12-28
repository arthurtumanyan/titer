/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdlib.h>
#include <string.h>

#include "firstbytes.h"

enum fb_answer fb_add(firstbytes *s, uint32_t seq, const uint8_t *d, size_t n, bool fin, size_t max)
{
    uint32_t off = seq - s->base;       /* where the segment starts in the stream, modulo 2^32 */
    if (off > s->n)
        return FB_AHEAD;
    size_t again = s->n - off < n ? s->n - off : n, more = n - again;
    if (again && memcmp(s->b + off, d, again) != 0)
        return FB_DIFFERS;
    if (s->fin && (more || (fin && off + n != s->n)))
        return FB_DIFFERS;
    if (fin && off + n < s->n)          /* an end before bytes already taken */
        return FB_DIFFERS;
    if (more > max - (s->n < max ? s->n : max))
        return FB_FULL;
    if (more) {
        uint8_t *b = realloc(s->b, s->n + more);
        if (!b)
            return FB_FULL;
        memcpy(b + s->n, d + again, more);
        s->b = b;
        s->n += more;
    }
    bool ended = fin && !s->fin;
    s->fin |= fin;
    return more || ended ? FB_NEW : FB_OLD;
}

void fb_free(firstbytes *s)
{
    free(s->b);
    s->b = NULL;
    s->n = 0;
}
