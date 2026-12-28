/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * src/firstbytes.c against a reference: a stream cut into segments that overlap, repeat and come in any order gives the
 * same bytes, or an answer that takes nothing; at every place of the 32-bit sequence space.
 * proves: F-HANDOVER-FIRSTBYTES
 */
#include <stdlib.h>
#include <string.h>

#include "firstbytes.h"
#include "t.h"

static uint32_t rnd(void)
{
    static uint32_t s = 2463534242u;
    s ^= s << 13;
    s ^= s >> 17;
    return s ^= s << 5;
}

int main(void)
{
    static const uint8_t T[] = "0123456789abcdef";
    static const uint32_t BASE[] = { 0, 1, 0x7ffffff8u, 0xfffffff8u, 0xffffffffu };
    for (size_t i = 0; i < sizeof BASE / sizeof BASE[0]; i++) {
        firstbytes s = { .base = BASE[i] };
        CHECK_EQ(fb_add(&s, s.base + 4, T + 4, 4, false, 16), FB_AHEAD);      /* a gap */
        CHECK_EQ(fb_add(&s, s.base - 1, T, 4, false, 16), FB_AHEAD);          /* before the stream */
        CHECK_EQ(fb_add(&s, s.base, NULL, 0, false, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base, T, 4, false, 16), FB_NEW);
        CHECK_EQ(fb_add(&s, s.base, T, 4, false, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base + 1, T + 1, 2, false, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base + 2, T + 2, 8, false, 16), FB_NEW);
        CHECK_EQ(s.n, 10);
        CHECK_EQ(fb_add(&s, s.base + 9, T, 4, false, 16), FB_DIFFERS);        /* the last byte taken, as another one */
        CHECK_EQ(fb_add(&s, s.base, T + 1, 1, false, 16), FB_DIFFERS);
        CHECK_EQ(s.n, 10);
        CHECK_EQ(fb_add(&s, s.base + 10, T, 7, false, 16), FB_FULL);
        CHECK_EQ(fb_add(&s, s.base + 10, T + 10, 6, false, 16), FB_NEW);
        CHECK_EQ(fb_add(&s, s.base + 16, T, 1, false, 16), FB_FULL);
        CHECK_EQ(fb_add(&s, s.base + 8, T + 8, 8, false, 4), FB_OLD);         /* a limit lowered since: nothing new */
        CHECK(!memcmp(s.b, T, 16));
        CHECK_EQ(fb_add(&s, s.base + 12, T + 12, 2, true, 16), FB_DIFFERS);   /* an end before bytes taken */
        CHECK(!s.fin);
        CHECK_EQ(fb_add(&s, s.base + 16, NULL, 0, true, 16), FB_NEW);
        CHECK(s.fin);
        CHECK_EQ(fb_add(&s, s.base + 16, NULL, 0, true, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base + 14, T + 14, 2, true, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base + 14, T + 14, 2, false, 16), FB_OLD);
        CHECK_EQ(fb_add(&s, s.base + 12, T + 12, 2, true, 16), FB_DIFFERS);
        CHECK_EQ(fb_add(&s, s.base + 16, T, 1, false, 32), FB_DIFFERS);       /* a byte after the end */
        fb_free(&s);
        CHECK(!s.b && !s.n);
    }
    /* random segments of a random stream, some with a wrong byte: what is taken is always a prefix of the stream */
    static uint8_t want[3000];
    int whole = 0;
    for (int run = 0; run < 300; run++) {
        size_t len = 1 + rnd() % sizeof want;
        for (size_t i = 0; i < len; i++)
            want[i] = (uint8_t)rnd();
        firstbytes s = { .base = rnd() };
        for (int k = 0; k < 4000 && s.n < len; k++) {
            size_t at = rnd() % (s.n + 20), n = rnd() % 200;
            at = at > len ? len : at;
            n = n > len - at ? len - at : n;
            uint8_t *d = malloc(n + 1);
            memcpy(d, want + at, n);
            bool wrong = n && !(rnd() % 8);
            size_t w = wrong ? rnd() % n : 0;
            wrong = wrong && at + w < s.n;      /* a byte taken already: a wrong first copy is the stream's own */
            if (wrong)
                d[w] ^= 1;
            size_t had = s.n;
            enum fb_answer a = fb_add(&s, s.base + (uint32_t)at, d, n, false, sizeof want);
            free(d);
            if (at > had)
                CHECK_EQ(a, FB_AHEAD);
            else if (wrong)
                CHECK_EQ(a, FB_DIFFERS);
            else
                CHECK_EQ(a, at + n > had ? FB_NEW : FB_OLD);
            CHECK_EQ(s.n, a == FB_NEW ? at + n : had);
        }
        CHECK(!memcmp(s.b, want, s.n));
        whole += s.n == len;
        fb_free(&s);
    }
    CHECK_EQ(whole, 300);
    return T_DONE();
}
