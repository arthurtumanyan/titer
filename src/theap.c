/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdlib.h>

#include "theap.h"

static void put(theap *h, uint32_t i, theap_node *x)
{
    h->a[i] = x;
    x->idx = i;
}

static void up(theap *h, uint32_t i)
{
    theap_node *x = h->a[i];
    while (i) {
        uint32_t p = (i - 1) / 2;
        if (h->a[p]->key <= x->key)
            break;
        put(h, i, h->a[p]);
        i = p;
    }
    put(h, i, x);
}

static void down(theap *h, uint32_t i)
{
    theap_node *x = h->a[i];
    for (;;) {
        uint32_t c = 2 * i + 1;
        if (c >= h->n)
            break;
        if (c + 1 < h->n && h->a[c + 1]->key < h->a[c]->key)
            c++;
        if (x->key <= h->a[c]->key)
            break;
        put(h, i, h->a[c]);
        i = c;
    }
    put(h, i, x);
}

bool theap_set(theap *h, theap_node *x, uint64_t key)
{
    if (x->idx != THEAP_NONE) {
        uint64_t old = x->key;
        x->key = key;
        if (key < old)
            up(h, x->idx);
        else
            down(h, x->idx);
        return true;
    }
    if (h->n == h->cap) {
        uint32_t nc = h->cap ? h->cap * 2 : 1024;
        theap_node **na = realloc(h->a, nc * sizeof *na);
        if (!na)
            return false;
        h->a = na;
        h->cap = nc;
    }
    x->key = key;
    put(h, h->n++, x);
    up(h, x->idx);
    return true;
}

void theap_del(theap *h, theap_node *x)
{
    uint32_t i = x->idx;
    if (i == THEAP_NONE)
        return;
    x->idx = THEAP_NONE;
    theap_node *last = h->a[--h->n];
    if (i == h->n)
        return;
    put(h, i, last);
    if (i && h->a[(i - 1) / 2]->key > last->key)
        up(h, i);
    else
        down(h, i);
}

void theap_free(theap *h)
{
    free(h->a);
    h->a = 0;
    h->n = h->cap = 0;
}
