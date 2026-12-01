/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Timer heap against a brute-force reference: random inserts, key changes (up and
 * down), deletions of arbitrary nodes; after every operation the minimum must match
 * and every node's position must be consistent.
 */
#include <stdlib.h>
#include "t.h"
#include "theap.h"

enum { N = 300 };
static theap_node nodes[N];
static bool in[N];
static uint64_t keys[N];
static uint64_t rng = 0x9e3779b97f4a7c15ULL;
static uint64_t rnd(uint64_t n) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng % n; }

static bool consistent(const theap *h)
{
    for (uint32_t i = 0; i < h->n; i++) {
        if (h->a[i]->idx != i)
            return false;
        if (i && h->a[(i - 1) / 2]->key > h->a[i]->key)
            return false;                     /* heap order */
    }
    uint32_t count = 0;
    for (int i = 0; i < N; i++) {
        if (in[i]) {
            count++;
            if (nodes[i].idx == THEAP_NONE || h->a[nodes[i].idx] != &nodes[i] || nodes[i].key != keys[i])
                return false;
        } else if (nodes[i].idx != THEAP_NONE) {
            return false;
        }
    }
    return count == h->n;
}

int main(void)
{
    /* proves: F-PROXY-TIMEOUTS */
    theap h = { 0 };
    for (int i = 0; i < N; i++)
        theap_node_init(&nodes[i]);
    CHECK(theap_top(&h) == NULL);
    long bad = 0;
    for (int op = 0; op < 200000; op++) {
        int i = (int)rnd(N);
        uint64_t k = rnd(op % 3 ? 50 : 1000000);          /* many equal keys some of the time */
        if (rnd(3)) {
            CHECK(theap_set(&h, &nodes[i], k));
            in[i] = true;
            keys[i] = k;
        } else {
            theap_del(&h, &nodes[i]);
            in[i] = false;
        }
        uint64_t min = UINT64_MAX;
        for (int j = 0; j < N; j++)
            if (in[j] && keys[j] < min)
                min = keys[j];
        theap_node *t = theap_top(&h);
        if ((min == UINT64_MAX) != (t == NULL) || (t && t->key != min) || (op % 97 == 0 && !consistent(&h)))
            bad++;
    }
    CHECK_EQ(bad, 0);
    CHECK(consistent(&h));
    /* draining in order gives sorted keys */
    uint64_t prev = 0;
    int drained = 0;
    for (theap_node *t; (t = theap_top(&h)); drained++) {
        CHECK(t->key >= prev);
        prev = t->key;
        theap_del(&h, t);
        in[t - nodes] = false;
    }
    CHECK(consistent(&h));
    CHECK(drained > 0);
    theap_del(&h, &nodes[0]);                             /* deleting a node not in the heap */
    CHECK_EQ(h.n, 0);
    theap_free(&h);
    return T_DONE();
}
