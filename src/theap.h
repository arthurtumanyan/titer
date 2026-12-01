/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Binary min-heap of timer nodes, keyed by deadline. Nodes are embedded in the
 * objects they time and remember their position, so changing or removing one is
 * O(log n).
 */
#ifndef TITER_THEAP_H
#define TITER_THEAP_H

#include <stdbool.h>
#include <stdint.h>

#define THEAP_NONE UINT32_MAX

typedef struct {
    uint64_t key;
    uint32_t idx;               /* position in the heap, THEAP_NONE when not in it */
} theap_node;

typedef struct {
    theap_node **a;
    uint32_t     n, cap;
} theap;

static inline void theap_node_init(theap_node *x) { x->key = 0; x->idx = THEAP_NONE; }

/* Insert x with key, or move it if it is already in the heap. False only when
 * growing the heap fails (x is then not in the heap). */
bool theap_set(theap *h, theap_node *x, uint64_t key);
void theap_del(theap *h, theap_node *x);          /* no-op when x is not in the heap */
static inline theap_node *theap_top(const theap *h) { return h->n ? h->a[0] : 0; }
void theap_free(theap *h);

#endif
