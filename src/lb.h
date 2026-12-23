/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Upstream lists: the state titer keeps per upstream address (open connections, up or
 * down), and the choice of an upstream for a new connection.
 *
 * The state lives in one process-wide table keyed by address, so that it is shared by
 * all workers and by the health checker, and survives rule reloads: a rule set that
 * names the same address again finds its state. Slots are never removed; the table
 * holds LB_MAX_BACKENDS addresses (more are balanced without health state).
 */
#ifndef TITER_LB_H
#define TITER_LB_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

#include "rules.h"

#define LB_MAX_BACKENDS 4096

typedef struct backend {
    struct sockaddr_storage addr;
    atomic_bool          used;        /* slot filled; addr is valid once this reads true */
    atomic_uint_fast32_t active;      /* open connections through this upstream (leastconn) */
    atomic_bool          down;
    atomic_uint_fast32_t fails;       /* consecutive failures */
    atomic_uint_fast32_t oks;         /* consecutive successful checks while down */
    atomic_uint_fast64_t retry_at_ms; /* without active checks: when a down upstream is tried again */
} backend;

typedef struct {
    uint32_t rise, fall;              /* checks to come up, failures to go down */
    uint64_t retry_ms;                /* without active checks: down time before a retry */
    bool     active_checks;           /* a checker reports; real traffic does not bring an upstream up */
} lb_params;

void lb_init(const lb_params *p);    /* also while in use (a reload) */
void lb_reset(void);                  /* forget all state (tests) */

/* The state for addr, created if needed. NULL if the table is full. */
backend *lb_backend(const struct sockaddr_storage *addr);

/* The upstreams named by the rules in force (those with state), in table order: an address a reload took out keeps its
 * slot, never its place in GET /stats and /metrics. */
void lb_each(void (*cb)(const backend *b, void *arg), void *arg);

/* Its position in the table, 0 .. LB_MAX_BACKENDS-1. */
size_t lb_index(const backend *b);

/* Is it usable for new connections at now_ms? NULL (no state) counts as up. */
bool lb_usable(const backend *b, uint64_t now_ms);

/* Results, from the health checker (check = true) or from real connections. A failure
 * counts the same from either; a success from a real connection brings a down upstream up
 * at once, checks need health_rise of them. Each returns true when the report changed
 * up/down (for logging). */
bool lb_report_ok(backend *b, bool check);
bool lb_report_fail(backend *b, uint64_t now_ms);

/* Choose one of r->upstreams for a new connection. For a rule with 'via', up/down state is
 * ignored (the proxy may reach an upstream titer cannot); open connections still count.
 *   be[i]    state of upstreams[i] (NULL = none),
 *   tried    bit i set: upstreams[i] was already tried for this connection,
 *   client   16-byte client address (lb hash),
 *   seq      a number that grows by one per connection of this rule (rr, weighted, ties).
 * Usable upstreams are preferred; when none is left, the untried ones are tried anyway.
 * Returns the index, or -1 when every upstream was tried. */
int lb_choose(const rule_t *r, backend *const *be, uint32_t tried, const uint8_t client[16], uint64_t seq,
              uint64_t now_ms);

/* The rendezvous score of (client, upstream) used by lb hash; exposed for tests. */
uint64_t lb_hash_score(const uint8_t client[16], const struct sockaddr_storage *up);

#endif
