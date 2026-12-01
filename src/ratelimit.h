/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Bandwidth limits ('ratelimit' action). A bucket is one 64-bit "theoretical arrival
 * time" (GCRA, the virtual-scheduling form of a token bucket), so a bucket shared by
 * several workers needs no lock: sending n bytes moves it n/rate seconds into the future,
 * and a sender may run at most the burst window ahead of the clock.
 *
 * Times are microseconds of CLOCK_MONOTONIC. Rates are bytes per second, 1 .. 2^40.
 */
#ifndef TITER_RATELIMIT_H
#define TITER_RATELIMIT_H

#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>

#define RL_BURST_US   100000      /* a sender may be 0.1 s of traffic ahead ... */
#define RL_BURST_MIN  16384       /* ... and always at least 16 KiB */

/* Microseconds of credit a bucket of this rate can hold. */
uint64_t rl_burst_us(uint64_t rate);

/* Bytes that may be sent now (0 .. burst). */
uint64_t rl_allowed(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t now_us);

/* Account n bytes sent now. */
void rl_consume(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t n, uint64_t now_us);

/* Microseconds until at least `want` bytes may be sent (0 = now). want must not exceed
 * the burst, rl_burst_us(rate) * rate / 10^6. */
uint64_t rl_wait_us(atomic_uint_fast64_t *tat, uint64_t rate, uint64_t want, uint64_t now_us);

/* How many bytes to wait for before reading again: about 1/50 s of traffic, 1 KiB .. 64 KiB,
 * never more than the burst. Keeps a throttled connection to at most ~50 wake-ups a second. */
uint64_t rl_chunk(uint64_t rate);

/* Shared buckets for 'per client': one per (rule, client address), counted by the
 * connections using it and removed with the last one. */
typedef struct rl_entry rl_entry;
typedef struct rl_table rl_table;

rl_table *rl_table_new(void);
void rl_table_free(rl_table *t);
/* NULL when out of memory. */
rl_entry *rl_table_get(rl_table *t, const void *rule, const uint8_t client[16]);
void rl_table_put(rl_table *t, rl_entry *e);
atomic_uint_fast64_t *rl_entry_tat(rl_entry *e, int dir);
uint32_t rl_table_size(rl_table *t);       /* entries in use, for tests */

#endif
