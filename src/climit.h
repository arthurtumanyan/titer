/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Open connections per client address (max_connections_per_client), shared by all
 * workers: striped hash tables, linear probing with backward-shift deletion.
 */
#ifndef TITER_CLIMIT_H
#define TITER_CLIMIT_H

#include <stdbool.h>
#include <stdint.h>

typedef struct climit climit;

/* max = 0 disables the limit (acquire always succeeds, nothing is stored).
 * capacity = how many different clients can be open at the same time (use max_connections). */
climit *climit_new(uint32_t max, uint32_t capacity);
void climit_free(climit *l);

/* A new limit and capacity while the table is in use (a reload). The clients counted so far
 * stay counted; a client above a lower limit is refused until it is below it. False: out of
 * memory, nothing changed. */
bool climit_set(climit *l, uint32_t max, uint32_t capacity);

/* addr: 16 bytes (IPv4 as IPv4-mapped IPv6). False: the client is at its limit, or the
 * table is full (fail closed); nothing was counted. *counted: true when the connection was
 * counted and has to be released (not when the limit is off). */
bool climit_acquire(climit *l, const uint8_t addr[16], bool *counted);
void climit_release(climit *l, const uint8_t addr[16]);
uint32_t climit_count(climit *l, const uint8_t addr[16]);    /* for tests */

#endif
