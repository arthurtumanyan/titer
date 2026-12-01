/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Deny events (titer.conf(5) events) and the accounting counters in Redis (account_redis).
 * Workers hand an event (one JSON object) to a bounded queue and never wait: when the queue
 * is full the event is dropped and counted. One thread sends the queued events to every
 * sink: Redis PUBLISH (one message per event), a unix datagram socket (one datagram per
 * event) or an HTTP POST (a JSON array of up to 100 events per request). The same thread
 * adds the accounting deltas to Redis hashes every account_interval.
 */
#ifndef TITER_EVENTS_H
#define TITER_EVENTS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

#define EVENTS_QUEUE 1024               /* events waiting to be sent */
#define EVENTS_LINE 1024                /* longest event */
#define EVENTS_BATCH 100                /* events per HTTP request */

/* Starts the thread when there is a sink or account_redis; true when nothing to do. */
bool events_start(const config *c, char *err, size_t errlen);
void events_stop(void);
bool events_enabled(void);

/* One event, a JSON object without a newline. Never blocks. */
void events_push(const char *json, size_t len);

typedef struct {
    uint64_t queued, dropped;       /* accepted into the queue; refused because it was full */
    uint64_t sent, failed;          /* deliveries (event x sink) that worked, that failed */
    uint64_t account_pushes, account_failures;
} events_stats_t;
void events_stats(events_stats_t *s);

/* PREFIX:client:KEY: the longest prefix (a Redis key, 511), the kind and the longest row key */
#define ACCT_HKEY_MAX (511 + 8 + 254)

/* For tests: the Redis commands that add one accounting row (HINCRBY PREFIX:host:KEY ...),
 * appended to out; returns the number of commands (each answered by one reply), -1 when they
 * do not fit. */
int events_account_commands(const char *prefix, const char *kind, const char *key, uint64_t conns,
                            uint64_t denied, uint64_t up, uint64_t down, char *out, size_t cap, size_t *len);

#endif
