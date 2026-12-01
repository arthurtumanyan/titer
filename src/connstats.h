/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Counters of finished TCP connections for /metrics: by the access log's result, a histogram of their
 * duration, and per proxy login (as log_user names it) their number and bytes. Label values come from
 * closed sets (the documented results) or bounded tables (CONNSTATS_USERS logins, the rest as
 * "(other)"), so no client can make the metrics grow without bound.
 */
#ifndef TITER_CONNSTATS_H
#define TITER_CONNSTATS_H

#include <stdint.h>
#include "sbuf.h"

#define CONNSTATS_USERS 4096

/* a connection ended: its result, duration, login label ("" none) and bytes */
void connstats_end(const char *result, uint64_t ms, const char *user, uint64_t up, uint64_t down);
void connstats_prometheus(sbuf *b);

#endif
