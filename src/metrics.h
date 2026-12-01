/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * What the admin endpoint and titerctl show: Prometheus text (GET /metrics) and JSON
 * (GET /stats, titerctl stats). Both read the shared counters without stopping anything.
 */
#ifndef TITER_METRICS_H
#define TITER_METRICS_H

#include <stddef.h>
#include "sbuf.h"

void metrics_started(void);                     /* the start time, for the uptime */
/* The per-host families of metrics_prometheus: the host names with the most bytes, this many. */
#define METRICS_HOSTS_MAX 10000
#define METRICS_HOSTS_TEXT "10000"
void metrics_prometheus(sbuf *b);
void metrics_json(sbuf *b, size_t top);         /* top: rows per host and client list */

#endif
