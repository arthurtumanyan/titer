/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Active health checks of upstream lists: one thread connects to every upstream of
 * every rule that has two or more (and no 'via') each health_interval, and reports to
 * lb.c. "tcp" needs the connection to be accepted; "tls" also needs the server to answer
 * a ClientHello with a TLS record (a handshake message or an alert).
 */
#ifndef TITER_HEALTH_H
#define TITER_HEALTH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

/* Starts the checker. Each round takes the current configuration (live.h): no checks while
 * health_check is off, so a reload can turn them on and off. False if the thread cannot start. */
bool health_start(const config *c);
void health_stop(void);

/* The ClientHello sent by "tls" checks: TLS 1.2 and 1.3 offered, an empty key_share (a
 * TLS 1.3 server answers with a HelloRetryRequest), with sni as the server name when given. Returns its length, 0 if cap is too small. Exposed for tests. */
size_t health_client_hello(const char *sni, uint8_t *out, size_t cap);

#endif
