/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * How titer's own records name a client (titer.conf(5) client_address): the access log, deny
 * events, the per-client accounting rows (/stats, titerctl top, account_redis) and titerctl
 * conns. "full" keeps the address (with the port where the record has one); "truncate" keeps
 * only a network prefix ("192.0.2.0/24"); "hash" replaces the address by a keyed SipHash-2-4
 * of it ("h:" and 16 hex digits). Connections themselves (rules, limits, PROXY headers) always
 * use the real address.
 */
#ifndef TITER_CLIENTADDR_H
#define TITER_CLIENTADDR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "config.h"

#define CLIENTADDR_LEN 64               /* enough for every form, NUL included */

/* Takes the mode from c and, for "hash", reads the key file (32 hex digits) or makes a random
 * key. Not thread-safe: called once before the workers start. */
bool clientaddr_init(const config *c, char *err, size_t errlen);

/* The client as the records name it; port: add the port in "full" mode ("1.2.3.4:80"). */
void clientaddr_text(const struct sockaddr_storage *a, bool port, char *out, size_t n);

/* A proxy login as the records name it (titer.conf(5) log_user): "full" the name, "hash" "h:" and 16 hex
 * digits of a keyed SipHash-2-4, "none" (and no login) "". */
void clientaddr_user(const char *user, char *out, size_t n);
void clientaddr_set_user(uint8_t mode, const uint8_t key[16]);    /* for tests */

/* SipHash-2-4 (Aumasson and Bernstein) of data under a 16-byte key. */
uint64_t siphash24(const uint8_t key[16], const void *data, size_t len);

/* For tests: the mode and key used without a configuration. */
void clientaddr_set(uint8_t mode, uint8_t v4_bits, uint8_t v6_bits, const uint8_t key[16]);

#endif
