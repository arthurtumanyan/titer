/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Traffic accounting per host name and per client address (titer.conf(5) account_max):
 * connections, denied connections and bytes in each direction, added once when a
 * connection ends. Two fixed tables of at most account_max entries each, shared by all
 * workers without locks; when a table is full, further names count under "(other)".
 */
#ifndef TITER_ACCOUNT_H
#define TITER_ACCOUNT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum acc_table { ACC_HOSTS, ACC_CLIENTS };
enum acc_order { ACC_BY_BYTES, ACC_BY_CONNS, ACC_BY_DENIED };

#define ACC_KEY_MAX 254                 /* a host name (253) or an IPv6 address, and the NUL */
#define ACC_OTHER "(other)"
#define ACC_NOHOST "(none)"             /* connections without a host name */

typedef struct {
    char     key[ACC_KEY_MAX];
    uint64_t conns, denied, up, down;
} acc_row;

/* max entries per table (0: accounting off); clients: also the per-client table
 * (account_clients). False when out of memory. Not thread-safe: called once before the
 * workers start (and account_free after they stopped). */
bool account_init(uint32_t max, bool clients);
bool account_clients_enabled(void);
void account_free(void);
bool account_enabled(void);

/* One finished connection. host: normalized name or NULL; client: the client as the records
 * name it (clientaddr_text without the port); not used when the per-client table is off. */
void account_add(const char *host, const char *client, uint64_t up, uint64_t down, bool denied);
/* Bytes of a connection that is still open, without counting a connection (account_add counts it, with
 * the bytes not added so far, when it ends): long connections show their bytes while they last. */
void account_bytes(const char *host, const char *client, uint64_t up, uint64_t down);
#define ACCOUNT_FLUSH_MS 1000           /* how often an open connection adds its bytes, at most */

/* The n largest rows of a table (by bytes up+down, or by connections), largest first; ties in
 * key order. Returns how many were written. */
size_t account_top(enum acc_table t, enum acc_order by, acc_row *out, size_t n);

/* Every row of a table, in table order (for metrics). */
void account_each(enum acc_table t, void (*cb)(const acc_row *r, void *arg), void *arg);

/* What was added to each row since the previous call (rows without change are skipped); for
 * one caller only (account_redis). The "(other)" row comes last. */
void account_delta(enum acc_table t, void (*cb)(const acc_row *d, void *arg), void *arg);

/* Rows in use in a table (not counting "(other)"). */
size_t account_rows(enum acc_table t);

#endif
