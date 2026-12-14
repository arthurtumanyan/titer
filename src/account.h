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
#include <sys/socket.h>

#include "feature.h"

/* ACC_DNS_ONLY (feature api): the client addresses whose DNS queries came over UDP alone (no row in ACC_CLIENTS),
 * a table of its own of account_max rows with its own "(other)", so that forged datagram sources never take a row
 * of ACC_CLIENTS; its rows count dns_queries, dns_up, dns_down and denied only, and are never moved to ACC_CLIENTS */
enum acc_table { ACC_HOSTS, ACC_CLIENTS, ACC_DNS_ONLY };
enum acc_order { ACC_BY_BYTES, ACC_BY_CONNS, ACC_BY_DENIED, ACC_BY_DNS };

#define ACC_KEY_MAX 254                 /* a host name (253) or an IPv6 address, and the NUL */
#define ACC_OTHER "(other)"
#define ACC_NOHOST "(none)"             /* connections without a host name */
#define ACC_FIXED_ROWS 1                /* "(other)": the row beside account_rows */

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
/* how often an open connection adds its bytes, at most */
#define ACCOUNT_FLUSH_MS 1000

/* The host row of a connection or flow without a host name, from client to dst, into out (cap >= ACC_KEY_MAX): the name
 * the client looked up through a dns listener and got dst's address for (account_name_put), else dst's address
 * ("10.0.0.1", "fd00::1"); ACC_NOHOST without dst. *ref (0 at first, kept with the connection) holds the choice made
 * at the first call, so that a connection stays in one row: a name while its entry is not overwritten, else the
 * address. */
void account_key(const struct sockaddr_storage *client, const struct sockaddr_storage *dst, uint16_t *ref, char *out,
                 size_t cap);
/* An answer a dns listener relayed: client asked for name (a normalized host name) and got addr (16 bytes, IPv4 as
 * IPv4-mapped IPv6), valid for ttl seconds (kept ACC_NAME_MIN_S to ACC_NAME_MAX_S). Entries are kept in a table of
 * ACC_NAMES places, made at the first answer, a place chosen by a keyed hash (SipHash-2-4, a key made at each start)
 * of client and address (a newer answer for the same place replaces the older); nothing while accounting is off. Any thread. */
/* The addresses a TCP handshake proved (an accepted connection of a TCP listener or of a dns listener's TCP socket),
 * the full address, never the form the records give it (client_address): ACC_PROVEN places by a keyed hash, each kept
 * ACC_PROVEN_S after the address's last handshake, allocated at the first (about 24 KB). dns.c keeps the names of a UDP
 * answer only for a proven address: a datagram's source, or a UDP flow's, proves nothing. Any thread. */
#define ACC_PROVEN 1024
#define ACC_PROVEN_S 3600
void account_tcp_seen(const struct sockaddr_storage *peer);
bool account_tcp_proven(const struct sockaddr_storage *peer);
#define ACC_NAMES 1024
#define ACC_NAME_MIN_S 300
#define ACC_NAME_MAX_S 3600
void account_name_put(const struct sockaddr_storage *client, const uint8_t addr[16], const char *name, uint32_t ttl);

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
