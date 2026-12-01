/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The admin threads: the read-only HTTP endpoint (titer.conf(5) admin: GET /metrics, GET
 * /stats; a login of admin_users on every request when that is set) and the control socket
 * for titerctl(8) (admin_socket: a unix socket answered only for root and titer's own user),
 * a thread each. One request per connection, each within 2 s. The HTTP thread serves its
 * connections non-blocking in one poll loop, within the limits below, and renders a body at
 * most once a second (the cache).
 *
 * Control protocol: the client sends one line, "COMMAND [ARGS]\n"; titer answers "OK\n" and
 * the output, or "ERR message\n", and closes. The commands: admin_command.
 */
#ifndef TITER_ADMIN_H
#define TITER_ADMIN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "sbuf.h"
#include "users.h"

#define ADMIN_REQ_MAX 8192              /* a request line or HTTP head */
#define ADMIN_TIMEOUT_MS 2000           /* to read a request and to write its answer */
#define ADMIN_OUT_MAX ((size_t)64 << 20)

/* The HTTP endpoint's limits (titer.conf(5) admin) */
#define ADMIN_HTTP_TOP_MAX 1000         /* /stats?top=N: larger N are clamped */
#define ADMIN_HTTP_CONNS 64             /* connections at a time; more are refused at once (503) */
#define ADMIN_CLIENT_CONNS 8            /* per client address (IPv6: per /64); more: 429 */
#define ADMIN_CLIENT_RATE 10            /* requests a second per client address ... */
#define ADMIN_CLIENT_BURST 20           /* ... and at most this many at once */
#define ADMIN_CLIENTS 256               /* client addresses remembered; the oldest is replaced */
#define ADMIN_CACHE_MS 1000             /* a body is rendered at most once in this time ... */
#define ADMIN_CACHE_N 8                 /* ... per variant (/metrics, /stats with each top), for this many */
#define ADMIN_BACKOFF_MIN_MS 250        /* after a failed login the address is refused this long, */
#define ADMIN_BACKOFF_MAX_MS 8000       /* doubled with each failure up to this; */
#define ADMIN_BACKOFF_RESET_MS 60000    /* the count starts again after this long without one */
#define ADMIN_PREFIXES 256              /* networks (IPv4 /24, IPv6 /48) whose failed logins are counted together */
#define ADMIN_SIDE 1024                 /* slots for the networks that find no place there (by a keyed hash) */
#define ADMIN_NET_ADDRS 2               /* failing addresses that put their network in a backoff */
#define ADMIN_TRUST_MS 86400000         /* an address that logged in well this long ago is trusted: always checked */
#define ADMIN_NET_CHECKS 2              /* logins of untrusted addresses checked in each backoff of their network */
#define ADMIN_AUTH_RATE 5               /* logins of untrusted addresses checked a second, process-wide, ... */
#define ADMIN_AUTH_BURST 10             /* ... and at most this many at once; beyond: 429 unchecked */
#define ADMIN_AUTH_FAILING_RATE 3       /* the share of them that logins with recent failures may use, ... */
#define ADMIN_AUTH_FAILING_BURST 6      /* ... the rest is kept for the others */

/* Requests refused, by reason: a failed login (401), a connection limit, the request rate or
 * the render budget, an address (or its network) in its backoff after a failed login, and a login of
 * an untrusted address beyond the process-wide rate of checked logins. */
enum { ADMIN_REFUSED_AUTH, ADMIN_REFUSED_LIMIT, ADMIN_REFUSED_RATE, ADMIN_REFUSED_BACKOFF, ADMIN_REFUSED_AUTH_RATE,
       ADMIN_REFUSED_KINDS };
extern const char *const admin_refused_name[ADMIN_REFUSED_KINDS];
typedef struct {
    uint64_t refused[ADMIN_REFUSED_KINDS];
    uint64_t renders_metrics, renders_stats;    /* bodies rendered for the HTTP endpoint */
} admin_stats;
void admin_get_stats(admin_stats *s);

/* Opens the sockets (so that errors stop the start; before titer switches its user). */
bool admin_open(const config *c, char *err, size_t errlen);
/* The warning for an 'admin' endpoint without a login (no admin_users, and not 'admin_users none'): on
 * loopback too, as every local user reaches loopback. False: nothing to warn about. */
bool admin_no_login_warning(const config *c, char *out, size_t outlen);

/* Starts the thread that answers on the sockets admin_open opened. */
bool admin_start(char *err, size_t errlen);
void admin_stop(void);

/* A binary upgrade: admin_fds, the listening sockets for the new process (which takes the ones
 * its configuration still names; returns how many); admin_handover: this process stops
 * answering and leaves the admin socket's path to the new one. */
size_t admin_fds(int fds[3]);
void admin_handover(void);

/* One control command (without the newline). Writes the output to out; false with the
 * reason in out (no "ERR") when the command fails. */
bool admin_command(const char *line, sbuf *out);

/* One HTTP request head, its login checked against users (NULL: no login). ADMIN_HTTP_REPLY,
 * _DENIED (401, a wrong login) or _LOGIN (401, no login sent) with the whole response in out;
 * _METRICS or _STATS (top: N of /stats?top=N, clamped to ADMIN_HTTP_TOP_MAX) when that body is to
 * be sent. */
enum { ADMIN_HTTP_REPLY, ADMIN_HTTP_DENIED, ADMIN_HTTP_METRICS, ADMIN_HTTP_STATS, ADMIN_HTTP_LOGIN };
int admin_http_route(const char *head, size_t len, const px_users *users, size_t *top, sbuf *out);

/* The same with the body rendered: the whole response (status line, headers, body) to out. */
void admin_http(const char *head, size_t len, const px_users *users, sbuf *out);

#endif
