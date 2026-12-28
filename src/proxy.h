/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The proxy: listeners, worker threads, connections.
 */
#ifndef TITER_PROXY_H
#define TITER_PROXY_H

#include <stdbool.h>
#include <stdint.h>

#include "config.h"
#include "users.h"
#include "sbuf.h"
#include "rules.h"
#include "sysd.h"
#include "pages.h"

/* Rules and listen modes the running proxy supports in this version. Writes a
 * message and returns false if the configuration asks for more. */
bool proxy_check_supported(const config *c, char *err, size_t errlen);

/* The rule part of that check, for a rule set before it is published (reloads). */
bool proxy_check_rules(const ruleset *rs, char *err, size_t errlen);

/* Create the listening sockets: one per worker and listener, unless sockets were handed over
 * for it (systemd, the titer before a binary upgrade). Those are spread over the workers: each
 * has its own when there are enough, otherwise they share them. They are closed here; the
 * workers have copies. */
bool proxy_listen(const config *c, const sysd_sock *handed, size_t n_handed, char *err, size_t errlen);

/* A reload: apply the settings of c that the workers share (max_connections_per_client and
 * max_connections in the per-client table, the health_* parameters of upstream lists); the
 * rest each connection takes from its own version (live.h). False with err: unchanged. */
bool proxy_reconfigure(const config *c, char *err, size_t errlen);
/* After proxy_run and once no other thread reconfigures (sources_stop): the shared tables freed. */
void proxy_free(void);

/* Start the workers, tell systemd READY=1 (or the previous titer that this one serves) and run
 * until proxy_stop() is called, or a drain has ended (sending WATCHDOG=1 while every worker
 * answers, when systemd asks for it, and starting binary upgrades); returns after all
 * connections are closed. */
int proxy_run(const config *c);

/* Async-signal-safe. proxy_upgrade: start a binary upgrade (upgrade.h) from the main thread. */
void proxy_stop(void);
/* The sender of a SIGTERM or SIGINT (siginfo si_code, si_pid, si_uid), logged by the main thread when titer stops
 * or the signal lets a drain go on. Called by the handler before proxy_term/proxy_stop. Async-signal-safe. */
void proxy_signal_from(int sig, int code, int pid, unsigned uid);
void proxy_upgrade(void);

/* a page of titer's own in a TLS session not given: the alert
 * instead (unable: no session could be made there; limit: the sessions under way), or the session ended (refused,
 * timeout, failed) */
enum dpage_fail { DPF_UNABLE, DPF_LIMIT, DPF_REFUSED, DPF_TIMEOUT, DPF_FAILED, DPF_N };
/* How a denial was answered: the 403 page of plain HTTP (also the 403 of a CONNECT), the TLS alert, a close, a
 * reset, a SOCKS reply code (a CONNECT refused before its answer). */
enum deny_answer { DA_PAGE, DA_ALERT, DA_CLOSE, DA_RESET, DA_REPLY, DA_N };
/* How a connection that failed before anything was relayed was answered: the error page (an HTTP request, a
 * CONNECT), a TLS alert, a SOCKS reply code; a reset is not counted here. */
enum error_answer { EA_PAGE, EA_ALERT, EA_REPLY, EA_N };

/* Counters, read by the metrics and by tests. */
typedef struct {
    uint64_t accepted, active, refused_limit, refused_loop, denied, closed;
    uint64_t deny_answer[DA_N];         /* how denials were answered */
    uint64_t error_answer[EA_N];        /* how failures before the relay were answered */
    uint64_t ipages[PG_N][2];           /* answers of the router's own hosts by page, over HTTP [0] and HTTPS [1] */
    uint64_t ipage_fail[DPF_N];         /* their TLS sessions not made: the alert instead */
    uint64_t bytes_up, bytes_down;
    uint64_t socks[3];                  /* SOCKS requests served: version 4, 4a, 5 */
} proxy_stats;
void proxy_get_stats(proxy_stats *s);

/* What this titer is, for /stats: its name in Via (proxy_name or the random one), and the
 * listen modes it has, each once, in the order of the listeners ("transparent", "tproxy",
 * "reverse", "proxy", "socks", "sni", "dns"). */
const char *proxy_self_name(void);
#define PROXY_PIPE_POOL 32              /* empty pipes each worker keeps for its next connections */
#define PROXY_ROLES 8                   /* listener modes, the roles in /stats */
void proxy_roles(const char *roles[PROXY_ROLES], size_t *n);

/* titerctl. proxy_conns: one line per open connection ("ID LISTENER CLIENT DST HOST STATE
 * up=N down=N age=Ns"); proxy_kill: close the connection with that id, true if there was one;
 * proxy_drain: stop accepting, and return from proxy_run when every connection has ended (or
 * at timeout_ms, 0 = no limit, when the rest are closed). Called from the admin thread. */
bool proxy_conns(sbuf *out, bool web);
bool proxy_kill(uint64_t id);
/* After proxy_users or proxy_user_features changed: end every open connection whose login is not
 * in users any more or lacks the feature the connection uses (result user-revoked). The number
 * ended. From the sources thread. */
uint32_t proxy_revoke_users(const px_users *users);
void proxy_drain(uint64_t timeout_ms);
/* SIGTERM: during a drain with an end (its deadline, or drain_timeout from now, whichever comes
 * first), the drain goes on to that end and true is returned; otherwise (no drain, a drain without
 * any end, a second SIGTERM) false, and the caller stops (proxy_stop). Async-signal-safe. */
bool proxy_term(void);

/* The proxy's count of open connections per client address (max_connections_per_client), for a connection it does not
 * see (src/handover.c): climit_acquire and climit_release on its table, between proxy_listen and proxy_free. Any
 * thread. */
bool proxy_client_acquire(const uint8_t addr[16], bool *counted);
void proxy_client_release(const uint8_t addr[16]);

/* The next connection id (from 1). QUIC flows take theirs here too, so that every id titerctl
 * shows is unique. The count goes on across a binary upgrade (proxy_ids_handover, proxy_ids_continue) and
 * starts at 1 again only when the service starts again. Any thread. */
uint64_t proxy_next_id(void);
/* The old process of a binary upgrade: the first id of the new process (PROXY_ID_GAP above this one's next, so
 * that the connections this one accepts until it hands over keep ids of their own), remembered until
 * proxy_ids_handover_failed. */
#define PROXY_ID_GAP (1ull << 24)
uint64_t proxy_ids_handover(void);
void proxy_ids_handover_failed(void);
/* The new process: ids from first on, and the time the service started (seconds since the epoch), as the titer
 * before handed them over; before the workers start. */
void proxy_ids_continue(uint64_t first, int64_t started);
/* when the service started (seconds since the epoch): this process's start, or that of the titer whose binary
 * upgrade started it */
int64_t proxy_started(void);

#ifdef __OpenBSD__
/* a rule's mark on OpenBSD (the routing table of the connection, SO_RTABLE): false with the reason when the pledge
 * has not kept "wroute" or the table does not exist */
bool proxy_rtable_ok(uint32_t t, char *err, size_t errlen);
#endif

#endif
