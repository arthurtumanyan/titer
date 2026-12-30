/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Handed-over connections (listen option handover): titer reads the first bytes of a LAN client's TCP connection while
 * the kernel forwards it, decides it by the rules, and lets the kernel carry the rest. nftables sends titer the packets
 * that matter through its queue statement (table inet titer, src/syschange.c) and acts on titer's answers, which are
 * labels in the connection's tracking entry (src/nfct.h):
 *
 *   SYN       queue HQ_SYN; INLINE: the connection stays in the kernel's forwarding. Without that label it goes to the
 *             listener as without handover: when a rule only a relay can follow may match, or titer has no room.
 *   client    queue HQ_CLIENT: the client's packets wait there until the first bytes are read and decided.
 *   server    queue HQ_SERVER: its SYN/ACK is looked at, what it sends before the decision waits too; its acknowledgement of every byte
 *             titer decided by gets the label RELEASED, and no later packet is queued.
 *   refusal   the label REFUSED: nftables answers with a reset.
 *
 * Without titer nobody reads the queues: a SYN goes on to the listener's port, where nothing listens, and the other
 * packets are dropped. One thread serves the queues and follows the connections to their end through connection
 * tracking, for the access log, the accounting, the limits and titerctl. Linux only.
 */
#ifndef TITER_HANDOVER_H
#define TITER_HANDOVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "sbuf.h"

enum { HQ_SYN = 29801, HQ_CLIENT = 29802, HQ_SERVER = 29803, HQ_UDP_CLIENT = 29804, HQ_UDP_SERVER = 29805 };    /* the queue
                                         * numbers in the ruleset */
#define HANDOVER_PENDING        4096    /* connections not decided yet */
#define HANDOVER_PENDING_CLIENT 256     /* of them from one client address */
#define HANDOVER_HOLD           48      /* packets of one connection waiting for the decision, of each side */

/* Binds the queues, before the user switch. Nothing to do without a handover listener. After a binary upgrade the
 * titer before hands its queues over once this one serves (handover_give). */
bool handover_open(const config *c, char *err, size_t errlen);
/* Starts the thread (when there is a handover listener). */
bool handover_start(char *err, size_t errlen);
/* A drain: no connection is handed over any more; those in the kernel go on until they end or until the deadline
 * (monotonic ms, 0 = none); then the thread ends. */
void handover_drain(uint64_t deadline_ms);
/* The stop signals: every handed-over connection is cut (async-signal-safe). */
void handover_halt(void);
/* Ends the thread: after a drain it waits for the connections (handover_halt cuts that short), otherwise it cuts them
 * at once. Closes everything. */
void handover_stop(void);

/* A binary upgrade, the old process: the descriptors the new one gets (their number: 2, or 0 when nothing is handed
 * over): the socket of the queues, and a pipe through which every connection comes once the new process serves
 * (handover_give); it reads the queues from then on. */
size_t handover_upgrade_fds(int out[2]);
void handover_give(void);

/* titerctl, from the admin thread. handover_conns: one line per connection, as proxy_conns writes them, STATE hello,
 * resolve, answer (decided, the server has not acknowledged the first bytes yet) or kernel; false when out failed.
 * handover_kill: cut the connection with that id, true if there was one. */
bool handover_conns(sbuf *out);
bool handover_kill(uint64_t id);

/* The counters for the metrics, read from any thread. The results are those of the access log. */
enum handover_result { HR_OK, HR_CLIENT_CLOSED, HR_DENIED, HR_BAD_HELLO, HR_MALFORMED_HTTP, HR_INTERNAL_PAGE, HR_REFUSED,
                       HR_CONNECT_TIMEOUT, HR_IDLE_TIMEOUT, HR_HELLO_STALLED, HR_RULES_CHANGED, HR_KILLED, HR_DRAINED, HR_STOPPED, HR_COUNT };
extern const char *const handover_result_name[HR_COUNT];
typedef struct {
    bool     on;                        /* there is a handover listener */
    uint64_t pending, active;           /* not released yet; carried by the kernel */
    uint64_t relayed;                   /* left to the listener at their SYN */
    uint64_t total[HR_COUNT];           /* ended, per result */
    uint64_t up, down;                  /* bytes, IP headers included, as connection tracking counts them */
} handover_stats;
void handover_get_stats(handover_stats *s);

#endif
