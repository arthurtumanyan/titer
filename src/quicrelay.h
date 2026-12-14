/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The quic listener ("listen ADDR:PORT quic"): UDP flows sent to titer by TPROXY (or straight
 * to its address), decided by the rules from the ClientHello of the client's QUIC Initials, then
 * relayed. A flow is one client address and port with one original destination. Its datagrams
 * are held until the hello is read (or the flow turns out not to be QUIC), then the first
 * matching rule decides: allow sends them on to the original destination (or the rule's
 * upstream), deny drops them, so that browsers fall back to TCP. Each relayed flow has a socket
 * to its destination and, for TPROXY, one bound to the original destination and connected to
 * the client, from which the replies leave and on which the client's later datagrams arrive.
 * One thread of its own serves all quic listeners.
 */
#ifndef TITER_QUICRELAY_H
#define TITER_QUICRELAY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "sbuf.h"

#define QUIC_PENDING   256              /* flows whose hello is not read yet */
#define QUIC_PENDING_CLIENT 32         /* of them from one client address */
#define QUIC_HOLD      16               /* datagrams held per flow until the decision */
#define QUIC_HOLD_BYTES 65536

/* Opens the UDP socket of every quic listener (or takes it from the titer before a binary
 * upgrade), before the user switch. Nothing to do without a quic listener. */
bool quic_open(const config *c, char *err, size_t errlen);
/* Starts the thread (when there is a quic listener). */
bool quic_start(char *err, size_t errlen);
/* A drain: the listening sockets are closed; the flows go on until they are idle or until the
 * deadline (monotonic ms, 0 = none); then the thread ends. */
void quic_drain(uint64_t deadline_ms);
/* The stop signals: every flow ends now (async-signal-safe). */
void quic_halt(void);
/* Ends the thread: after a drain it waits for the flows (quic_halt cuts that short), otherwise
 * it stops them at once. Closes everything. */
void quic_stop(void);
/* A binary upgrade: the listening sockets, while quic_lock(true) holds off a drain. */
void quic_lock(bool on);
size_t quic_fds(int *out, size_t max);

/* titerctl, from the admin thread (the quic thread answers; nothing without one). quic_conns:
 * one line per flow, as proxy_conns writes them ("ID LISTENER CLIENT DST HOST STATE up=N down=N
 * age=Ns proto=quic|udp"; STATE hello, resolve, flow or dropped), false when out failed. quic_kill: end
 * the flow with that id (ids come from proxy_next_id), true if there was one. */
bool quic_conns(sbuf *out, bool web);
bool quic_kill(uint64_t id);

/* The counters for the metrics, read from any thread. The results of flows are those of the
 * access log plus "killed". */
enum quic_result { QR_CLOSED, QR_DENIED, QR_REFUSED, QR_LOOP, QR_NO_DESTINATION, QR_BAD_HELLO, QR_HELLO_TIMEOUT,
                   QR_RESOLVE_FAILED, QR_RESOLVE_TIMEOUT,
                   QR_DRAINED, QR_STOPPED, QR_KILLED, QR_COUNT };
extern const char *const quic_result_name[QR_COUNT];
typedef struct {
    char     listener[64];              /* the listener's name, or its address when it has none */
    uint64_t active;                    /* flows now */
    uint64_t total[QR_COUNT];           /* flows ended, per result */
} quic_listener_stats;
/* The quic listeners' counters into out (at most max); returns how many quic listeners there are. */
size_t quic_stats(quic_listener_stats *out, size_t max);
/* Bytes relayed by flows, up (client to server) and down, [0] for quic flows and [1] for udp ones. */
void quic_bytes(uint64_t up[2], uint64_t down[2]);

#endif
