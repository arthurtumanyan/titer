/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The drops of firewall_forward deny (build feature firewall): the chain forward_deny of table inet titer hands
 * each dropped packet (at most 1000 a second) to NFLOG group FW_NFLOG_GROUP; one thread reads them through
 * nfnetlink_log and counts them per protocol and destination port, for titer_forward_dropped_total and /stats, and
 * per flow (client, protocol, destination address and port; FWLOG_FLOWS of them, the least recently refused dropped
 * first): the first refusal of a flow is written to the access log at once (result forward-denied, listener
 * firewall) and to the denials of the feature api, later ones as one line with their count at most every
 * FWLOG_SUMMARY_S seconds, FWLOG_LINES_S lines a second in all (beyond it a line waits for the next second; the
 * refusals of a flow dropped before a line named them are summed up in one line of client "-").
 * Binding the group needs CAP_NET_ADMIN: titer binds it at the start, before it switches the user, and keeps no
 * capability for it. A binary upgrade hands the bound socket to the new process (TITER_FDS); a reload that turns
 * deny on finds no socket and, without the capability, says so (reason restart_needed): the packets are dropped
 * all the same, only not counted until titer restarts.
 */
#ifndef TITER_FWLOG_H
#define TITER_FWLOG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "sbuf.h"

#define FWLOG_KEYS 128              /* protocol and port pairs counted apart; the rest per protocol as "other" */
#define FWLOG_FLOWS 4096            /* flows (client, protocol, destination address and port) whose refusals are summed
                                       up for the access log; beyond it the least recently refused one is dropped */
#define FWLOG_SUMMARY_S 60          /* a flow's summary line at most once a minute (its first refusal at once) */
#define FWLOG_LINES_S 100           /* access log lines of refusals a second, all flows together */
#define FWLOG_TOP 16                /* the flows refused most in /stats forward_drops.top */

/* Opens and binds the group when c asks for firewall_forward deny (before the user switch). */
void fwlog_open(const config *c);
/* The bound socket for the new process of a binary upgrade, or -1. */
int fwlog_fd(void);
/* The new process serves: this one stops reading the socket it handed over. */
void fwlog_handover(void);
/* Starts the reader (after the system call filter is in place); false if the thread cannot start. */
bool fwlog_start(void);
void fwlog_stop(void);

/* titer_forward_dropped_total{proto,port} and titer_forward_drop_log{reason} (1 while the group is bound) */
void fwlog_prometheus(sbuf *b);
/* ,"forward_drops":{"bound":B,"reason":R,"lost":N,"dropped":[{"proto":"tcp","port":8080,"packets":N}...],
 *  "flows":N,"flows_evicted":N,"unlogged":N,"top":[{"client":C,"dst":D,"proto":P,"port":N,"packets":N,"first":T,
 *  "last":T}...]} */
void fwlog_json(sbuf *b);

/* Counts one packet handed by NFLOG (its network header first, len bytes), as the reader does: the protocol and
 * destination port it found (port 0 without one); false for a packet it cannot read. Exposed for tests. */
bool fwlog_packet(const uint8_t *p, size_t len, uint8_t *proto, uint16_t *port);
/* One packet handed by NFLOG counted and logged as the reader does (tests). */
void fwlog_feed(const uint8_t *p, size_t len);

#endif
