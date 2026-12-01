/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The dns listener ("listen ADDR:PORT dns"): a DNS server on UDP and TCP that answers the names
 * the rules send to titer, and relays every other query to dns_upstream. A query is matched
 * against the rules that name its listener ('listener NAME'): allow (or any route) answers A or
 * AAAA with the address the query came to (or the listener's answer=), deny answers 0.0.0.0 and
 * :: (with deny_answer=titer the same address as allow, so that the client gets the deny answer
 * from titer's other listeners), other types of such a name get an empty answer, and a name no
 * rule matches is forwarded.
 * Forwarding is a plain relay: each query goes out from a socket of its own (a fresh port) with
 * a random ID, the reply must come from the server it was sent to, with that ID and question,
 * and it goes back to the client with the client's ID. TCP clients are forwarded over TCP.
 * One thread of its own serves all dns listeners.
 */
#ifndef TITER_DNS_H
#define TITER_DNS_H

#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"
#include "hostname.h"

#define DNS_PENDING 1024                /* queries forwarded and not answered yet */
#define DNS_TCP_CLIENTS 256             /* TCP connections of clients */
#define DNS_TRY_MS 2000                 /* waiting for one server's reply */
#define DNS_TCP_IDLE_MS 10000           /* a TCP client that sends no query, or does not take its answer */

/* Opens the UDP and TCP sockets of every dns listener (or takes them from the titer before a
 * binary upgrade), before the user switch. Nothing to do without a dns listener. */
bool dns_open(const config *c, char *err, size_t errlen);
/* Starts the thread (when there is a dns listener). */
bool dns_start(char *err, size_t errlen);
/* Ends the thread: after a drain it waits for the queries under way (dns_halt cuts that short),
 * otherwise it drops them at once. Closes everything. */
void dns_stop(void);
/* A drain: no more queries are taken (the UDP sockets stay open for the answers); the queries under
 * way are finished, until the deadline (monotonic ms, 0 = none); then the thread ends. */
void dns_drain(uint64_t deadline_ms);
/* The stop signals: the queries under way are dropped now (async-signal-safe). */
void dns_halt(void);
/* A binary upgrade: the listening sockets, while dns_lock(true) holds off a drain. */
void dns_lock(bool on);
size_t dns_fds(int *out, size_t max);

/* The counters, for the metrics (any thread): queries answered per listener (its name, or its
 * address without one) and answer kind (answered, blocked, nodata, forwarded, servfail, refused),
 * each listener and kind once, zeros included; tries of forwarded queries that got no usable
 * reply. dns_serving: there is a dns listener. */
typedef void (*dns_stat_fn)(const char *listener, const char *answer, uint64_t n, void *arg);
void dns_stats_each(dns_stat_fn fn, void *arg);
uint64_t dns_forward_failures(void);
bool dns_serving(void);

/* ---- the message format, for the server and its tests ---- */
enum { DNS_A = 1, DNS_AAAA = 28, DNS_IN = 1 };
enum { DNS_NOERROR = 0, DNS_FORMERR = 1, DNS_SERVFAIL = 2, DNS_NXDOMAIN = 3, DNS_NOTIMP = 4, DNS_REFUSED = 5 };
enum dq_result { DQ_OK, DQ_DROP, DQ_FORMERR, DQ_NOTIMP };

typedef struct {
    uint16_t id;
    bool     rd;                        /* recursion desired, copied into the answer */
    uint16_t qtype, qclass;
    size_t   qend;                      /* offset after the question */
    bool     name_ok;                   /* name is a host name (hostname_normalize) */
    char     name[TITER_HOST_MAX + 1];
} dns_question;

/* A query: DQ_OK with q filled in; DQ_DROP for what gets no answer at all (shorter than a header,
 * or a response); DQ_FORMERR or DQ_NOTIMP (an opcode other than QUERY) for an answer with that
 * code (q->id and q->rd are set). */
int dns_parse_query(const uint8_t *m, size_t n, dns_question *q);

/* titer's own answer to query q into out (cap >= 512): rcode, and with DNS_NOERROR the
 * addresses of the asked type (none for other types: an empty answer). A question that could not
 * be parsed (q->qend 0) is left out. Returns the length. */
typedef struct {
    uint8_t n4, n6;
    struct in_addr a4[CFG_MAX_ANSWERS];
    struct in6_addr a6[CFG_MAX_ANSWERS];
    uint32_t ttl;
} dns_addrs;
size_t dns_build(const uint8_t *query, const dns_question *q, int rcode, const dns_addrs *a, uint8_t *out, size_t cap);

/* reply (n bytes) answers query (qn bytes, its question ending at qend), whose ID is id: a
 * response with that ID and the same question (names compared without case). */
bool dns_reply_matches(const uint8_t *query, size_t qend, uint16_t id, const uint8_t *reply, size_t n);

#endif
