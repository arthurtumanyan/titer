/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * titer-opener (src/opener/titer-opener.c, titer-opener(8)): the sockets that only root may make, asked
 * of a root daemon over its unix socket and handed over with SCM_RIGHTS. The records have a fixed size and their
 * integers are in network byte order, the same on every system; the encoding below is used by both sides. */
#ifndef TITER_OPENER_H
#define TITER_OPENER_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#ifndef OPENER_DIR
#define OPENER_DIR "/var/run/titer-opener"   /* a test build (make PF_ANCHOR_TEST=...) names its own */
#endif
#define OPENER_SOCK OPENER_DIR "/sock"
#define OPENER_VERSION 1
#define OPENER_REQ_LEN 48
#define OPENER_REP_LEN 20
#define OPENER_PORTS 8                          /* the ports record after a HELLO reply: 8 ports of 2 bytes */
#define OPENER_PORTS_LEN (2 * OPENER_PORTS)
enum { OPENER_UDP_REPLY = 1, OPENER_HELLO = 3 };

typedef struct {
    uint16_t op;
    uint8_t  fam;                               /* 4 or 6 */
    uint32_t id;                                /* echoed in the reply */
    uint8_t  local[16];
    uint16_t lport;
    uint8_t  peer[16];
    uint16_t pport;
} opener_req;

typedef struct {
    uint16_t op;
    uint32_t id;
    int32_t  error;                             /* an errno value; 0: done */
    uint8_t  version, nports;                   /* HELLO */
} opener_rep;

void opener_req_encode(const opener_req *q, uint8_t out[OPENER_REQ_LEN]);
/* false for a record that is not a request: another length, magic, op or family, a byte that must be 0 */
bool opener_req_decode(const uint8_t *in, size_t n, opener_req *q);
void opener_rep_encode(const opener_rep *r, uint8_t out[OPENER_REP_LEN]);
bool opener_rep_decode(const uint8_t *in, size_t n, opener_rep *r);

/* titer's side (OpenBSD). opener_hello: the first request, at the start: whether titer-opener answers (waits at most
 * 2 s), with the reason when not, and the ports it gives (ports, *nports). */
bool opener_hello(uint16_t ports[OPENER_PORTS], unsigned *nports, char *why, size_t whylen);
/* A UDP socket bound to local (a foreign address: SO_BINDANY) and connected to peer, non-blocking, close-on-exec:
 * *fd and NULL; else a short reason and *fd -1 */
const char *opener_udp_reply(const struct sockaddr_storage *local, const struct sockaddr_storage *peer, int *fd);

#endif
