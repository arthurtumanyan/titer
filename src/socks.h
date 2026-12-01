/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The SOCKS server (titer.conf(5) listen ... socks; feature "socks"): the client's messages
 * (RFC 1928 greeting and request, RFC 1929 user/password; SOCKS 4 and 4a CONNECT) and titer's
 * replies. Pure functions over bytes, for tests and fuzzing; proxy.c does the rest.
 */
#ifndef TITER_SOCKS_H
#define TITER_SOCKS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#include "hostname.h"
#include "users.h"

enum { SK_MORE = 0, SK_BAD = -1 };      /* or > 0: the length of the message */

/* RFC 1928 reply codes */
enum { SK_OK = 0, SK_FAIL = 1, SK_NOT_ALLOWED = 2, SK_HOST_UNREACH = 4, SK_REFUSED = 5,
       SK_CMD_UNSUPPORTED = 7, SK_ATYP_UNSUPPORTED = 8 };

/* Greeting: VER 5, NMETHODS, METHODS. *method: 0 (no login) or 2 (user/password) as asked for
 * by want_login, or 0xff when the client does not offer it. */
int sk_greeting(const uint8_t *b, size_t n, bool want_login, uint8_t *method);

/* RFC 1929: VER 1, ULEN, USER, PLEN, PASS (each 1-255 bytes). */
int sk_login(const uint8_t *b, size_t n, char user[PX_USER_MAX], char pass[PX_PASS_MAX]);

typedef struct {
    uint8_t  cmd;                       /* 1 CONNECT, 3 UDP ASSOCIATE */
    char     target[TITER_HOST_MAX + 1];   /* a name (normalized), an IPv4 or IPv6 address as text */
    bool     is_ip;
    uint16_t port;
    uint8_t  reply;                     /* when the request is refused: the reply code to send */
} sk_req;

/* Request: VER 5, CMD, RSV 0, ATYP (1 IPv4, 3 name, 4 IPv6), ADDR, PORT. SK_BAD with q->reply
 * set to the code the client gets. */
int sk_request(const uint8_t *b, size_t n, sk_req *q);

/* SOCKS 4: VN 4, CD, DSTPORT, DSTIP, USERID, NUL; SOCKS 4a: DSTIP 0.0.0.x (x not 0), then after
 * the user-id's NUL the HOST and a NUL. The user-id (at most SK4_ID_MAX bytes) is skipped: it
 * carries no password and is not a login. A host name has at most SK4_NAME_MAX bytes before its
 * NUL (and must be a host name of at most TITER_HOST_MAX). The length of the request, SK_MORE, or
 * SK_BAD for a request that is refused: not version 4, a user-id or name without its NUL within
 * its limit, a bad name, a command other than CONNECT (BIND), port 0, address 0.0.0.0 or a 4a name that
 * is a numeric spelling of it (inet_aton: "0", "0.0.0.0.", "0x0"). */
#define SK4_ID_MAX   255
#define SK4_NAME_MAX 255
enum { SK4_GRANTED = 0x5a, SK4_REJECTED = 0x5b };
int sk4_request(const uint8_t *b, size_t n, sk_req *q);

/* The SOCKS 4 reply: VN 0, CD (SK4_GRANTED or SK4_REJECTED), DSTPORT 0, DSTIP 0 (8 bytes). */
void sk4_reply(uint8_t out[8], uint8_t cd);

/* The reply: VER 5, REP, RSV, ATYP 1, 0.0.0.0, port 0 (10 bytes). */
void sk_reply(uint8_t out[10], uint8_t rep);

/* A reply with an address (BND.ADDR and BND.PORT of UDP ASSOCIATE): 10 bytes for IPv4, 22 for
 * IPv6. */
size_t sk_reply_addr(uint8_t out[22], uint8_t rep, const struct sockaddr_storage *a);

/* A datagram from the client (RFC 1928 section 7): RSV 0 0, FRAG, ATYP, ADDR, PORT, DATA. Returns
 * the header's length, or SK_BAD for a datagram that is dropped: not complete, a fragment
 * (FRAG not 0; reassembly is not supported), an unknown address type, a bad name, port 0. */
int sk_udp_header(const uint8_t *b, size_t n, sk_req *q);

/* The header of a datagram to the client, from address a: 10 or 22 bytes. */
size_t sk_udp_prefix(uint8_t out[22], const struct sockaddr_storage *a);

#endif
