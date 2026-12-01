/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Client side of the 'via' proxies: SOCKS5 (RFC 1928, no authentication) and HTTP
 * CONNECT (RFC 9110 9.3.6). Requests are built into caller buffers; replies are checked
 * incrementally, and never consumed past their end, so that bytes the destination
 * sends right after the reply stay in the socket for the relay.
 */
#ifndef TITER_CHAIN_H
#define TITER_CHAIN_H

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define CHAIN_REQ_MAX   (720 + 1024 + 2)    /* the largest request built here (HTTP_VIA_MAX of Via before titer's) */
#define CHAIN_HTTP_HEAD 8192    /* the longest HTTP reply head accepted */

/* The destination asked for: a host name (sent as a name, the proxy resolves it) or,
 * when host is NULL or empty, the address in ip. */
typedef struct {
    const char *host;
    const struct sockaddr_storage *ip;
    uint16_t port;
} chain_target;

enum { CHAIN_MORE = 0, CHAIN_OK = 1, CHAIN_BAD = -1 };

/* SOCKS5 greeting: version 5, one method, "no authentication". Returns 3. */
size_t chain_socks5_greeting(uint8_t out[3]);

/* The server's method choice (2 bytes). CHAIN_MORE with fewer. */
int chain_socks5_method(const uint8_t *b, size_t n);

/* CONNECT request. Returns its length, 0 if the target cannot be expressed
 * (no name and no address, a name longer than 255 bytes). */
size_t chain_socks5_request(const chain_target *t, uint8_t *out, size_t cap);

/* How long the reply starting with b[0..n) is: needs at least 5 bytes to tell; returns
 * 0 when more bytes are needed to know, -1 for a malformed start. */
int chain_socks5_reply_len(const uint8_t *b, size_t n);

/* A complete reply of that length: CHAIN_OK for "succeeded"; otherwise CHAIN_BAD and
 * *code receives the reply code (0x01..0xff) or 0 for a malformed reply. */
int chain_socks5_reply(const uint8_t *b, size_t n, int *code);

/* "CONNECT host:port HTTP/1.1" with Host and, unless via is NULL, "Via: PRIOR, 1.1 via": the
 * Via entries the client's request came with (prior, may be NULL or "", at most HTTP_VIA_MAX
 * bytes) and titer's proxy_name, so that a chain of proxies that leads back to a titer is
 * refused there. Returns the length, 0 as for SOCKS5. */
size_t chain_http_request(const chain_target *t, const char *prior, const char *via, uint8_t *out, size_t cap);

/* Where the reply head ends: the offset just after the first CRLF CRLF in b[0..n), or 0. */
size_t chain_http_head_end(const uint8_t *b, size_t n);

/* A complete reply head: CHAIN_OK for a 2xx status; otherwise CHAIN_BAD and *status
 * receives the status (100..999) or 0 for a malformed head. */
int chain_http_reply(const uint8_t *b, size_t n, int *status);

#endif
