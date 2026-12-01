/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * PROXY protocol versions 1 and 2 (haproxy.org/download/2.9/doc/proxy-protocol.txt):
 * a header in front of a TCP stream that carries the original client and
 * destination addresses through a proxy or load balancer.
 */
#ifndef TITER_PROXYPROTO_H
#define TITER_PROXYPROTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

#define PP_V1_MAX   107          /* longest v1 line, CRLF included */
#define PP_V2_MAX   (16 + 1024)  /* the longest v2 header taken: 16 fixed bytes + addresses and TLVs */

typedef struct {
    uint8_t  version;            /* 1 or 2 */
    bool     local;              /* v2 LOCAL or v1 UNKNOWN: no addresses, use the connection's own */
    struct sockaddr_storage src, dst;
} pp_info;

/* Parse a header at the start of data. Returns the header length (> 0) when complete,
 * 0 when more bytes are needed (data is a valid prefix), -1 when it is not a valid
 * PROXY header. */
int pp_parse(const uint8_t *data, size_t len, pp_info *out);

/* Write a header for src -> dst. IPv4-mapped IPv6 addresses are written as IPv4. If the
 * two addresses are of different families (or not IP), the header says so: v1
 * "PROXY UNKNOWN", v2 family UNSPEC; the receiver then uses the connection's own
 * addresses. Returns its length, or 0 if out is too small or version is not 1 or 2. */
size_t pp_build(int version, const struct sockaddr_storage *src, const struct sockaddr_storage *dst,
                uint8_t *out, size_t cap);

#endif
