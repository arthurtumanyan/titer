/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The first bytes a client sends on a TCP connection, read as the decision needs them: a TLS ClientHello, an HTTP
 * request head, or neither. One reading for every path that decides a connection (src/proxy.c, src/handover.c),
 * so that none of them passes bytes another would refuse.
 */
#ifndef TITER_HELLO_H
#define TITER_HELLO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "http_host.h"
#include "tls_hello.h"

enum hello_kind {
    HELLO_MORE,                 /* undecided: more bytes are needed */
    HELLO_TLS,                  /* a whole ClientHello: th */
    HELLO_HTTP,                 /* a whole request head: hr */
    HELLO_OTHER,                /* neither, or nothing sent in time: decided without a name */
    HELLO_REFUSED,              /* a hello or a head titer cannot read and a server may: never decided (result) */
};

typedef struct {
    uint8_t     proto;          /* P_TLS or P_HTTP as far as the bytes tell, 0: neither */
    const char *result;         /* HELLO_REFUSED: the access log's result */
    tls_hello   th;
    http_req    hr;
} hello_info;

/* Reads the len bytes at b. max: hello_max; done: no more bytes will come (hello_timeout passed, max bytes are there,
 * the client ended its stream); eof: the client ended its stream. HELLO_MORE is never returned with done. The reason
 * of a refusal is logged. */
enum hello_kind hello_read_bytes(const uint8_t *b, size_t len, size_t max, bool done, bool eof, hello_info *h);

/* The offered ALPN protocols (len bytes at w, as in the hello) joined by ',', cut at cap; "" for none. */
void hello_alpn_text(const uint8_t *w, uint16_t len, char *out, size_t cap);
/* A TLS version (0x0301 to 0x0304) as the records name it: "1.0" to "1.3"; another one in hexadecimal. */
const char *hello_tls_text(uint16_t v, char b[8]);

#endif
