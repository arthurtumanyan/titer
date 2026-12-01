/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * TLS ClientHello parsing (RFC 8446 section 4.1.2, RFC 5246 section 7.4.1.2).
 * Only fields announced in clear text are read; nothing is decrypted.
 */
#ifndef TITER_TLS_HELLO_H
#define TITER_TLS_HELLO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hostname.h"
#include "titer.h"

#define TLS_HELLO_MAX_MSG   16384  /* largest accepted ClientHello handshake message */
#define TLS_HELLO_MAX_CIPH  512
#define TLS_HELLO_MAX_EXT   128
#define TLS_HELLO_MAX_SIG   128
#define TLS_HELLO_ALPN_RAW  512    /* bytes of the ALPN protocol list kept */
#define JA4_LEN             36

enum tls_hello_status {
    TLS_HELLO_OK        = 0,
    TLS_HELLO_MORE      = 1,   /* valid so far, more bytes needed */
    TLS_HELLO_NOT_TLS   = -1,  /* not a TLS handshake record */
    TLS_HELLO_MALFORMED = -2,
    TLS_HELLO_TOO_BIG   = -3,
    TLS_HELLO_SSL2      = -4,  /* SSLv2-compatible hello: no extensions, no SNI */
};

typedef struct {
    char     proto;               /* 't' TCP, 'q' QUIC (set by the caller of tls_hello_parse_msg) */
    uint16_t legacy_version;
    uint16_t best_version;        /* highest non-GREASE supported_versions entry, else legacy_version */
    bool     has_sni_ext;
    bool     sni_valid;           /* sni[] holds a normalized hostname */
    char     sni[TITER_HOST_MAX + 1];
    bool     has_alpn;
    uint16_t alpn_len;            /* bytes in alpn[], a sequence of <u8 len><bytes> entries */
    uint8_t  alpn[TLS_HELLO_ALPN_RAW];
    bool     has_ech;             /* encrypted_client_hello (0xfe0d) present, real or GREASE */
    uint16_t n_ciphers, n_exts, n_sigalgs;  /* GREASE values removed from all three */
    uint16_t ciphers[TLS_HELLO_MAX_CIPH];
    uint16_t exts[TLS_HELLO_MAX_EXT];       /* in wire order */
    uint16_t sigalgs[TLS_HELLO_MAX_SIG];    /* in wire order */
} tls_hello;

static inline bool tls_is_grease(uint16_t v)
{
    return (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff);
}

/* Parse a TCP byte stream that starts with TLS records carrying a ClientHello,
 * reassembling the handshake message across records. */
int tls_hello_parse(const uint8_t *data, size_t len, tls_hello *h);

/* Parse one handshake message (type, u24 length, body), e.g. from QUIC CRYPTO frames. */
int tls_hello_parse_msg(const uint8_t *msg, size_t len, tls_hello *h);

/* First ALPN protocol, or NULL. *n receives its length. */
const uint8_t *tls_hello_alpn_first(const tls_hello *h, size_t *n);

/* Does the ALPN list contain proto? */
bool tls_hello_alpn_has(const tls_hello *h, const char *proto);

/* JA4 fingerprint (FoxIO JA4 specification), NUL-terminated, JA4_LEN chars. */
void ja4_compute(const tls_hello *h, char out[JA4_LEN + 1]);

const char *tls_hello_strerror(int status);

#endif
