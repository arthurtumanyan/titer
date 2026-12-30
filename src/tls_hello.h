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

/* Whether a second hello asks for what the first one did, as RFC 8446 section 4.1.2 requires of the hello after a
 * HelloRetryRequest: the same server name and ALPN list, an ECH extension in both or in neither. */
bool tls_hello_same(const tls_hello *a, const tls_hello *b);

/* A TLS connection decided by its first ClientHello, followed until no other hello can reach the server: until the
 * server's ServerHello other than a HelloRetryRequest. Every handshake message of the client before that has to be a
 * ClientHello that repeats the first (tls_hello_same). Both directions are given in the order they are relayed, the
 * client's from its first byte (the first hello included), each piece before it is sent on. */
#define TLS_AGAIN_CLIENT 0
#define TLS_AGAIN_SERVER 1
enum tls_again_status {
    TLS_AGAIN_GO   = 0,    /* these bytes may go on; the next ones have to be looked at as well */
    TLS_AGAIN_DONE = 1,    /* the server has answered: nothing more to look at in either direction */
    TLS_AGAIN_BAD  = -1,   /* another hello, or one that cannot be read: these bytes must not be sent on */
};
typedef struct {
    uint8_t  rh[2][5];     /* by direction: the header of the current record, rhn bytes of it read */
    uint8_t  rhn[2];
    uint16_t left[2];      /* bytes of that record still to come */
    bool     lost;         /* the server's bytes are not TLS records: only the client's are looked at */
    uint8_t  mh[2][38];    /* the start of the current handshake message: the client's 4 bytes of header, the
                            * server's up to the end of a ServerHello's random */
    uint8_t  mhn[2];
    uint32_t skip;         /* the rest of the server's current message */
    uint8_t *msg;          /* the client's current message, have of its need bytes */
    uint32_t have, need;
    uint8_t *first;        /* the first hello, as a handshake message */
    uint32_t first_len;
    uint32_t ahead[2];     /* for the caller: bytes looked at and not yet taken from the socket */
} tls_again;
int tls_again_feed(tls_again *t, int dir, const uint8_t *p, size_t n);
void tls_again_free(tls_again *t);      /* t from calloc, or NULL */

/* JA4 fingerprint (FoxIO JA4 specification), NUL-terminated, JA4_LEN chars. */
void ja4_compute(const tls_hello *h, char out[JA4_LEN + 1]);

const char *tls_hello_strerror(int status);

#endif
