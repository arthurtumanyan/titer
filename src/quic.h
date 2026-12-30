/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * QUIC client Initial parsing (RFC 9000 section 17.2.2, RFC 9001 section 5, RFC 9369):
 * the Initial keys are derived from the Destination Connection ID the client sends in
 * clear, so the ClientHello in the CRYPTO frames can be read without any secret. Nothing
 * after the Initial packets is decrypted.
 */
#ifndef TITER_QUIC_H
#define TITER_QUIC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tls_hello.h"
#include "vendor/aes128.h"

#define QUIC_V1        0x00000001u
#define QUIC_V2        0x6b3343cfu
#define QUIC_CID_MAX   20
#define QUIC_HELLO_MAX 8192    /* CRYPTO stream bytes kept per flow: the ClientHello must fit */
#define QUIC_MIN_DGRAM 1200    /* smallest datagram a server accepts an Initial in (RFC 9000 section 14.1) */

enum quic_status {
    QUIC_OK          = 0,   /* ClientHello complete, h filled */
    QUIC_MORE        = 1,   /* Initial accepted, the ClientHello continues in a later datagram */
    QUIC_IGNORED     = 2,   /* nothing in this datagram for the flow (other DCID, other packet types) */
    QUIC_NOT_QUIC    = -1,  /* first datagram is not a client Initial that authenticates */
    QUIC_MALFORMED   = -2,  /* authenticated Initial with invalid frames or ClientHello */
    QUIC_TOO_BIG     = -3,  /* ClientHello beyond QUIC_HELLO_MAX */
    QUIC_UNKNOWN_VER = -4,  /* long header of a version other than 1 and 2 */
};

/* Per-flow state: the keys of the first Initial and the CRYPTO stream received so far. */
typedef struct {
    int        result;               /* QUIC_MORE while open, else the final status */
    uint32_t   version;              /* 0 until the first Initial authenticated */
    bool       any_dcid;             /* set after quic_hello_init: the first Initial may be under a connection ID a server
                                      * chose (after its Retry), which can be shorter than a client's own 8 bytes */
    uint8_t    dcid_len;             /* 0 until an Initial authenticated (also after a feed) */
    uint8_t    dcid[QUIC_CID_MAX];
    aes128_ctx key, hp;
    uint8_t    iv[12];
    uint32_t   need;                 /* 0 until the handshake header is in, then 4 + body length */
    uint64_t   pns;                  /* packet numbers 0..63 already used (RFC 9000 section 12.3) */
    uint8_t    seen[QUIC_HELLO_MAX / 8];
    uint8_t    buf[QUIC_HELLO_MAX];
} quic_hello_state;

void quic_hello_init(quic_hello_state *s);

/* Client Initial keys of version for dcid (dcid_len <= QUIC_CID_MAX) into s->key, iv, hp
 * (RFC 9001 section 5.2, RFC 9369 section 3.3). */
void quic_initial_keys(quic_hello_state *s, uint32_t version, const uint8_t *dcid, size_t dcid_len);

/* Feed one UDP datagram sent by the client. scratch must hold len bytes (the packets are
 * decrypted there; dgram is not changed). Once QUIC_OK or an error is returned the state is
 * finished: later calls return the same result. */
int quic_hello_feed(quic_hello_state *s, const uint8_t *dgram, size_t len, uint8_t *scratch, tls_hello *h);

/* For the client's later datagrams, once QUIC_OK was returned: s for packets of version with the keys of dcid, the
 * connection ID of the Initial that was read, and the whole ClientHello of n bytes (as in buf, need of the state that
 * read it), instead of quic_hello_init. */
void quic_hello_whole(quic_hello_state *s, uint32_t version, const uint8_t *dcid, size_t dcid_len, const uint8_t *hello,
                      size_t n);

/* A later datagram of the client's, under any connection ID. Its Initials have to be of that version, open with those
 * keys and repeat the CRYPTO bytes of the ClientHello in s; what follows these is a second ClientHello, the one after a
 * TLS HelloRetryRequest, and is collected in second (quic_hello_init before the first use, then kept for the
 * connection). scratch as above.
 *   QUIC_IGNORED   nothing new for the server in it, also when there is no Initial
 *   QUIC_OK        it completes the second ClientHello, h filled: the caller decides, and sets second->result to an
 *                  error to have every byte of it refused from then on
 *   QUIC_MORE      second is NULL and there are bytes for it: to be called again with one
 *   below 0        it could give the server a ClientHello that was not read */
int quic_hello_again(quic_hello_state *s, quic_hello_state *second, const uint8_t *dgram, size_t len, uint8_t *scratch,
                     tls_hello *h);

/* Does a datagram hold an Initial of version 1 or 2, also behind other packets of these versions? Only the headers are
 * read; the walk ends at a packet of another version, whose length is not known. True also for a header of these versions
 * that cannot be read (cut short, a connection ID of more than QUIC_CID_MAX bytes, a Length beyond the datagram). */
bool quic_has_initial(const uint8_t *dgram, size_t len);

/* Version of a long-header datagram, 0 for a short header or a datagram too short. */
uint32_t quic_peek_version(const uint8_t *dgram, size_t len);

/* A server's Retry (version 1 or 2, RFC 9000 section 17.2.5): its Source Connection ID into scid,
 * the length returned (the client's next DCID); 0 for any other datagram. */
size_t quic_retry_scid(const uint8_t *dgram, size_t len, uint8_t scid[QUIC_CID_MAX]);

const char *quic_strerror(int status);

#endif
