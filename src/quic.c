/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <string.h>

#include "quic.h"
#include "rd.h"
#include "vendor/gcm.h"
#include "vendor/hkdf.h"

/* RFC 9001 section 5.2 and RFC 9369 section 3.3.1 */
static const uint8_t salt_v1[20] = {
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
    0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
};
static const uint8_t salt_v2[20] = {
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
    0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
};

#define FR_PADDING 0x00
#define FR_PING    0x01
#define FR_ACK     0x02
#define FR_ACK_ECN 0x03
#define FR_CRYPTO  0x06
#define FR_CLOSE   0x1c

/* HKDF-Expand-Label with an empty context (RFC 8446 section 7.1) */
static void expand_label(const uint8_t secret[SHA256_DIGEST_LEN], const char *label, uint8_t *out, size_t n)
{
    uint8_t info[2 + 1 + 6 + 16 + 1];
    size_t ll = strlen(label);
    info[0] = (uint8_t)(n >> 8);
    info[1] = (uint8_t)n;
    info[2] = (uint8_t)(6 + ll);
    memcpy(info + 3, "tls13 ", 6);
    memcpy(info + 9, label, ll);
    info[9 + ll] = 0;
    hkdf_expand(secret, info, 10 + ll, out, n);
}

void quic_initial_keys(quic_hello_state *s, uint32_t version, const uint8_t *dcid, size_t dcid_len)
{
    s->dcid_len = (uint8_t)dcid_len;
    memmove(s->dcid, dcid, dcid_len);  /* dcid may be s->dcid (quic_hello_again) */
    bool v2 = version == QUIC_V2;
    uint8_t init[SHA256_DIGEST_LEN], client[SHA256_DIGEST_LEN], k[AES128_KEY_LEN];
    hkdf_extract(v2 ? salt_v2 : salt_v1, sizeof salt_v1, s->dcid, s->dcid_len, init);
    expand_label(init, "client in", client, sizeof client);
    expand_label(client, v2 ? "quicv2 key" : "quic key", k, sizeof k);
    aes128_init(&s->key, k);
    expand_label(client, v2 ? "quicv2 iv" : "quic iv", s->iv, sizeof s->iv);
    expand_label(client, v2 ? "quicv2 hp" : "quic hp", k, sizeof k);
    aes128_init(&s->hp, k);
}

/* Remove header and packet protection (RFC 9001 sections 5.3, 5.4) of the packet whose
 * header is hdr[0..hlen) and whose packet number and payload are body[0..blen). The result
 * is written to scratch; *plain and *plen receive the frames. */
static bool open_packet(const quic_hello_state *s, const uint8_t *hdr, size_t hlen, const uint8_t *body,
                        size_t blen, uint8_t *scratch, uint8_t **plain, size_t *plen, uint64_t *pnum)
{
    uint8_t mask[AES128_BLOCK_LEN], nonce[GCM_IV_LEN];
    /* the sample starts 4 bytes into the packet number; this also leaves room for the
     * longest packet number (4) and the tag (16) */
    if (blen < 4 + AES128_BLOCK_LEN)
        return false;
    memcpy(scratch, hdr, hlen);
    memcpy(scratch + hlen, body, blen);
    aes128_encrypt(&s->hp, scratch + hlen + 4, mask);
    scratch[0] ^= mask[0] & 0x0f;
    size_t pnlen = (size_t)(scratch[0] & 3) + 1;
    uint64_t pn = 0;
    for (size_t i = 0; i < pnlen; i++) {
        scratch[hlen + i] ^= mask[1 + i];
        pn = pn << 8 | scratch[hlen + i];
    }
    /* no packet was received from the server yet: the truncated number is the full one */
    memcpy(nonce, s->iv, sizeof nonce);
    for (size_t i = 0; i < 8; i++)
        nonce[GCM_IV_LEN - 1 - i] ^= (uint8_t)(pn >> (8 * i));
    uint8_t *ct = scratch + hlen + pnlen;
    size_t clen = blen - pnlen - GCM_TAG_LEN;
    if (!aes128_gcm_open(&s->key, nonce, scratch, hlen + pnlen, ct, clen, ct + clen, ct))
        return false;
    *plain = ct;
    *plen = clen;
    *pnum = pn;
    return true;
}

static bool seen(const quic_hello_state *s, size_t i) { return s->seen[i >> 3] >> (i & 7) & 1; }

/* Store CRYPTO stream bytes. Bytes received twice must agree: if the copies differed, the
 * server and titer could see different ClientHellos. */
static int crypto_add(quic_hello_state *s, uint64_t off, const uint8_t *d, size_t n)
{
    if (off > QUIC_HELLO_MAX || n > QUIC_HELLO_MAX - off)
        return QUIC_TOO_BIG;
    for (size_t i = 0; i < n; i++) {
        size_t at = (size_t)off + i;
        if (seen(s, at)) {
            if (s->buf[at] != d[i])
                return QUIC_MALFORMED;
            continue;
        }
        s->buf[at] = d[i];
        s->seen[at >> 3] |= (uint8_t)(1u << (at & 7));
    }
    return QUIC_MORE;
}

/* CRYPTO stream bytes of a later Initial against the whole ClientHello in s: those of its length have to be the
 * same. What follows it is the second ClientHello (quic_hello_again): added to second, or compared with it once that
 * one is whole. QUIC_IGNORED: there is no second for them. */
static int crypto_same(const quic_hello_state *s, quic_hello_state *second, uint64_t off, const uint8_t *d, size_t n)
{
    size_t in = off < s->need ? s->need - (size_t)off : 0;
    if (memcmp(s->buf + (in ? off : 0), d, n < in ? n : in) != 0)
        return QUIC_MALFORMED;
    if (n <= in)
        return QUIC_MORE;
    if (!second)
        return QUIC_IGNORED;
    off = off + in - s->need;
    d += in;
    n -= in;
    if (second->result == QUIC_MORE)
        return crypto_add(second, off, d, n);
    if (second->result != QUIC_OK || off > second->need || n > second->need - off)
        return QUIC_MALFORMED;
    return memcmp(second->buf + off, d, n) == 0 ? QUIC_MORE : QUIC_MALFORMED;
}

/* The frames a client Initial may carry (RFC 9000 section 12.4, table 3); again: s has the whole
 * ClientHello, and the CRYPTO bytes are compared with it and with second (crypto_same). */
static int frames(quic_hello_state *s, quic_hello_state *second, const uint8_t *p, size_t n, bool again)
{
    rd_t r = rd_init(p, n);
    while (rd_left(&r)) {
        uint64_t type, a, b, c;
        if (!rd_varint(&r, &type))
            return QUIC_MALFORMED;
        switch (type) {
        case FR_PADDING:
        case FR_PING:
            break;
        case FR_ACK:
        case FR_ACK_ECN:              /* largest, delay, range count, first range, then ranges */
            if (!rd_varint(&r, &a) || !rd_varint(&r, &a) || !rd_varint(&r, &c) || !rd_varint(&r, &a))
                return QUIC_MALFORMED;
            for (; c; c--)            /* every range takes at least 2 bytes: bounded by n */
                if (!rd_varint(&r, &a) || !rd_varint(&r, &b))
                    return QUIC_MALFORMED;
            if (type == FR_ACK_ECN && (!rd_varint(&r, &a) || !rd_varint(&r, &a) || !rd_varint(&r, &a)))
                return QUIC_MALFORMED;
            break;
        case FR_CRYPTO: {
            rd_t data;
            if (!rd_varint(&r, &a) || !rd_varint(&r, &b) || b > rd_left(&r) || !rd_sub(&r, (size_t)b, &data))
                return QUIC_MALFORMED;
            int rc = again ? crypto_same(s, second, a, rd_ptr(&data), data.len)
                           : crypto_add(s, a, rd_ptr(&data), data.len);
            if (rc != QUIC_MORE)
                return rc;
            break;
        }
        case FR_CLOSE:                /* error code, frame type, reason phrase */
            if (!rd_varint(&r, &a) || !rd_varint(&r, &a) || !rd_varint(&r, &b) || b > rd_left(&r) ||
                !rd_skip(&r, (size_t)b))
                return QUIC_MALFORMED;
            break;
        default:
            return QUIC_MALFORMED;
        }
    }
    return QUIC_MORE;
}

/* Is the ClientHello complete? Parse it then. */
static int hello_done(quic_hello_state *s, tls_hello *h)
{
    if (!s->need) {
        for (size_t i = 0; i < 4; i++)
            if (!seen(s, i))
                return QUIC_MORE;
        s->need = 4 + ((uint32_t)s->buf[1] << 16 | (uint32_t)s->buf[2] << 8 | s->buf[3]);
        if (s->need > QUIC_HELLO_MAX)
            return QUIC_TOO_BIG;
    }
    for (size_t i = 0; i < s->need; i++)
        if (!seen(s, i))
            return QUIC_MORE;
    h->proto = 'q';
    int rc = tls_hello_parse_msg(s->buf, s->need, h);
    return rc == TLS_HELLO_OK ? QUIC_OK : rc == TLS_HELLO_TOO_BIG ? QUIC_TOO_BIG : QUIC_MALFORMED;
}

void quic_hello_init(quic_hello_state *s)
{
    s->result = QUIC_MORE;
    s->version = 0;
    s->any_dcid = false;
    s->dcid_len = 0;
    s->need = 0;
    s->pns = 0;
    memset(s->seen, 0, sizeof s->seen);
}

static int finish(quic_hello_state *s, int rc)
{
    if (!s->version)
        s->dcid_len = 0;              /* no Initial authenticated: the flow has no connection ID */
    s->result = rc;
    return rc;
}

/* The next packet of a datagram, its long header read (RFC 9000 section 17.2; coalesced packets, section 12.2). */
typedef struct {
    uint8_t  b0;
    bool     initial;
    uint32_t ver;
    size_t   start, hlen;               /* where it is, its header's length */
    rd_t     dcid, body;                /* body: from the packet number on */
} packet;
/* P_END: a short header, which runs to the datagram's end, a Retry (no Length field: nothing after it can be found)
 * or no version. P_BAD: a header of version 1 or 2 that cannot be read: cut short, a connection ID of more than
 * QUIC_CID_MAX bytes, a token or a Length beyond the datagram. A conforming server discards the packet, but one that
 * does not reads what titer cannot, in it or behind it */
enum { P_END, P_READ, P_OTHER_VER, P_BAD };

static int next_packet(rd_t *r, packet *k)
{
    uint64_t tlen, plen;
    rd_t scid;
    k->start = r->pos;
    if (!rd_u8(r, &k->b0) || !(k->b0 & 0x80) || !rd_u32(r, &k->ver))
        return P_END;
    if (k->ver != QUIC_V1 && k->ver != QUIC_V2)
        return P_OTHER_VER;
    if (!rd_vec8(r, &k->dcid) || k->dcid.len > QUIC_CID_MAX || !rd_vec8(r, &scid) || scid.len > QUIC_CID_MAX)
        return P_BAD;
    unsigned type = k->b0 >> 4 & 3, retry = k->ver == QUIC_V2 ? 0 : 3;
    k->initial = type == (k->ver == QUIC_V2 ? 1u : 0u);
    if (type == retry)
        return P_END;
    if (k->initial && (!rd_varint(r, &tlen) || tlen > rd_left(r) || !rd_skip(r, (size_t)tlen)))
        return P_BAD;
    if (!rd_varint(r, &plen) || plen > rd_left(r))
        return P_BAD;
    k->hlen = r->pos - k->start;
    return rd_sub(r, (size_t)plen, &k->body) ? P_READ : P_BAD;
}

int quic_hello_feed(quic_hello_state *s, const uint8_t *dgram, size_t len, uint8_t *scratch, tls_hello *h)
{
    if (s->result != QUIC_MORE)
        return s->result;
    bool first = s->version == 0, used = false, small = false;
    const uint8_t *fdcid = NULL;     /* the connection ID of the datagram's first packet */
    size_t fdcid_len = 0;
    rd_t r = rd_init(dgram, len);
    packet k;
    for (int got; rd_left(&r) && (got = next_packet(&r, &k)) != P_END;) {
        if (got == P_OTHER_VER) {
            if (first && k.start == 0)
                return finish(s, QUIC_UNKNOWN_VER);
            break;
        }
        if (got == P_BAD)               /* a flow's first packet: no QUIC, as whatever else does not parse */
            return finish(s, first && k.start == 0 ? QUIC_NOT_QUIC : QUIC_MALFORMED);
        const rd_t dcid = k.dcid;
        if (!fdcid) {
            fdcid = rd_ptr(&dcid);
            fdcid_len = dcid.len;
        }
        if (!k.initial)
            continue;
        if (s->version) {             /* later packets of the flow: same version and DCID */
            if (k.ver != s->version || dcid.len != s->dcid_len || memcmp(rd_ptr(&dcid), s->dcid, dcid.len) != 0)
                continue;
        } else {
            if (dcid.len < 8 && !s->any_dcid)     /* RFC 9000 section 7.2: at least 8 bytes chosen by the client */
                continue;
            quic_initial_keys(s, k.ver, rd_ptr(&dcid), dcid.len);
        }
        uint8_t *plain;
        size_t n;
        uint64_t pn;
        if (!open_packet(s, dgram + k.start, k.hlen, rd_ptr(&k.body), k.body.len, scratch, &plain, &n, &pn))
            continue;
        /* what a server discards titer must not read either, or the two could see different
         * ClientHellos: Initials in datagrams below 1200 bytes, a packet number used before
         * (numbers from 64 on are not expected before the hello is complete: refused below) */
        if (len < QUIC_MIN_DGRAM) {
            small = true;
            continue;
        }
        if (!s->version)
            s->version = k.ver;
        /* an authenticated Initial that titer cannot place is refused, never skipped: a server
         * reads an Initial whatever its packet number, and one behind a packet of another
         * connection ID is read by a server that does not ignore it (RFC 9000 section 12.2).
         * So is one whose fixed bit is 0 or whose reserved bits (unprotected in scratch[0]) are
         * not: most servers drop it or close the connection (RFC 9000 section 17.2), one that
         * advertised grease_quic_bit (RFC 9287) reads it, and titer cannot tell which */
        if (pn >= 64 || !(k.b0 & 0x40) || (scratch[0] & 0x0c) || dcid.len != fdcid_len ||
            memcmp(rd_ptr(&dcid), fdcid, fdcid_len) != 0)
            return finish(s, QUIC_MALFORMED);
        if (s->pns >> pn & 1)
            continue;
        s->pns |= 1ull << pn;
        used = true;
        int rc = frames(s, NULL, plain, n, false);
        if (rc != QUIC_MORE)
            return finish(s, rc);
    }
    if (!s->version)
        s->dcid_len = 0;              /* no Initial authenticated: the flow has no connection ID yet */
    if (!used)
        return first && !small ? finish(s, QUIC_NOT_QUIC) : QUIC_IGNORED;
    int rc = hello_done(s, h);
    return rc == QUIC_MORE ? rc : finish(s, rc);
}

void quic_hello_whole(quic_hello_state *s, uint32_t version, const uint8_t *dcid, size_t dcid_len, const uint8_t *hello,
                      size_t n)
{
    s->dcid_len = (uint8_t)dcid_len;
    memcpy(s->dcid, dcid, dcid_len);
    s->version = version;
    if (n)
        memcpy(s->buf, hello, n);
    s->need = (uint32_t)n;
}

int quic_hello_again(quic_hello_state *s, quic_hello_state *second, const uint8_t *dgram, size_t len, uint8_t *scratch,
                     tls_hello *h)
{
    rd_t r = rd_init(dgram, len);
    packet k;
    bool keys = false;
    for (int got; rd_left(&r) && (got = next_packet(&r, &k)) != P_END;) {
        uint8_t *plain;
        size_t n;
        uint64_t pn;
        if (got == P_OTHER_VER)
            return QUIC_UNKNOWN_VER;
        if (got == P_BAD)
            return QUIC_MALFORMED;
        if (!k.initial)
            continue;
        if (k.ver != s->version)
            return QUIC_MALFORMED;
        if (!keys)                      /* most later datagrams have no Initial and need none */
            quic_initial_keys(s, s->version, s->dcid, s->dcid_len);
        keys = true;
        /* one that does not open is refused, not skipped: titer reads the packet number as the full one, a server
         * completes it from those it has seen on the connection, and may open what titer cannot */
        if (!open_packet(s, dgram + k.start, k.hlen, rd_ptr(&k.body), k.body.len, scratch, &plain, &n, &pn))
            return QUIC_MALFORMED;
        int rc = frames(s, second, plain, n, true);
        if (rc != QUIC_MORE)
            return rc == QUIC_IGNORED ? QUIC_MORE : rc;
    }
    if (!second || second->result != QUIC_MORE)
        return QUIC_IGNORED;
    int rc = hello_done(second, h);
    if (rc == QUIC_MORE)
        return QUIC_IGNORED;
    for (size_t i = second->need; i < QUIC_HELLO_MAX; i++)
        if (seen(second, i))            /* came before it: nothing follows a second ClientHello */
            rc = QUIC_MALFORMED;
    return finish(second, rc);
}

bool quic_has_initial(const uint8_t *dgram, size_t len)
{
    rd_t r = rd_init(dgram, len);
    packet k;
    for (int got; rd_left(&r) && ((got = next_packet(&r, &k)) == P_READ || got == P_BAD);)
        if (got == P_BAD || k.initial)
            return true;
    return false;
}

uint32_t quic_peek_version(const uint8_t *dgram, size_t len)
{
    if (len < 5 || !(dgram[0] & 0x80))
        return 0;
    return (uint32_t)dgram[1] << 24 | (uint32_t)dgram[2] << 16 | (uint32_t)dgram[3] << 8 | dgram[4];
}

size_t quic_retry_scid(const uint8_t *dgram, size_t len, uint8_t scid[QUIC_CID_MAX])
{
    uint32_t ver = quic_peek_version(dgram, len);
    if ((ver != QUIC_V1 && ver != QUIC_V2) || !(dgram[0] & 0x40) || (dgram[0] >> 4 & 3) != (ver == QUIC_V2 ? 0u : 3u) ||
        len < 7)
        return 0;
    size_t dl = dgram[5];
    if (dl > QUIC_CID_MAX || len < 7 + dl)
        return 0;
    size_t sl = dgram[6 + dl];
    if (!sl || sl > QUIC_CID_MAX || len < 7 + dl + sl + 16)     /* a Retry ends with its 16-byte integrity tag */
        return 0;
    memcpy(scid, dgram + 7 + dl, sl);
    return sl;
}

const char *quic_strerror(int status)
{
    switch (status) {
    case QUIC_OK:          return "ok";
    case QUIC_MORE:        return "incomplete ClientHello";
    case QUIC_IGNORED:     return "no Initial of the flow";
    case QUIC_NOT_QUIC:    return "not a QUIC client Initial";
    case QUIC_MALFORMED:   return "malformed QUIC Initial";
    case QUIC_TOO_BIG:     return "QUIC ClientHello too big";
    case QUIC_UNKNOWN_VER: return "unknown QUIC version";
    default:               return "unknown status";
    }
}
