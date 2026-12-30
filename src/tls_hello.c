/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdlib.h>
#include <string.h>

#include "rd.h"
#include "tls_hello.h"

#define REC_CCS         20
#define REC_ALERT       21
#define REC_HANDSHAKE   22
#define HS_CLIENT_HELLO 1
#define HS_HELLO_MIN    41     /* the shortest ClientHello body: version, random, session_id, one suite, one method */
#define REC_MAX         16384  /* TLSPlaintext.length limit, RFC 8446 5.1 */

#define EXT_SNI     0x0000
#define EXT_SIGALGS 0x000d
#define EXT_ALPN    0x0010
#define EXT_VERSION 0x002b
#define EXT_ECH     0xfe0d

static int parse_sni(rd_t ext, tls_hello *h)
{
    rd_t list;
    if (!rd_vec16(&ext, &list) || rd_left(&ext) != 0)
        return TLS_HELLO_MALFORMED;
    bool seen = false;
    while (rd_left(&list)) {
        uint8_t type;
        rd_t name;
        if (!rd_u8(&list, &type) || !rd_vec16(&list, &name))
            return TLS_HELLO_MALFORMED;
        if (type == 0 && !seen) {          /* only the first host_name entry counts */
            char tmp[TITER_HOST_MAX + 1];
            seen = true;
            int hl = hostname_normalize(name.p, name.len, tmp);
            if (hl > 0) {
                memcpy(h->sni, tmp, (size_t)hl + 1);
                h->sni_valid = true;
            }
        }
    }
    return TLS_HELLO_OK;
}

static int parse_alpn(rd_t ext, tls_hello *h)
{
    rd_t list, chk;
    if (!rd_vec16(&ext, &list) || rd_left(&ext) != 0)
        return TLS_HELLO_MALFORMED;
    chk = list;
    while (rd_left(&chk)) {
        rd_t proto;
        if (!rd_vec8(&chk, &proto) || proto.len == 0)
            return TLS_HELLO_MALFORMED;
    }
    /* Keep whole entries only, so the stored list stays well formed. */
    size_t keep = 0;
    chk = list;
    while (rd_left(&chk)) {
        size_t n = (size_t)chk.p[chk.pos] + 1;
        if (keep + n > sizeof h->alpn)
            break;
        keep += n;
        chk.pos += n;
    }
    memcpy(h->alpn, list.p, keep);
    h->alpn_len = (uint16_t)keep;
    h->has_alpn = true;
    return TLS_HELLO_OK;
}

static int parse_versions(rd_t ext, tls_hello *h)
{
    rd_t list;
    if (!rd_vec8(&ext, &list) || rd_left(&ext) != 0 || list.len % 2)
        return TLS_HELLO_MALFORMED;
    uint16_t best = 0, v;
    while (rd_u16(&list, &v))
        if (!tls_is_grease(v) && v > best)
            best = v;
    if (best)
        h->best_version = best;
    return TLS_HELLO_OK;
}

static int parse_sigalgs(rd_t ext, tls_hello *h)
{
    rd_t list;
    uint16_t v;
    if (!rd_vec16(&ext, &list) || rd_left(&ext) != 0 || list.len % 2)
        return TLS_HELLO_MALFORMED;
    while (rd_u16(&list, &v)) {
        if (tls_is_grease(v))
            continue;
        if (h->n_sigalgs >= TLS_HELLO_MAX_SIG)
            return TLS_HELLO_TOO_BIG;
        h->sigalgs[h->n_sigalgs++] = v;
    }
    return TLS_HELLO_OK;
}

int tls_hello_parse_msg(const uint8_t *msg, size_t len, tls_hello *h)
{
    char proto = h->proto ? h->proto : 't';
    memset(h, 0, sizeof *h);
    h->proto = proto;

    rd_t r = rd_init(msg, len), body, v;
    uint8_t type;
    uint32_t blen;
    if (!rd_u8(&r, &type) || !rd_u24(&r, &blen))
        return TLS_HELLO_MORE;
    if (type != HS_CLIENT_HELLO)
        return TLS_HELLO_NOT_TLS;
    if (blen > TLS_HELLO_MAX_MSG)
        return TLS_HELLO_TOO_BIG;
    if (!rd_sub(&r, blen, &body))
        return TLS_HELLO_MORE;

    if (!rd_u16(&body, &h->legacy_version) || !rd_skip(&body, 32))
        return TLS_HELLO_MALFORMED;
    h->best_version = h->legacy_version;
    if (!rd_vec8(&body, &v) || v.len > 32)                  /* legacy_session_id */
        return TLS_HELLO_MALFORMED;
    if (!rd_vec16(&body, &v) || v.len < 2 || v.len % 2)    /* cipher_suites */
        return TLS_HELLO_MALFORMED;
    uint16_t c;
    while (rd_u16(&v, &c)) {
        if (tls_is_grease(c))
            continue;
        if (h->n_ciphers >= TLS_HELLO_MAX_CIPH)
            return TLS_HELLO_TOO_BIG;
        h->ciphers[h->n_ciphers++] = c;
    }
    if (!rd_vec8(&body, &v) || v.len < 1)                   /* legacy_compression_methods */
        return TLS_HELLO_MALFORMED;
    if (rd_left(&body) == 0)                                /* extensions are optional before TLS 1.3 */
        return TLS_HELLO_OK;

    rd_t exts;
    if (!rd_vec16(&body, &exts) || rd_left(&body) != 0)
        return TLS_HELLO_MALFORMED;
    while (rd_left(&exts)) {
        uint16_t et;
        rd_t ext;
        if (!rd_u16(&exts, &et) || !rd_vec16(&exts, &ext))
            return TLS_HELLO_MALFORMED;
        if (tls_is_grease(et))
            continue;
        for (uint16_t i = 0; i < h->n_exts; i++)
            if (h->exts[i] == et)
                return TLS_HELLO_MALFORMED;                 /* duplicates are forbidden (RFC 8446 4.2) */
        if (h->n_exts >= TLS_HELLO_MAX_EXT)
            return TLS_HELLO_TOO_BIG;
        h->exts[h->n_exts++] = et;

        int rc = TLS_HELLO_OK;
        switch (et) {
        case EXT_SNI:     h->has_sni_ext = true; rc = parse_sni(ext, h); break;
        case EXT_ALPN:    rc = parse_alpn(ext, h); break;
        case EXT_VERSION: rc = parse_versions(ext, h); break;
        case EXT_SIGALGS: rc = parse_sigalgs(ext, h); break;
        case EXT_ECH:     h->has_ech = true; break;
        default: break;
        }
        if (rc != TLS_HELLO_OK)
            return rc;
    }
    return TLS_HELLO_OK;
}

int tls_hello_parse(const uint8_t *data, size_t len, tls_hello *h)
{
    uint8_t msg[TLS_HELLO_MAX_MSG + 4];
    size_t have = 0, need = 0;
    bool odd_version = false;                               /* a first record of a version other than 3.x */
    bool wild = false;                                      /* ... of version 0x1000 or above */
    rd_t r = rd_init(data, len);

    if (len >= 3 && (data[0] & 0x80) && data[2] == 1)
        return TLS_HELLO_SSL2;

    while (rd_left(&r)) {
        uint8_t type, major, minor;
        uint16_t rlen;
        rd_t frag;
        if (!rd_u8(&r, &type))
            break;
        if (type != REC_HANDSHAKE && (have || (type != REC_CCS && type != REC_ALERT)))
            return have ? TLS_HELLO_MALFORMED : TLS_HELLO_NOT_TLS;
        if (!rd_u8(&r, &major))
            return TLS_HELLO_MORE;
        /* Go's crypto/tls (Caddy, Traefik) takes any record version below 0x1000 until a version
         * is agreed and reads the ClientHello in it; s2n-tls takes any record version at all. So
         * a first handshake record of a version other than 3.x that holds a ClientHello is never
         * decided by its name; one from 0x1000 up that does not (a record other than an alert or
         * change_cipher_spec of TLS's size, an empty record, another handshake type, a hello shorter
         * than the shortest ClientHello) is another protocol. A record after the first is TLS whatever its version. */
        if (major != 3) {
            if (have)
                return TLS_HELLO_MALFORMED;
            wild = major >= 0x10;
            odd_version = true;
        }
        /* an alert record of that version (any length a record may have: s2n-tls reads alerts two bytes at
         * a time, several in a record or one split over records, and may skip warnings) or a
         * change_cipher_spec of 1 byte is refused as a 3.x one is: a server that skips it reads the hello
         * after it; another record of it is another protocol */
        if (wild && type != REC_HANDSHAKE) {
            uint16_t n;
            if (!rd_u8(&r, &minor) || !rd_u16(&r, &n))
                return TLS_HELLO_MORE;
            return (type == REC_ALERT && n >= 1 && n <= REC_MAX) || (type == REC_CCS && n == 1)
                       ? TLS_HELLO_MALFORMED : TLS_HELLO_NOT_TLS;
        }
        /* an alert or change_cipher_spec record before the ClientHello: some servers skip it
         * (Go's crypto/tls a warning alert) and read the hello after it, unseen by the rules */
        if (type != REC_HANDSHAKE)
            return TLS_HELLO_MALFORMED;
        if (!rd_u8(&r, &minor) || !rd_u16(&r, &rlen))
            return TLS_HELLO_MORE;
        /* Go ends the handshake at an empty handshake record; a server that skips it reads a handshake
         * record after it: of an odd version, refused when a TLS record follows (handshake, alert or
         * change_cipher_spec, decided at its first byte), another protocol when other bytes do */
        if (rlen == 0 && odd_version && !have) {
            uint8_t next;
            if (!rd_u8(&r, &next))
                return TLS_HELLO_MORE;
            return next == REC_HANDSHAKE || next == REC_ALERT || next == REC_CCS ? TLS_HELLO_MALFORMED
                                                                                 : TLS_HELLO_NOT_TLS;
        }
        /* longer than any record: a ClientHello in it is refused whatever the length (a server may take
         * a longer record), anything else is another protocol, decided at the fragment's first byte */
        if (rlen > REC_MAX && wild) {
            uint8_t t0;
            if (!rd_u8(&r, &t0))
                return TLS_HELLO_MORE;
            return t0 == HS_CLIENT_HELLO ? TLS_HELLO_MALFORMED : TLS_HELLO_NOT_TLS;
        }
        if (rlen == 0 || rlen > REC_MAX)
            return TLS_HELLO_MALFORMED;
        bool partial = rd_left(&r) < rlen;
        if (!rd_sub(&r, partial ? rd_left(&r) : rlen, &frag))
            return TLS_HELLO_MORE;
        if (wild && !have && frag.len && frag.p[0] != HS_CLIENT_HELLO)
            return TLS_HELLO_NOT_TLS;                       /* decided at its first byte, not 3 later */
        /* An incomplete record is still examined, so that a bad handshake header
         * is rejected at once instead of after up to 16 KiB more input. */
        if (have + frag.len > sizeof msg)
            frag.len = sizeof msg - have;                   /* overflow is caught by the size check below */
        memcpy(msg + have, frag.p, frag.len);
        have += frag.len;
        if (have >= 4) {
            if (msg[0] != HS_CLIENT_HELLO)
                return TLS_HELLO_NOT_TLS;
            need = 4 + ((size_t)msg[1] << 16 | (size_t)msg[2] << 8 | msg[3]);
            if (wild && need < 4 + HS_HELLO_MIN)
                return TLS_HELLO_NOT_TLS;
            if (need > sizeof msg)
                return TLS_HELLO_TOO_BIG;
            if (have >= need && !partial)
                break;
        }
        if (partial)
            return TLS_HELLO_MORE;
    }
    if (have < 4 || have < need)
        return TLS_HELLO_MORE;
    /* a whole ClientHello in records of a version that is not 3.x: read by Go's crypto/tls,
     * refused by other servers, never decided by its name */
    if (odd_version)
        return TLS_HELLO_MALFORMED;
    h->proto = 't';
    return tls_hello_parse_msg(msg, need, h);
}

const uint8_t *tls_hello_alpn_first(const tls_hello *h, size_t *n)
{
    if (!h->has_alpn || h->alpn_len < 2)
        return NULL;
    *n = h->alpn[0];
    return h->alpn + 1;
}

bool tls_hello_alpn_has(const tls_hello *h, const char *proto)
{
    size_t plen = strlen(proto), pos = 0;
    while (pos < h->alpn_len) {
        size_t n = h->alpn[pos];
        if (n == plen && memcmp(h->alpn + pos + 1, proto, n) == 0)
            return true;
        pos += n + 1;
    }
    return false;
}

const char *tls_hello_strerror(int status)
{
    switch (status) {
    case TLS_HELLO_OK:        return "ok";
    case TLS_HELLO_MORE:      return "incomplete";
    case TLS_HELLO_NOT_TLS:   return "not a TLS ClientHello";
    case TLS_HELLO_MALFORMED: return "malformed ClientHello";
    case TLS_HELLO_TOO_BIG:   return "ClientHello too large";
    case TLS_HELLO_SSL2:      return "SSLv2 hello";
    default:                  return "unknown";
    }
}

bool tls_hello_same(const tls_hello *a, const tls_hello *b)
{
    return a->has_sni_ext == b->has_sni_ext && a->sni_valid == b->sni_valid &&
           (!a->sni_valid || !strcmp(a->sni, b->sni)) && a->has_ech == b->has_ech && a->has_alpn == b->has_alpn &&
           (!a->has_alpn || (a->alpn_len == b->alpn_len && !memcmp(a->alpn, b->alpn, a->alpn_len)));
}

/* ---- the hellos after the first ------------------------------------------ */
#define REC_HEARTBEAT   24
#define REC_CIPHER_MAX  (REC_MAX + 2048)    /* TLSCiphertext.length limit, RFC 5246 6.2.3 (early data: less) */
#define HS_SERVER_HELLO 2

/* the ServerHello.random that makes it a HelloRetryRequest (RFC 8446 4.1.3) */
static const uint8_t retry_random[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };

void tls_again_free(tls_again *t)
{
    if (!t)
        return;
    free(t->msg);
    free(t->first);
    free(t);
}

/* handshake bytes of the client: ClientHellos only, each compared with the first once it is whole */
static int again_client(tls_again *t, const uint8_t *p, size_t n)
{
    while (n) {
        if (!t->msg) {
            t->mh[0][t->mhn[0]++] = *p++, n--;
            if (t->mh[0][0] != HS_CLIENT_HELLO)
                return TLS_AGAIN_BAD;
            if (t->mhn[0] < 4)
                continue;
            t->need = 4 + ((uint32_t)t->mh[0][1] << 16 | (uint32_t)t->mh[0][2] << 8 | t->mh[0][3]);
            if (t->need > TLS_HELLO_MAX_MSG + 4 || !(t->msg = malloc(t->need)))
                return TLS_AGAIN_BAD;
            memcpy(t->msg, t->mh[0], 4);
            t->have = 4;
        }
        size_t k = t->need - t->have < n ? t->need - t->have : n;
        memcpy(t->msg + t->have, p, k);
        t->have += (uint32_t)k, p += k, n -= k;
        if (t->have < t->need)
            continue;
        t->mhn[0] = 0;
        if (t->first) {
            tls_hello a = { .proto = 't' }, b = { .proto = 't' };
            if (tls_hello_parse_msg(t->first, t->first_len, &a) != TLS_HELLO_OK ||
                tls_hello_parse_msg(t->msg, t->need, &b) != TLS_HELLO_OK || !tls_hello_same(&a, &b))
                return TLS_AGAIN_BAD;
            free(t->msg);
        } else {
            t->first = t->msg;
            t->first_len = t->need;
        }
        t->msg = NULL;
    }
    return TLS_AGAIN_GO;
}

/* handshake bytes of the server: done at a ServerHello that is no HelloRetryRequest */
static int again_server(tls_again *t, const uint8_t *p, size_t n)
{
    while (n) {
        if (t->skip) {
            size_t k = t->skip < n ? t->skip : n;
            t->skip -= (uint32_t)k, p += k, n -= k;
            continue;
        }
        uint8_t *m = t->mh[1];
        m[t->mhn[1]++] = *p++, n--;
        if (t->mhn[1] < 4)
            continue;
        uint32_t len = (uint32_t)m[1] << 16 | (uint32_t)m[2] << 8 | m[3];
        if (m[0] != HS_SERVER_HELLO || len < sizeof t->mh[1] - 4) {
            t->skip = len;
            t->mhn[1] = 0;
        } else if (t->mhn[1] == sizeof t->mh[1]) {
            if (memcmp(m + 6, retry_random, sizeof retry_random))
                return TLS_AGAIN_DONE;
            t->skip = len - (uint32_t)(sizeof t->mh[1] - 4);
            t->mhn[1] = 0;
        }
    }
    return TLS_AGAIN_GO;
}

int tls_again_feed(tls_again *t, int dir, const uint8_t *p, size_t n)
{
    bool server = dir == TLS_AGAIN_SERVER;
    while (n && !(server && t->lost)) {
        uint8_t *h = t->rh[dir];
        if (!t->left[dir]) {
            h[t->rhn[dir]++] = *p++, n--;
            if (t->rhn[dir] < 5)
                continue;
            unsigned len = (unsigned)h[3] << 8 | h[4];
            /* what no TLS stack sends before the server's answer is refused, not guessed at: a server that takes it
             * could read a hello titer does not see. The record between two pieces of a message is one of them. */
            bool ok = h[0] >= REC_CCS && h[0] <= REC_HEARTBEAT && h[1] == 3 && len <= REC_CIPHER_MAX &&
                      (h[0] != REC_HANDSHAKE || len) &&
                      (server || h[0] == REC_HANDSHAKE || (!t->mhn[0] && !t->msg));
            if (!ok && !server)
                return TLS_AGAIN_BAD;
            t->lost |= !ok;
            t->rhn[dir] = 0;
            t->left[dir] = (uint16_t)len;
            continue;
        }
        size_t k = t->left[dir] < n ? t->left[dir] : n;
        if (h[0] == REC_HANDSHAKE) {
            int rc = server ? again_server(t, p, k) : again_client(t, p, k);
            if (rc != TLS_AGAIN_GO)
                return rc;
        }
        t->left[dir] -= (uint16_t)k, p += k, n -= k;
    }
    return TLS_AGAIN_GO;
}
