/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <string.h>

#include "rd.h"
#include "tls_hello.h"

#define REC_CCS         20
#define REC_ALERT       21
#define REC_HANDSHAKE   22
#define HS_CLIENT_HELLO 1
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
        if (major != 3)
            return TLS_HELLO_NOT_TLS;
        /* an alert or change_cipher_spec record before the ClientHello: some servers skip it
         * (Go's crypto/tls a warning alert) and read the hello after it, unseen by the rules */
        if (type != REC_HANDSHAKE)
            return TLS_HELLO_MALFORMED;
        if (!rd_u8(&r, &minor) || !rd_u16(&r, &rlen))
            return TLS_HELLO_MORE;
        if (rlen == 0 || rlen > REC_MAX)
            return TLS_HELLO_MALFORMED;
        bool partial = rd_left(&r) < rlen;
        if (!rd_sub(&r, partial ? rd_left(&r) : rlen, &frag))
            return TLS_HELLO_MORE;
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
