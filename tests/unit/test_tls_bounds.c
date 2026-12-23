/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * ClientHello limits and rejection rules, each tested exactly at its boundary:
 * the last accepted value and the first rejected one. Expected results follow
 * RFC 8446 / RFC 6066 / RFC 7301 and the documented limits, not the code.
 */
#include <stdlib.h>
#include "t.h"
#include "tls_hello.h"

/* ---- a small ClientHello builder -------------------------------------- */
static uint8_t B[200000];
static size_t bl;
static void put(const void *p, size_t n) { memcpy(B + bl, p, n); bl += n; }
static void u8(unsigned v) { B[bl++] = (uint8_t)v; }
static void u16(unsigned v) { u8(v >> 8); u8(v & 0xff); }
static void u24(unsigned v) { u8(v >> 16); u8((v >> 8) & 0xff); u8(v & 0xff); }
static void set16(size_t at, size_t v) { B[at] = (uint8_t)(v >> 8); B[at + 1] = (uint8_t)v; }

typedef struct {
    int sid_len;             /* legacy_session_id length */
    int n_ciph;              /* cipher suites (0x1301 + i) */
    int ciph_bytes_delta;    /* added to the cipher vector length (odd lengths etc.) */
    int comp_len;            /* compression methods */
    bool no_exts;
    const uint8_t *ext_raw;  /* extension block bytes (without the u16 length) */
    size_t ext_raw_len;
    int ext_len_delta;       /* added to the extensions vector length */
    int trailing;            /* bytes after the extensions block */
} hopt;

/* Builds a handshake message (no record header) into B, returns its length. */
static size_t build_msg(const hopt *o)
{
    bl = 0;
    u8(1); u24(0);                       /* fixed up below */
    u16(0x0303);
    for (int i = 0; i < 32; i++) u8(i);
    u8((unsigned)o->sid_len); for (int i = 0; i < o->sid_len; i++) u8(0xaa);
    u16((unsigned)(o->n_ciph * 2 + o->ciph_bytes_delta));
    for (int i = 0; i < o->n_ciph; i++) u16(0x1301u + (unsigned)i);
    for (int i = 0; i < o->ciph_bytes_delta; i++) u8(0);
    u8((unsigned)o->comp_len); for (int i = 0; i < o->comp_len; i++) u8(0);
    if (!o->no_exts) {
        u16((unsigned)((int)o->ext_raw_len + o->ext_len_delta));
        put(o->ext_raw, o->ext_raw_len);
    }
    for (int i = 0; i < o->trailing; i++) u8(0);
    size_t body = bl - 4;
    B[1] = (uint8_t)(body >> 16); B[2] = (uint8_t)(body >> 8); B[3] = (uint8_t)body;
    return bl;
}

static tls_hello h;
static uint8_t E[100000];
static size_t el;
static void e16(unsigned v) { E[el++] = (uint8_t)(v >> 8); E[el++] = (uint8_t)v; }
static void e8(unsigned v) { E[el++] = (uint8_t)v; }
static void ebytes(const char *s, size_t n) { memcpy(E + el, s, n); el += n; }

static int parse_ext(void)
{
    hopt o = { .sid_len = 0, .n_ciph = 2, .comp_len = 1, .ext_raw = E, .ext_raw_len = el };
    size_t n = build_msg(&o);
    h.proto = 't';
    return tls_hello_parse_msg(B, n, &h);
}

static int parse_opt(hopt o)
{
    if (!o.ext_raw) { o.ext_raw = E; o.ext_raw_len = 0; }
    size_t n = build_msg(&o);
    h.proto = 't';
    return tls_hello_parse_msg(B, n, &h);
}

static void body_fields(void)
{
    /* proves: F-TLS-STRICT F-TLS-LIMITS */
    hopt base = { .n_ciph = 2, .comp_len = 1, .no_exts = true };
    hopt o = base;
    CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    CHECK_EQ(h.n_exts, 0);
    CHECK_EQ(h.best_version, 0x0303);
    o.sid_len = 32; CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    o.sid_len = 33; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);
    o = base; o.n_ciph = 1; CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    o = base; o.n_ciph = 0; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);       /* empty list */
    o = base; o.ciph_bytes_delta = 1; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);   /* odd length */
    o = base; o.n_ciph = 0; o.ciph_bytes_delta = 1; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);
    o = base; o.comp_len = 0; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);
    o = base; o.comp_len = 2; CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    o = base; o.n_ciph = TLS_HELLO_MAX_CIPH; CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    CHECK_EQ(h.n_ciphers, TLS_HELLO_MAX_CIPH);
    o = base; o.n_ciph = TLS_HELLO_MAX_CIPH + 1; CHECK_EQ(parse_opt(o), TLS_HELLO_TOO_BIG);
    /* extensions vector: exact, too long, too short, trailing data */
    el = 0;
    o = base; o.no_exts = false; o.ext_raw = E; o.ext_raw_len = 0;
    CHECK_EQ(parse_opt(o), TLS_HELLO_OK);
    o.ext_len_delta = 1; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);
    o.ext_len_delta = 0; o.trailing = 1; CHECK_EQ(parse_opt(o), TLS_HELLO_MALFORMED);
    /* truncated body: every field cut */
    o = base; o.sid_len = 5;
    size_t full = build_msg(&o);
    for (size_t cut = 4; cut < full; cut++) {
        B[1] = 0; B[2] = (uint8_t)((cut - 4) >> 8); B[3] = (uint8_t)(cut - 4);
        h.proto = 't';
        int rc = tls_hello_parse_msg(B, cut, &h);
        if (cut - 4 < 2 + 32 + 1 + 5 + 2 + 4 + 2) {     /* cut before the end of compression */
            if (rc != TLS_HELLO_MALFORMED) { CHECK_EQ(rc, TLS_HELLO_MALFORMED); break; }
        }
    }
    /* message type and length handling */
    o = base;
    size_t n = build_msg(&o);
    CHECK_EQ(tls_hello_parse_msg(B, 3, &h), TLS_HELLO_MORE);
    CHECK_EQ(tls_hello_parse_msg(B, n - 1, &h), TLS_HELLO_MORE);
    B[0] = 2; CHECK_EQ(tls_hello_parse_msg(B, n, &h), TLS_HELLO_NOT_TLS);
}

static void extensions(void)
{
    /* proves: F-TLS-STRICT F-TLS-LIMITS */
    /* one unknown extension with trailing garbage inside the extensions block */
    el = 0; e16(0x1234); e16(0); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    el = 0; e16(0x1234); e16(1);                        /* body shorter than declared */
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    el = 0; e16(0x1234); e16(0); e16(0x1234); e16(0);   /* duplicate */
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    el = 0; e16(0x0a0a); e16(0); e16(0x0a0a); e16(0);   /* duplicate GREASE is not checked */
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.n_exts, 0);
    el = 0; for (unsigned i = 0; i < TLS_HELLO_MAX_EXT; i++) { e16(0x1000 + i); e16(0); }
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.n_exts, TLS_HELLO_MAX_EXT);
    e16(0x2000); e16(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_TOO_BIG);
}

static void sni(void)
{
    /* proves: F-TLS-SNI F-HOST-INVALID F-TLS-STRICT */
    el = 0; e16(0); e16(2 + 3 + 9); e16(3 + 9); e8(0); e16(9); ebytes("a.example", 9);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.has_sni_ext); CHECK(h.sni_valid); CHECK_STR(h.sni, "a.example");
    /* list length disagrees with the extension body */
    el = 0; e16(0); e16(2 + 3 + 9 + 1); e16(3 + 9); e8(0); e16(9); ebytes("a.example", 9); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* name longer than the list */
    el = 0; e16(0); e16(2 + 3 + 9); e16(3 + 9); e8(0); e16(10); ebytes("a.example", 9);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* entry header cut */
    el = 0; e16(0); e16(2 + 2); e16(2); e8(0); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* first host_name is used, a later one ignored; other name types skipped */
    el = 0; e16(0); e16(2 + 3 + 1 + 3 + 5 + 3 + 5); e16(3 + 1 + 3 + 5 + 3 + 5);
    e8(7); e16(1); ebytes("z", 1);
    e8(0); e16(5); ebytes("first", 5);
    e8(0); e16(5); ebytes("other", 5);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_STR(h.sni, "first");
    /* an invalid first name is not replaced by a later valid one */
    el = 0; e16(0); e16(2 + 3 + 3 + 3 + 5); e16(3 + 3 + 3 + 5);
    e8(0); e16(3); ebytes("a b", 3);
    e8(0); e16(5); ebytes("valid", 5);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.has_sni_ext); CHECK(!h.sni_valid); CHECK_STR(h.sni, "");
    /* longest valid SNI (253 bytes) and one byte longer */
    char nm[260];
    for (int i = 0; i < 254; i++) nm[i] = (i % 60 == 59) ? '.' : 'q';
    nm[253] = '\0';
    el = 0; e16(0); e16(2 + 3 + 253); e16(3 + 253); e8(0); e16(253); ebytes(nm, 253);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.sni_valid); CHECK_STR(h.sni, nm);
    nm[253] = 'q';
    el = 0; e16(0); e16(2 + 3 + 254); e16(3 + 254); e8(0); e16(254); ebytes(nm, 254);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(!h.sni_valid); CHECK_STR(h.sni, "");
    /* empty server_name extension (as servers send) */
    el = 0; e16(0); e16(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
}

static void alpn(void)
{
    /* proves: F-TLS-ALPN */
    el = 0; e16(16); e16(2 + 3 + 9); e16(3 + 9); e8(2); ebytes("h2", 2); e8(8); ebytes("http/1.1", 8);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.has_alpn); CHECK_EQ(h.alpn_len, 12);
    CHECK(tls_hello_alpn_has(&h, "h2")); CHECK(tls_hello_alpn_has(&h, "http/1.1"));
    CHECK(!tls_hello_alpn_has(&h, "h")); CHECK(!tls_hello_alpn_has(&h, "h2x"));
    CHECK(!tls_hello_alpn_has(&h, ""));
    size_t n = 0;
    const uint8_t *f = tls_hello_alpn_first(&h, &n);
    CHECK(f != NULL); CHECK_EQ(n, 2); CHECK(f && memcmp(f, "h2", 2) == 0);
    /* zero-length protocol name is forbidden (RFC 7301 3.1) */
    el = 0; e16(16); e16(2 + 3 + 1); e16(3 + 1); e8(2); ebytes("h2", 2); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* entry longer than the list */
    el = 0; e16(16); e16(2 + 3); e16(3); e8(3); ebytes("h2", 2);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* trailing byte after the list */
    el = 0; e16(16); e16(2 + 3 + 1); e16(3); e8(2); ebytes("h2", 2); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    /* empty list: extension present, no protocols */
    el = 0; e16(16); e16(2); e16(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.has_alpn); CHECK_EQ(h.alpn_len, 0);
    CHECK(tls_hello_alpn_first(&h, &n) == NULL);
    /* single one-byte protocol: alpn_len 2 is the smallest list with a protocol */
    el = 0; e16(16); e16(2 + 2); e16(2); e8(1); ebytes("x", 1);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    f = tls_hello_alpn_first(&h, &n);
    CHECK(f != NULL); CHECK_EQ(n, 1);
    /* list over 512 bytes: whole entries kept, up to the limit exactly */
    el = 0; e16(16); size_t at = el; e16(0); e16(0);
    for (int i = 0; i < 4; i++) { e8(127); for (int j = 0; j < 127; j++) e8('a' + i); }  /* 4 * 128 = 512 */
    e8(5); ebytes("extra", 5);
    set16(0, 0); /* no-op, keeps helper used */
    E[at] = (uint8_t)((el - at - 2) >> 8); E[at + 1] = (uint8_t)(el - at - 2);
    E[at + 2] = (uint8_t)((el - at - 4) >> 8); E[at + 3] = (uint8_t)(el - at - 4);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.alpn_len, 512);
    CHECK(!tls_hello_alpn_has(&h, "extra"));
    char p3[128]; memset(p3, 'd', 127); p3[127] = '\0';
    CHECK(tls_hello_alpn_has(&h, p3));
}

static void versions_sigalgs(void)
{
    /* proves: F-TLS-VERSION F-TLS-LIMITS F-TLS-ECH */
    el = 0; e16(43); e16(1 + 6); e8(6); e16(0x0303); e16(0x0304); e16(0x0303);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.best_version, 0x0304);
    el = 0; e16(43); e16(1 + 4); e8(4); e16(0x7a7a); e16(0x0302);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.best_version, 0x0302);                   /* GREASE ignored */
    el = 0; e16(43); e16(1 + 2); e8(2); e16(0x4a4a);    /* GREASE only: keep legacy */
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.best_version, 0x0303);
    el = 0; e16(43); e16(1 + 3); e8(3); e16(0x0304); e8(3);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);         /* odd */
    el = 0; e16(43); e16(1 + 2 + 1); e8(2); e16(0x0304); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);         /* trailing */

    el = 0; e16(13); e16(2 + 6); e16(6); e16(0x0403); e16(0x2a2a); e16(0x0804);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.n_sigalgs, 2); CHECK_EQ(h.sigalgs[0], 0x0403); CHECK_EQ(h.sigalgs[1], 0x0804);
    el = 0; e16(13); e16(2 + 3); e16(3); e16(0x0403); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    el = 0; e16(13); e16(2 + 2 + 1); e16(2); e16(0x0403); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_MALFORMED);
    el = 0; e16(13); e16(2 + 2 * TLS_HELLO_MAX_SIG); e16(2 * TLS_HELLO_MAX_SIG);
    for (unsigned i = 0; i < TLS_HELLO_MAX_SIG; i++) e16(0x0100 + i);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK_EQ(h.n_sigalgs, TLS_HELLO_MAX_SIG);
    el = 0; e16(13); e16(2 + 2 * (TLS_HELLO_MAX_SIG + 1)); e16(2 * (TLS_HELLO_MAX_SIG + 1));
    for (unsigned i = 0; i <= TLS_HELLO_MAX_SIG; i++) e16(0x0100 + i);
    CHECK_EQ(parse_ext(), TLS_HELLO_TOO_BIG);

    el = 0; e16(0xfe0d); e16(1); e8(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(h.has_ech);
    el = 0; e16(0xfe0c); e16(0);
    CHECK_EQ(parse_ext(), TLS_HELLO_OK);
    CHECK(!h.has_ech);
}

/* Record layer: wrap msg (B, n) into records of size k (last one shorter). */
static uint8_t R[300000];
static size_t records(const uint8_t *msg, size_t n, size_t k, unsigned minor)
{
    size_t o = 0;
    for (size_t p = 0; p < n; p += k) {
        size_t c = n - p < k ? n - p : k;
        R[o++] = 22; R[o++] = 3; R[o++] = (uint8_t)minor;
        R[o++] = (uint8_t)(c >> 8); R[o++] = (uint8_t)c;
        memcpy(R + o, msg + p, c);
        o += c;
    }
    return o;
}

static void record_layer(void)
{
    /* proves: F-TLS-REASSEMBLY F-TLS-LIMITS F-TLS-SSL2 F-TLS-MORE */
    /* a message of exactly TLS_HELLO_MAX_MSG body bytes is accepted, one more is too big */
    el = 0; e16(0x1234);
    size_t pad_at = el; e16(0);
    hopt o = { .n_ciph = 2, .comp_len = 1, .ext_raw = E, .ext_raw_len = 0 };
    size_t base_body = build_msg(&(hopt){ .n_ciph = 2, .comp_len = 1, .ext_raw = E, .ext_raw_len = 4 }) - 4;
    size_t pad = TLS_HELLO_MAX_MSG - base_body;
    memset(E + el, 0, pad); el += pad;
    E[pad_at] = (uint8_t)(pad >> 8); E[pad_at + 1] = (uint8_t)pad;
    o.ext_raw_len = el;
    size_t n = build_msg(&o);
    CHECK_EQ(n - 4, TLS_HELLO_MAX_MSG);
    CHECK_EQ(tls_hello_parse_msg(B, n, &h), TLS_HELLO_OK);
    size_t r = records(B, n, 16384, 1);
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_OK);
    r = records(B, n, 1000, 1);
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_OK);
    /* one byte more */
    E[pad_at] = (uint8_t)((pad + 1) >> 8); E[pad_at + 1] = (uint8_t)(pad + 1);
    E[el++] = 0; o.ext_raw_len = el;
    n = build_msg(&o);
    CHECK_EQ(n - 4, TLS_HELLO_MAX_MSG + 1);
    CHECK_EQ(tls_hello_parse_msg(B, n, &h), TLS_HELLO_TOO_BIG);
    r = records(B, n, 16384, 1);
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_TOO_BIG);
    /* claimed size too big is reported as soon as the 4-byte header is in */
    CHECK_EQ(tls_hello_parse(R, 9, &h), TLS_HELLO_TOO_BIG);

    /* record length 16384 accepted, 16385 malformed (RFC 8446 5.1) */
    n = build_msg(&(hopt){ .n_ciph = 2, .comp_len = 1, .no_exts = true });
    uint8_t rec[16384 + 6];
    rec[0] = 22; rec[1] = 3; rec[2] = 1; rec[3] = 0x40; rec[4] = 0x00;
    memset(rec + 5, 0, 16384);
    memcpy(rec + 5, B, n);
    /* message complete inside a full-size record followed by padding: not a valid stream,
     * but the hello itself is complete and parses */
    CHECK_EQ(tls_hello_parse(rec, 16384 + 5, &h), TLS_HELLO_OK);
    rec[4] = 0x01;
    CHECK_EQ(tls_hello_parse(rec, 16385 + 5, &h), TLS_HELLO_MALFORMED);

    /* stream that is not TLS / changes record type midway */
    n = build_msg(&(hopt){ .n_ciph = 2, .comp_len = 1, .no_exts = true });
    r = records(B, n, 10, 1);
    R[15] = 23;                                          /* second record: application data */
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_MALFORMED);
    R[15] = 22; R[16] = 2;                               /* major version 2: Go reads it */
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_MALFORMED);
    R[16] = 3;
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_OK);
    /* SSLv2 detection needs 3 bytes and exactly msg type 1 */
    uint8_t v2[3] = { 0x80, 0x2e, 0x01 };
    CHECK_EQ(tls_hello_parse(v2, 3, &h), TLS_HELLO_SSL2);
    CHECK_EQ(tls_hello_parse(v2, 2, &h), TLS_HELLO_NOT_TLS);
    v2[2] = 2;
    CHECK_EQ(tls_hello_parse(v2, 3, &h), TLS_HELLO_NOT_TLS);
    /* handshake header itself split over records: 1 + 3 bytes */
    r = records(B, n, 1, 1);
    CHECK_EQ(tls_hello_parse(R, r, &h), TLS_HELLO_OK);
    CHECK_EQ(tls_hello_parse(R, 5 * 4, &h), TLS_HELLO_MORE);
    CHECK_EQ(tls_hello_parse(R, 5 * 3 + 1, &h), TLS_HELLO_MORE);
    /* handshake message with an empty body: complete, then malformed */
    uint8_t empty[9] = { 22, 3, 1, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(empty, 9, &h), TLS_HELLO_MALFORMED);
    /* empty input */
    CHECK_EQ(tls_hello_parse(R, 0, &h), TLS_HELLO_MORE);
    /* exactly the message, then extra records: ignored */
    r = records(B, n, n, 1);
    memcpy(R + r, "\x17\x03\x03\x00\x01X", 6);
    CHECK_EQ(tls_hello_parse(R, r + 6, &h), TLS_HELLO_OK);
}

int main(void)
{
    body_fields();
    extensions();
    sni();
    alpn();
    versions_sigalgs();
    record_layer();
    CHECK_STR(tls_hello_strerror(TLS_HELLO_OK), "ok");
    CHECK_STR(tls_hello_strerror(TLS_HELLO_MORE), "incomplete");
    CHECK_STR(tls_hello_strerror(TLS_HELLO_NOT_TLS), "not a TLS ClientHello");
    CHECK_STR(tls_hello_strerror(TLS_HELLO_MALFORMED), "malformed ClientHello");
    CHECK_STR(tls_hello_strerror(TLS_HELLO_TOO_BIG), "ClientHello too large");
    CHECK_STR(tls_hello_strerror(TLS_HELLO_SSL2), "SSLv2 hello");
    CHECK_STR(tls_hello_strerror(99), "unknown");
    return T_DONE();
}
