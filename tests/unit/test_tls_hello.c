/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * ClientHello parsing and JA4 against captured hellos (tests/golden/NAME.bin) whose
 * expected JA4 values come from Wireshark (tests/golden/ja4.txt, reference-ja4.sh).
 */
#include <stdio.h>
#include <stdlib.h>
#include "t.h"
#include "tls_hello.h"

static size_t load(const char *path, uint8_t *buf, size_t cap)
{
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static uint8_t buf[70000];
static tls_hello h;

static void golden(void)
{
    /* proves: F-JA4 F-TLS-SNI F-TLS-VERSION F-TLS-MORE */
    FILE *f = fopen("tests/golden/ja4.txt", "r");
    char line[512], name[64], ja4[64], sni[300], path[128];
    CHECK(f != NULL);
    int n = 0;
    while (f && fgets(line, sizeof line, f)) {
        sni[0] = '\0';
        if (sscanf(line, "%63s %63s %299s", name, ja4, sni) < 2)
            continue;
        snprintf(path, sizeof path, "tests/golden/%s.bin", name);
        size_t len = load(path, buf, sizeof buf);
        CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
        char out[JA4_LEN + 1];
        ja4_compute(&h, out);
        CHECK_STR(out, ja4);
        if (sni[0]) {
            /* Wireshark prints the SNI as sent; titer stores it lower-case without
             * the trailing dot. Expected form computed here, not by titer's code. */
            size_t sl = strlen(sni);
            if (sl && sni[sl - 1] == '.')
                sni[--sl] = '\0';
            for (size_t i = 0; i < sl; i++)
                if (sni[i] >= 'A' && sni[i] <= 'Z')
                    sni[i] = (char)(sni[i] + 32);
            CHECK(h.sni_valid);
            CHECK_STR(h.sni, sni);
        } else {
            CHECK(!h.has_sni_ext);
        }
        /* every proper prefix must ask for more data, never succeed or fail */
        for (size_t cut = 0; cut < len; cut++) {
            int rc = tls_hello_parse(buf, cut, &h);
            if (rc != TLS_HELLO_MORE) {
                CHECK_EQ(rc, TLS_HELLO_MORE);
                fprintf(stderr, "  %s cut at %zu\n", name, cut);
                break;
            }
        }
        n++;
    }
    if (f) fclose(f);
    CHECK(n >= 30);   /* 7 real clients + 23 synthetic */
}

/* Re-split one hello into records of k bytes each, as some clients and
 * censorship-evasion tools do. */
static void fragmented(void)
{
    /* proves: F-TLS-REASSEMBLY */
    static uint8_t frag[80000];
    size_t len = load("tests/golden/chrome.bin", buf, sizeof buf);
    size_t mlen = len - 5;
    const uint8_t *msg = buf + 5;
    for (size_t k = 1; k <= 600; k = k < 8 ? k + 1 : k * 2) {
        size_t o = 0;
        for (size_t p = 0; p < mlen; p += k) {
            size_t n = mlen - p < k ? mlen - p : k;
            frag[o++] = 22; frag[o++] = 3; frag[o++] = 1;
            frag[o++] = (uint8_t)(n >> 8); frag[o++] = (uint8_t)n;
            memcpy(frag + o, msg + p, n);
            o += n;
        }
        CHECK_EQ(tls_hello_parse(frag, o, &h), TLS_HELLO_OK);
        CHECK_STR(h.sni, "chrome.example.com");
    }
}

static void details(void)
{
    /* proves: F-TLS-ECH F-TLS-ALPN F-TLS-VERSION */
    size_t len = load("tests/golden/chrome.bin", buf, sizeof buf);
    CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
    CHECK(h.has_ech);                         /* Chrome always sends (GREASE) ECH */
    CHECK_EQ(h.best_version, 0x0304);
    CHECK(tls_hello_alpn_has(&h, "h2"));
    CHECK(tls_hello_alpn_has(&h, "http/1.1"));
    CHECK(!tls_hello_alpn_has(&h, "h3"));

    len = load("tests/golden/openssl-alpn.bin", buf, sizeof buf);
    CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
    CHECK(tls_hello_alpn_has(&h, "acme-tls/1"));
    CHECK(!h.has_ech);

    len = load("tests/golden/curl-tls12.bin", buf, sizeof buf);
    CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
    CHECK_EQ(h.best_version, 0x0303);
}

static void hostile(void)
{
    /* proves: F-TLS-SSL2 F-TLS-STRICT F-TLS-LIMITS F-HOST-INVALID */
    uint8_t b[64];
    CHECK_EQ(tls_hello_parse((const uint8_t *)"GET / HTTP/1.1\r\n", 16, &h), TLS_HELLO_NOT_TLS);
    /* SSLv2-compatible hello */
    uint8_t v2[] = { 0x80, 0x2e, 0x01, 0x00, 0x02 };
    CHECK_EQ(tls_hello_parse(v2, sizeof v2, &h), TLS_HELLO_SSL2);
    /* zero-length record */
    uint8_t z[] = { 22, 3, 1, 0, 0 };
    CHECK_EQ(tls_hello_parse(z, sizeof z, &h), TLS_HELLO_MALFORMED);
    /* record length above 2^14 */
    uint8_t big[] = { 22, 3, 1, 0x40, 0x01 };
    CHECK_EQ(tls_hello_parse(big, sizeof big, &h), TLS_HELLO_MALFORMED);
    /* handshake claims 16 MiB */
    uint8_t huge[] = { 22, 3, 1, 0, 4, 1, 0xff, 0xff, 0xff };
    CHECK_EQ(tls_hello_parse(huge, sizeof huge, &h), TLS_HELLO_TOO_BIG);
    /* ServerHello instead of ClientHello */
    uint8_t sh[] = { 22, 3, 3, 0, 4, 2, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(sh, sizeof sh, &h), TLS_HELLO_NOT_TLS);
    /* an alert or change_cipher_spec record before the hello: some servers skip it and read the
     * hello after it, so it is refused, never passed as another protocol */
    uint8_t alert[] = { 21, 3, 1, 0, 2, 1, 90, 22, 3, 1, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(alert, sizeof alert, &h), TLS_HELLO_MALFORMED);
    CHECK_EQ(tls_hello_parse(alert, 2, &h), TLS_HELLO_MALFORMED);
    CHECK_EQ(tls_hello_parse(alert, 1, &h), TLS_HELLO_MORE);
    uint8_t ccs[] = { 20, 3, 3, 0, 1, 1 };
    CHECK_EQ(tls_hello_parse(ccs, sizeof ccs, &h), TLS_HELLO_MALFORMED);
    uint8_t notrec[] = { 21, 'x', 'y', 'z', 'w' };  /* 0x15 without a TLS record after it: decided at its length */
    CHECK_EQ(tls_hello_parse(notrec, 3, &h), TLS_HELLO_MORE);
    CHECK_EQ(tls_hello_parse(notrec, sizeof notrec, &h), TLS_HELLO_NOT_TLS);
    uint8_t appdata[] = { 23, 3, 3, 0, 1, 0 };
    CHECK_EQ(tls_hello_parse(appdata, sizeof appdata, &h), TLS_HELLO_NOT_TLS);

    /* SNI longer than 253 bytes and SNI with bad characters: parsed, but not valid */
    size_t len = load("tests/golden/curl-tls12.bin", buf, sizeof buf);
    CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
    uint8_t *p = memmem(buf, len, "api.example.org", 15);
    CHECK(p != NULL);
    if (p) {
        p[3] = '/';
        CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_OK);
        CHECK(h.has_sni_ext);
        CHECK(!h.sni_valid);
        CHECK_STR(h.sni, "");
    }

    /* a record version that is not 3.x but below 0x1000: Go's crypto/tls (Caddy, Traefik) reads the
     * ClientHello in it, so a whole hello is refused, never decided by a name */
    static const uint8_t vers[] = { 0x00, 0x02, 0x04, 0x0f };
    for (size_t k = 0; k < sizeof vers; k++) {
        len = load("tests/golden/curl-tls12.bin", buf, sizeof buf);
        buf[1] = vers[k];
        CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_MALFORMED);
        CHECK_EQ(tls_hello_parse(buf, len - 1, &h), TLS_HELLO_MORE);    /* unfinished: wait, as for 3.x */
        CHECK_EQ(tls_hello_parse(buf, 2, &h), TLS_HELLO_MORE);
    }
    /* from 0x1000 up Go refuses it, but s2n-tls takes any record version before one is agreed and
     * reads the ClientHello in it: refused as well */
    static const uint8_t wild[] = { 0x10, 0x47, 0xff };
    for (size_t k = 0; k < sizeof wild; k++) {
        len = load("tests/golden/curl-tls12.bin", buf, sizeof buf);
        buf[1] = wild[k];
        buf[2] = wild[k];
        CHECK_EQ(tls_hello_parse(buf, len, &h), TLS_HELLO_MALFORMED);
        CHECK_EQ(tls_hello_parse(buf, len - 1, &h), TLS_HELLO_MORE);
        CHECK_EQ(tls_hello_parse(buf, 2, &h), TLS_HELLO_MORE);
    }
    /* such a first record that holds no ClientHello is another protocol, decided early */
    uint8_t w_type[] = { 22, 0x47, 0x47, 0, 4, 2 };                    /* another handshake type: at its first byte */
    CHECK_EQ(tls_hello_parse(w_type, sizeof w_type, &h), TLS_HELLO_NOT_TLS);
    uint8_t w_short[] = { 22, 0x47, 0x47, 0, 44, 1, 0, 0, 40 };        /* shorter than any ClientHello */
    CHECK_EQ(tls_hello_parse(w_short, sizeof w_short, &h), TLS_HELLO_NOT_TLS);
    w_short[8] = 41;                                                   /* the shortest one: wait for it */
    CHECK_EQ(tls_hello_parse(w_short, sizeof w_short, &h), TLS_HELLO_MORE);
    uint8_t w_big[] = { 22, 0x47, 0x47, 0x40, 1, 1, 0, 0, 41 };        /* longer than any record, a hello: refused */
    CHECK_EQ(tls_hello_parse(w_big, sizeof w_big, &h), TLS_HELLO_MALFORMED);
    CHECK_EQ(tls_hello_parse(w_big, 5, &h), TLS_HELLO_MORE);           /* its first byte decides */
    w_big[5] = 2;                                                      /* no hello in it: another protocol */
    CHECK_EQ(tls_hello_parse(w_big, sizeof w_big, &h), TLS_HELLO_NOT_TLS);
    uint8_t w_empty[] = { 22, 0xff, 0xff, 0, 0, 1 };                    /* empty, then other bytes */
    CHECK_EQ(tls_hello_parse(w_empty, sizeof w_empty, &h), TLS_HELLO_NOT_TLS);
    CHECK_EQ(tls_hello_parse(w_empty, 5, &h), TLS_HELLO_MORE);
    /* empty, then a handshake record with a hello: refused, for a version from 0x1000 up and below */
    uint8_t w_empty_hs[] = { 22, 0x47, 0x47, 0, 0, 22, 0x47, 0x47, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(w_empty_hs, sizeof w_empty_hs, &h), TLS_HELLO_MALFORMED);
    w_empty_hs[1] = w_empty_hs[6] = 2;
    CHECK_EQ(tls_hello_parse(w_empty_hs, sizeof w_empty_hs, &h), TLS_HELLO_MALFORMED);
    /* empty, then an alert or a change_cipher_spec record (a hello after it): refused at that byte */
    uint8_t w_empty_al[] = { 22, 0x47, 0x47, 0, 0, 21 };
    CHECK_EQ(tls_hello_parse(w_empty_al, sizeof w_empty_al, &h), TLS_HELLO_MALFORMED);
    w_empty_al[5] = 20;
    CHECK_EQ(tls_hello_parse(w_empty_al, sizeof w_empty_al, &h), TLS_HELLO_MALFORMED);
    uint8_t alert02[] = { 21, 2, 1, 0, 2, 1, 90, 22, 3, 1, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(alert02, sizeof alert02, &h), TLS_HELLO_MALFORMED);
    /* an alert or change_cipher_spec of TLS's size from 0x1000 up, a hello after it: refused as 3.x ones are */
    uint8_t alert10[] = { 21, 0x10, 1, 0, 2, 1, 90, 22, 0x10, 1, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(alert10, sizeof alert10, &h), TLS_HELLO_MALFORMED);
    CHECK_EQ(tls_hello_parse(alert10, 4, &h), TLS_HELLO_MORE);
    uint8_t ccs47[] = { 20, 0x47, 0x47, 0, 1, 1, 22, 0x47, 0x47, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(ccs47, sizeof ccs47, &h), TLS_HELLO_MALFORMED);
    /* alerts of any record length: two in a record, one split over two records */
    uint8_t alert4[] = { 21, 0x47, 0x47, 0, 4, 1, 90, 1, 90, 22, 0x47, 0x47, 0, 4, 1, 0, 0, 0 };
    CHECK_EQ(tls_hello_parse(alert4, sizeof alert4, &h), TLS_HELLO_MALFORMED);
    uint8_t alert1[] = { 21, 0x47, 0x47, 0, 1, 1 };
    CHECK_EQ(tls_hello_parse(alert1, sizeof alert1, &h), TLS_HELLO_MALFORMED);
    uint8_t alert_odd[] = { 21, 0x47, 0x47, 0, 0 };                     /* empty, or longer than any record: */
    CHECK_EQ(tls_hello_parse(alert_odd, sizeof alert_odd, &h), TLS_HELLO_NOT_TLS);
    alert_odd[3] = 0x40; alert_odd[4] = 1;                             /* another protocol */
    CHECK_EQ(tls_hello_parse(alert_odd, sizeof alert_odd, &h), TLS_HELLO_NOT_TLS);
    uint8_t ccs_odd[] = { 20, 0x47, 0x47, 0, 2, 1, 1 };                 /* change_cipher_spec of 2 bytes */
    CHECK_EQ(tls_hello_parse(ccs_odd, sizeof ccs_odd, &h), TLS_HELLO_NOT_TLS);
    uint8_t then3[] = { 22, 2, 0, 0, 2, 1, 0, 22, 3, 1, 0, 2, 0, 0 };   /* odd, then 3.x: still odd */
    CHECK_EQ(tls_hello_parse(then3, sizeof then3, &h), TLS_HELLO_MALFORMED);
    uint8_t then2[] = { 22, 3, 1, 0, 2, 1, 0, 22, 2, 1, 0, 2, 0, 0 };   /* 3.x, then another version */
    CHECK_EQ(tls_hello_parse(then2, sizeof then2, &h), TLS_HELLO_MALFORMED);
    uint8_t then47[] = { 22, 3, 1, 0, 2, 1, 0, 22, 0x47, 1, 0, 2, 0, 0 };
    CHECK_EQ(tls_hello_parse(then47, sizeof then47, &h), TLS_HELLO_MALFORMED);
    /* other protocols that start with 0x16 and a small byte, which Go refuses as well */
    uint8_t empty02[] = { 22, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };          /* an empty handshake record */
    CHECK_EQ(tls_hello_parse(empty02, sizeof empty02, &h), TLS_HELLO_NOT_TLS);
    uint8_t notch[] = { 22, 2, 1, 0, 4, 2, 0, 0, 0 };                   /* no ClientHello in it */
    CHECK_EQ(tls_hello_parse(notch, sizeof notch, &h), TLS_HELLO_NOT_TLS);
    TITER_UNUSED(b);
}

static void hostnames(void)
{
    /* proves: F-HOST-NORM */
    char o[TITER_HOST_MAX + 1];
#define HN(s) hostname_normalize((const uint8_t *)(s), strlen(s), o)
    CHECK_EQ(HN("Example.COM."), 11); CHECK_STR(o, "example.com");
    CHECK_EQ(HN("a_b-c.d"), 7);
    CHECK_EQ(HN(""), -1);
    CHECK_EQ(HN("."), -1);
    CHECK_EQ(HN(".a"), -1);
    CHECK_EQ(HN("a..b"), -1);
    CHECK_EQ(HN("a.."), -1);        /* fuzzer finding: was accepted as "a." */
    CHECK_EQ(HN(".."), -1);
    CHECK_EQ(HN("a b"), -1);
    CHECK_EQ(HN("a\x80"), -1);
    CHECK_EQ(HN("1234567890123456789012345678901234567890123456789012345678901234.x"), -1);
    CHECK_EQ(HN("123456789012345678901234567890123456789012345678901234567890123.x"), 65);
    char longn[300];
    memset(longn, 'a', sizeof longn);
    for (int i = 50; i < 300; i += 51) longn[i] = '.';
    CHECK_EQ(hostname_normalize((uint8_t *)longn, 253, o), 253);
    CHECK_EQ(hostname_normalize((uint8_t *)longn, 254, o), -1);
#undef HN
}

/* ---- the hello after a HelloRetryRequest (tls_again_feed) ---- */
static size_t put_ext(uint8_t *b, uint16_t type, const uint8_t *v, size_t n)
{
    b[0] = (uint8_t)(type >> 8), b[1] = (uint8_t)type, b[2] = (uint8_t)(n >> 8), b[3] = (uint8_t)n;
    memcpy(b + 4, v, n);
    return n + 4;
}

/* a ClientHello message with this name (NULL: none), one ALPN protocol (NULL: none), ECH or not, and pad bytes of
 * padding (what a second hello may change) */
static size_t mk_hello(uint8_t *m, const char *sni, const char *alpn, bool ech, size_t pad)
{
    uint8_t e[1024];
    size_t n = 4, x;
    m[n++] = 3, m[n++] = 3;
    memset(m + n, 7, 32), n += 32;
    m[n++] = 0;
    m[n++] = 0, m[n++] = 2, m[n++] = 0x13, m[n++] = 1;
    m[n++] = 1, m[n++] = 0;
    x = n, n += 2;
    if (sni) {
        size_t l = strlen(sni);
        e[0] = (uint8_t)((l + 3) >> 8), e[1] = (uint8_t)(l + 3), e[2] = 0, e[3] = (uint8_t)(l >> 8), e[4] = (uint8_t)l;
        memcpy(e + 5, sni, l);
        n += put_ext(m + n, 0, e, l + 5);
    }
    if (alpn) {
        size_t l = strlen(alpn);
        e[0] = 0, e[1] = (uint8_t)(l + 1), e[2] = (uint8_t)l;
        memcpy(e + 3, alpn, l);
        n += put_ext(m + n, 16, e, l + 3);
    }
    memset(e, 0, sizeof e);
    if (ech)
        n += put_ext(m + n, 0xfe0d, e, 10);
    n += put_ext(m + n, 21, e, pad);
    m[x] = (uint8_t)((n - x - 2) >> 8), m[x + 1] = (uint8_t)(n - x - 2);
    m[0] = 1, m[1] = 0, m[2] = (uint8_t)((n - 4) >> 8), m[3] = (uint8_t)(n - 4);
    return n;
}

/* the records of a stream, appended to b at *n: v in records of at most `by` bytes */
static void put_rec(uint8_t *b, size_t *n, uint8_t type, const uint8_t *v, size_t len, size_t by)
{
    do {
        size_t k = len < by ? len : by;
        b[(*n)++] = type, b[(*n)++] = 3, b[(*n)++] = 3, b[(*n)++] = (uint8_t)(k >> 8), b[(*n)++] = (uint8_t)k;
        memcpy(b + *n, v, k);
        *n += k, v += k, len -= k;
    } while (len);
}

static const uint8_t hrr_random[32] = { 0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C,
                                        0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB,
                                        0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C };
static size_t mk_server(uint8_t *m, bool retry)
{
    memset(m, 0, 60);
    m[0] = 2, m[3] = 50, m[4] = 3, m[5] = 3;
    memset(m + 6, 9, 32);
    if (retry)
        memcpy(m + 6, hrr_random, 32);
    return 54;
}

/* b in pieces of `step` bytes; the first status that is not GO, *at the bytes given before that piece */
static int feed(tls_again *t, int dir, const uint8_t *b, size_t n, size_t step, size_t *at)
{
    for (size_t i = 0; i < n; i += step) {
        int rc = tls_again_feed(t, dir, b + i, n - i < step ? n - i : step);
        if (rc != TLS_AGAIN_GO) {
            *at = i;
            return rc;
        }
    }
    *at = n;
    return TLS_AGAIN_GO;
}

static void second_hello(void)
{
    /* proves: F-TLS-AGAIN */
    static uint8_t m1[2048], m2[2048], c1[8192], c2[8192], s1[8192], s2[8192], x[600];
    size_t n1 = mk_hello(m1, "good.test", "h2", true, 40), n2, at;
    uint8_t sv[64];
    static const struct {
        const char *what, *sni, *alpn;
        bool ech;
        int want;
    } v[] = {
        { "the same request", "good.test", "h2", true, TLS_AGAIN_GO },
        { "the name in other case", "GOOD.test", "h2", true, TLS_AGAIN_GO },
        { "another name", "evil.test", "h2", true, TLS_AGAIN_BAD },
        { "no name", NULL, "h2", true, TLS_AGAIN_BAD },
        { "a name that is none", "good.test\x01", "h2", true, TLS_AGAIN_BAD },
        { "another protocol", "good.test", "h3", true, TLS_AGAIN_BAD },
        { "no protocol", "good.test", NULL, true, TLS_AGAIN_BAD },
        { "no ECH", "good.test", "h2", false, TLS_AGAIN_BAD },
    };
    static const size_t steps[] = { 1, 3, 7, 100, 8192 }, recs[] = { 1, 5, 90, 8192 };
    size_t c1n = 0, s1n = 0, s2n = 0;
    put_rec(c1, &c1n, 22, m1, n1, 8192);
    put_rec(s1, &s1n, 22, sv, mk_server(sv, true), 8192);
    put_rec(s1, &s1n, 20, (const uint8_t *)"\1", 1, 1);
    put_rec(s2, &s2n, 22, sv, mk_server(sv, false), 8192);
    memset(x, 0x55, sizeof x);
    for (size_t k = 0; k < sizeof v / sizeof *v; k++)
        for (size_t st = 0; st < 5; st++)
            for (size_t r = 0; r < 4; r++)
                for (int early = 0; early < 3; early++) {   /* 0 after the retry request, 1 before it, 2 with early data */
                    tls_again *t = calloc(1, sizeof *t);
                    size_t c2n = 0;
                    n2 = mk_hello(m2, v[k].sni, v[k].alpn, v[k].ech, 3);
                    CHECK_EQ(feed(t, TLS_AGAIN_CLIENT, c1, c1n, steps[st], &at), TLS_AGAIN_GO);
                    if (early == 2) {
                        put_rec(c2, &c2n, 20, (const uint8_t *)"\1", 1, 1);
                        put_rec(c2, &c2n, 23, x, sizeof x, 300);
                    }
                    if (early != 1)
                        CHECK_EQ(feed(t, TLS_AGAIN_SERVER, s1, s1n, steps[st], &at), TLS_AGAIN_GO);
                    put_rec(c2, &c2n, 22, m2, n2, recs[r]);
                    int rc = feed(t, TLS_AGAIN_CLIENT, c2, c2n, steps[st], &at);
                    CHECK_EQ(rc, v[k].want);
                    if (rc != v[k].want)
                        fprintf(stderr, "  %s, pieces of %zu, records of %zu, %d\n", v[k].what, steps[st], recs[r], early);
                    if (rc == TLS_AGAIN_BAD)            /* the piece refused is the one that completes the hello */
                        CHECK_EQ(at, (c2n - 1) / steps[st] * steps[st]);
                    else {
                        if (early == 1)
                            CHECK_EQ(feed(t, TLS_AGAIN_SERVER, s1, s1n, steps[st], &at), TLS_AGAIN_GO);
                        CHECK_EQ(feed(t, TLS_AGAIN_SERVER, s2, s2n, steps[st], &at), TLS_AGAIN_DONE);
                    }
                    tls_again_free(t);
                }

    /* the second hello in the same record as the first, and in the same piece */
    uint8_t both[4096];
    n2 = mk_hello(m2, "evil.test", "h2", true, 3);
    memcpy(both, m1, n1);
    memcpy(both + n1, m2, n2);
    size_t cn = 0;
    put_rec(c2, &cn, 22, both, n1 + n2, 8192);
    tls_again *t = calloc(1, sizeof *t);
    CHECK_EQ(tls_again_feed(t, TLS_AGAIN_CLIENT, c2, cn), TLS_AGAIN_BAD);
    tls_again_free(t);

    /* the server's answer in small records, after a warning alert, behind another message */
    for (size_t r = 1; r < 60; r += 6) {
        uint8_t sm[128] = { 0 };                        /* a HelloRequest (4 bytes), then the ServerHello */
        size_t sn = 0, l = 4 + mk_server(sm + 4, false);
        put_rec(s2, &sn, 21, (const uint8_t *)"\1\x70", 2, 2);
        put_rec(s2, &sn, 22, sm, l, r);
        t = calloc(1, sizeof *t);
        CHECK_EQ(tls_again_feed(t, TLS_AGAIN_CLIENT, c1, c1n), TLS_AGAIN_GO);
        CHECK_EQ(feed(t, TLS_AGAIN_SERVER, s2, sn, 1, &at), TLS_AGAIN_DONE);
        tls_again_free(t);
    }

    /* a server message with a body that looks like a ServerHello is stepped over; a server that is not at TLS any
     * more is not followed into bytes that look like one */
    uint8_t sm[128] = { 4, 0, 0, 54 };
    size_t sn = 0;
    mk_server(sm + 4, false);
    put_rec(s2, &sn, 22, sm, 58, 8192);
    t = calloc(1, sizeof *t);
    CHECK_EQ(tls_again_feed(t, TLS_AGAIN_CLIENT, c1, c1n), TLS_AGAIN_GO);
    CHECK_EQ(feed(t, TLS_AGAIN_SERVER, s2, sn, 1, &at), TLS_AGAIN_GO);
    sn = 0;
    put_rec(s2, &sn, 22, sm + 4, 54, 8192);
    CHECK_EQ(tls_again_feed(t, TLS_AGAIN_SERVER, (const uint8_t *)"HTT\0\0", 5), TLS_AGAIN_GO);
    CHECK_EQ(tls_again_feed(t, TLS_AGAIN_SERVER, s2, sn), TLS_AGAIN_GO);
    CHECK_EQ(tls_again_feed(t, TLS_AGAIN_CLIENT, c2, cn), TLS_AGAIN_BAD);
    tls_again_free(t);

    /* what no client sends before the server's answer: refused; the server's bytes that are no TLS: the client's
     * are still looked at */
    static const struct { const char *what; size_t n; uint8_t b[12]; } bad[] = {
        { "another handshake message", 9, { 22, 3, 3, 0, 4, 20, 0, 0, 0 } },
        { "a record of no TLS type", 6, { 'G', 3, 3, 0, 1, 0 } },
        { "a record of another version", 6, { 22, 5, 3, 0, 1, 1 } },
        { "an empty handshake record", 5, { 22, 3, 3, 0, 0 } },
        { "a record longer than any", 5, { 23, 3, 3, 0x48, 1 } },
        { "a hello longer than any", 9, { 22, 3, 3, 0, 4, 1, 1, 0, 0 } },
        { "a record inside a message", 12, { 22, 3, 3, 0, 1, 1, 20, 3, 3, 0, 1, 1 } },
    };
    for (size_t k = 0; k < sizeof bad / sizeof *bad; k++) {
        t = calloc(1, sizeof *t);
        CHECK_EQ(tls_again_feed(t, TLS_AGAIN_CLIENT, c1, c1n), TLS_AGAIN_GO);
        CHECK_EQ(tls_again_feed(t, TLS_AGAIN_SERVER, (const uint8_t *)"HTTP/1.1 400\r\n", 14), TLS_AGAIN_GO);
        CHECK_EQ(feed(t, TLS_AGAIN_CLIENT, bad[k].b, bad[k].n, 1, &at), TLS_AGAIN_BAD);
        CHECK(at < bad[k].n);
        tls_again_free(t);
    }
    tls_again_free(NULL);
}

int main(void)
{
    second_hello();
    golden();
    fragmented();
    details();
    hostile();
    hostnames();
    return T_DONE();
}
