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
    uint8_t notrec[] = { 21, 'x', 'y' };      /* 0x15 without a TLS record after it */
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

int main(void)
{
    golden();
    fragmented();
    details();
    hostile();
    hostnames();
    return T_DONE();
}
