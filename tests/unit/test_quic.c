/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * QUIC Initial parsing and its crypto: FIPS 197 C.1 (AES-128), the GCM spec test cases 1-4
 * (McGrew and Viega, as in NIST SP 800-38D validation), RFC 4231 (HMAC-SHA256), RFC 5869
 * test case 1 (HKDF), the client Initials of RFC 9001 A.2 and RFC 9369 A.2 (golden files),
 * and Initials built here: split, reordered, overlapping and coalesced CRYPTO data, and Initials a
 * server drops (the fixed bit 0, a reserved bit set).
 */
#include <stdlib.h>
#include "t.h"
#include "quic.h"
#include "vendor/gcm.h"
#include "vendor/hkdf.h"

static size_t unhex(const char *s, uint8_t *out)
{
    size_t n = 0;
    for (; s[0] && s[1]; s += 2) {
        unsigned v;
        sscanf(s, "%2x", &v);
        out[n++] = (uint8_t)v;
    }
    return n;
}

static int same_hex(const uint8_t *d, size_t n, const char *hex)
{
    uint8_t want[512];
    return unhex(hex, want) == n && memcmp(d, want, n) == 0;
}

static size_t load(const char *name, uint8_t *buf, size_t cap)
{
    char path[256];
    snprintf(path, sizeof path, "tests/golden/%s", name);
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "cannot open %s\n", path);
        exit(1);
    }
    size_t n = fread(buf, 1, cap, f);
    fclose(f);
    return n;
}

static void crypto_vectors(void)
{
    /* proves: F-QUIC-CRYPTO */
    uint8_t k[64], p[128], c[128], t[16], o[128], a[64];
    aes128_ctx ctx;
    unhex("000102030405060708090a0b0c0d0e0f", k);
    unhex("00112233445566778899aabbccddeeff", p);
    aes128_init(&ctx, k);
    aes128_encrypt(&ctx, p, c);
    CHECK(same_hex(c, 16, "69c4e0d86a7b0430d8cdb78070b4c55a"));

    uint8_t iv[12] = { 0 };
    memset(k, 0, 16);
    aes128_init(&ctx, k);
    aes128_gcm_seal(&ctx, iv, NULL, 0, p, 0, c, t);                       /* test case 1 */
    CHECK(same_hex(t, 16, "58e2fccefa7e3061367f1d57a4e7455a"));
    memset(p, 0, 16);
    aes128_gcm_seal(&ctx, iv, NULL, 0, p, 16, c, t);                      /* test case 2 */
    CHECK(same_hex(c, 16, "0388dace60b6a392f328c2b971b2fe78"));
    CHECK(same_hex(t, 16, "ab6e47d42cec13bdf53a67b21257bddf"));

    unhex("feffe9928665731c6d6a8f9467308308", k);
    unhex("cafebabefacedbaddecaf888", iv);
    size_t pl = unhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                      "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255", p);
    aes128_init(&ctx, k);
    aes128_gcm_seal(&ctx, iv, NULL, 0, p, pl, c, t);                      /* test case 3 */
    CHECK(same_hex(c, pl, "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985"));
    CHECK(same_hex(t, 16, "4d5c2af327cd64a62cf35abd2ba6fab4"));
    size_t al = unhex("feedfacedeadbeeffeedfacedeadbeefabaddad2", a);
    aes128_gcm_seal(&ctx, iv, a, al, p, 60, c, t);                        /* test case 4 */
    CHECK(same_hex(c, 60, "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                          "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"));
    CHECK(same_hex(t, 16, "5bc94fbc3221a5db94fae95ae7121a47"));
    CHECK(aes128_gcm_open(&ctx, iv, a, al, c, 60, t, o));
    CHECK(memcmp(o, p, 60) == 0);
    /* in place, as quic.c uses it */
    memcpy(o, c, 60);
    CHECK(aes128_gcm_open(&ctx, iv, a, al, o, 60, t, o));
    CHECK(memcmp(o, p, 60) == 0);
    /* any changed bit of AAD, ciphertext or tag fails and leaves zeros */
    a[19] ^= 1;
    CHECK(!aes128_gcm_open(&ctx, iv, a, al, c, 60, t, o));
    a[19] ^= 1;
    c[59] ^= 0x80;
    CHECK(!aes128_gcm_open(&ctx, iv, a, al, c, 60, t, o));
    c[59] ^= 0x80;
    t[0] ^= 1;
    CHECK(!aes128_gcm_open(&ctx, iv, a, al, c, 60, t, o));
    t[0] ^= 1;
    iv[11] ^= 1;
    CHECK(!aes128_gcm_open(&ctx, iv, a, al, c, 60, t, o));
    CHECK(o[0] == 0 && o[59] == 0);

    uint8_t mac[32];
    hmac_sha256((const uint8_t *)"Jefe", 4, (const uint8_t *)"what do ya want for nothing?", 28, mac);
    CHECK(same_hex(mac, 32, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
    uint8_t big[131];
    memset(big, 0xaa, sizeof big);                                         /* key longer than a block */
    const char *m = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(big, sizeof big, (const uint8_t *)m, strlen(m), mac);
    CHECK(same_hex(mac, 32, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
    for (int i = 0; i < 64; i++)                                           /* key of exactly a block */
        big[i] = (uint8_t)i;
    hmac_sha256(big, 64, (const uint8_t *)"titer", 5, mac);                /* Python hmac */
    CHECK(same_hex(mac, 32, "a9c7c0f8fd3f4f5ad8565d2fab014b642131cc09350d8490a87f80ffa5c8bed1"));

    uint8_t ikm[22], salt[13], info[10], prk[32], okm[42];
    memset(ikm, 0x0b, sizeof ikm);
    unhex("000102030405060708090a0b0c", salt);
    unhex("f0f1f2f3f4f5f6f7f8f9", info);
    hkdf_extract(salt, sizeof salt, ikm, sizeof ikm, prk);
    CHECK(same_hex(prk, 32, "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"));
    hkdf_expand(prk, info, sizeof info, okm, sizeof okm);
    CHECK(same_hex(okm, 42, "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                            "34007208d5b887185865"));
}

static quic_hello_state st, st2;
static tls_hello h;
static uint8_t scratch[65536];

static void keys(void)
{
    /* proves: F-QUIC-KEYS */
    uint8_t dcid[8];
    unhex("8394c8f03e515708", dcid);
    quic_initial_keys(&st, QUIC_V1, dcid, 8);                              /* RFC 9001 A.1 */
    CHECK(same_hex(st.key.rk[0], 16, "1f369613dd76d5467730efcbe3b1a22d"));
    CHECK(same_hex(st.iv, 12, "fa044b2f42a3fd3b46fb255c"));
    CHECK(same_hex(st.hp.rk[0], 16, "9f50449e04a0e810283a1e9933adedd2"));
    quic_initial_keys(&st, QUIC_V2, dcid, 8);                              /* RFC 9369 A.1 */
    CHECK(same_hex(st.key.rk[0], 16, "8b1a0bc121284290a29e0971b5cd045d"));
    CHECK(same_hex(st.iv, 12, "91f73e2351d8fa91660e909f"));
    CHECK(same_hex(st.hp.rk[0], 16, "45b95e15235d6f45a6b19cbcb0294ba9"));
}

/* A datagram as clients send Initials: padded to 1200 bytes after the packets (the
 * zero bytes are no packet). raw_feed() sends exactly what it is given. */
static int raw_feed(quic_hello_state *s, const uint8_t *d, size_t n)
{
    return quic_hello_feed(s, d, n, scratch, &h);
}

static int feed(quic_hello_state *s, const uint8_t *d, size_t n)
{
    static uint8_t dg[65536];
    if (n >= QUIC_MIN_DGRAM || n > sizeof dg)
        return raw_feed(s, d, n);
    memcpy(dg, d, n);
    memset(dg + n, 0, QUIC_MIN_DGRAM - n);
    return raw_feed(s, dg, QUIC_MIN_DGRAM);
}

static void rfc_packets(void)
{
    /* proves: F-QUIC-INITIAL */
    uint8_t pkt[1500], bad[1500];
    const char *files[] = { "quic-v1-rfc9001.bin", "quic-v2-rfc9369.bin" };
    const uint32_t vers[] = { QUIC_V1, QUIC_V2 };
    for (int f = 0; f < 2; f++) {
        size_t n = load(files[f], pkt, sizeof pkt);
        CHECK_EQ(n, 1200);
        CHECK_EQ(quic_peek_version(pkt, n), vers[f]);
        quic_hello_init(&st);
        memset(&h, 0, sizeof h);
        CHECK_EQ(feed(&st, pkt, n), QUIC_OK);
        CHECK_EQ(st.version, vers[f]);
        CHECK(h.proto == 'q');
        CHECK(h.sni_valid);
        CHECK_STR(h.sni, "example.com");
        CHECK(tls_hello_alpn_has(&h, "alpn"));
        CHECK_EQ(h.best_version, 0x0304);
        char ja4[JA4_LEN + 1];
        ja4_compute(&h, ja4);
        CHECK(strncmp(ja4, "q13d", 4) == 0);
        /* the result stays: a second datagram does not change it */
        CHECK_EQ(feed(&st, pkt, n), QUIC_OK);
        /* the input was not modified */
        uint8_t again[1500];
        CHECK_EQ(load(files[f], again, sizeof again), n);
        CHECK(memcmp(again, pkt, n) == 0);

        /* any changed byte after the version makes the packet fail authentication */
        size_t at[] = { 5, 6, 13, 16, 17, 18, 21, 22, 100, 1183, 1199 };
        for (size_t i = 0; i < sizeof at / sizeof at[0]; i++) {
            memcpy(bad, pkt, n);
            bad[at[i]] ^= 0x01;
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, bad, n), QUIC_NOT_QUIC);
            CHECK_EQ(feed(&st, pkt, n), QUIC_NOT_QUIC);        /* final */
        }
        /* changed first byte bits: low 4 bits are masked (packet number length), type bits not */
        memcpy(bad, pkt, n);
        bad[0] ^= 0x01;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, bad, n), QUIC_NOT_QUIC);
        memcpy(bad, pkt, n);
        bad[0] ^= 0x30;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, bad, n), QUIC_NOT_QUIC);
        /* truncations */
        size_t cut[] = { 0, 1, 5, 6, 14, 18, 22, 40, 1199 };
        for (size_t i = 0; i < sizeof cut / sizeof cut[0]; i++) {
            quic_hello_init(&st);
            CHECK_EQ(raw_feed(&st, pkt, cut[i]), QUIC_NOT_QUIC);
        }
        /* trailing bytes (padding after the packet) are fine */
        memcpy(bad, pkt, n);
        memset(bad + n, 0, 100);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, bad, n + 100), QUIC_OK);
        /* the other version number: other salt and labels, so no authentication */
        memcpy(bad, pkt, n);
        uint32_t other = vers[1 - f];
        bad[1] = (uint8_t)(other >> 24); bad[2] = (uint8_t)(other >> 16);
        bad[3] = (uint8_t)(other >> 8); bad[4] = (uint8_t)other;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, bad, n), QUIC_NOT_QUIC);
        /* unknown and negotiation versions */
        uint32_t unk[] = { 0, 0xff00001d, 0x1a2a3a4a, 2 };
        for (size_t i = 0; i < 4; i++) {
            memcpy(bad, pkt, n);
            bad[1] = (uint8_t)(unk[i] >> 24); bad[2] = (uint8_t)(unk[i] >> 16);
            bad[3] = (uint8_t)(unk[i] >> 8); bad[4] = (uint8_t)unk[i];
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, bad, n), QUIC_UNKNOWN_VER);
            CHECK_EQ(quic_peek_version(bad, n), unk[i]);
        }
        /* short header */
        memcpy(bad, pkt, n);
        bad[0] = 0x40;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, bad, n), QUIC_NOT_QUIC);
        CHECK_EQ(quic_peek_version(bad, n), 0);
        CHECK_EQ(quic_peek_version(pkt, 4), 0);
        CHECK_EQ(quic_peek_version(pkt, 5), vers[f]);
    }
}

/* ---- Initials built here ------------------------------------------------------------- */

static const uint8_t DCID[] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
static size_t min_frames = 20;    /* build() pads the frames to this many bytes */
static size_t scid_len = 3;
static uint8_t first_flip;        /* build() flips these bits of the first byte before protection */

static size_t put_varint(uint8_t *o, uint64_t v, int n)    /* n = 1, 2, 4 or 8 bytes */
{
    static const uint8_t pre[] = { 0, 0, 0x40, 0, 0x80, 0, 0, 0, 0xc0 };
    for (int i = n - 1; i >= 0; i--, v >>= 8)
        o[i] = (uint8_t)v;
    o[0] |= pre[n];
    return (size_t)n;
}

static size_t crypto_frame(uint8_t *o, uint64_t off, const uint8_t *d, size_t n)
{
    size_t k = 0;
    o[k++] = 0x06;
    k += put_varint(o + k, off, 4);
    k += put_varint(o + k, n, 2);
    memcpy(o + k, d, n);
    return k + n;
}

/* One protected client Initial: version, DCID, packet number (pnlen bytes), frames padded to
 * at least 20 bytes; returns the packet length. dcid NULL = DCID. */
static size_t build(uint8_t *out, uint32_t ver, const uint8_t *dcid, size_t dlen, uint32_t pn, int pnlen,
                    const uint8_t *fr, size_t flen)
{
    static quic_hello_state ks;
    uint8_t pay[4096];
    if (!dcid) {
        dcid = DCID;
        dlen = sizeof DCID;
    }
    memcpy(pay, fr, flen);
    while (flen < min_frames)
        pay[flen++] = 0;                                   /* PADDING */
    quic_initial_keys(&ks, ver, dcid, dlen);
    size_t k = 0;
    unsigned type = ver == QUIC_V2 ? 1 : 0;
    out[k++] = (uint8_t)((0xc0 | type << 4 | (unsigned)(pnlen - 1)) ^ first_flip);
    out[k++] = (uint8_t)(ver >> 24); out[k++] = (uint8_t)(ver >> 16);
    out[k++] = (uint8_t)(ver >> 8); out[k++] = (uint8_t)ver;
    out[k++] = (uint8_t)dlen;
    memcpy(out + k, dcid, dlen);
    k += dlen;
    out[k++] = (uint8_t)scid_len;                                      /* SCID */
    memset(out + k, 0xcc, scid_len);
    k += scid_len;
    out[k++] = 0;                                                      /* no token */
    k += put_varint(out + k, (uint64_t)pnlen + flen + 16, 2);
    size_t pn_off = k;
    for (int i = pnlen - 1; i >= 0; i--)
        out[k++] = (uint8_t)(pn >> (8 * i));
    uint8_t nonce[12];
    memcpy(nonce, ks.iv, 12);
    for (int i = 0; i < 8; i++)
        nonce[11 - i] ^= (uint8_t)((uint64_t)pn >> (8 * i));
    aes128_gcm_seal(&ks.key, nonce, out, k, pay, flen, out + k, out + k + flen);
    k += flen + 16;
    uint8_t mask[16];
    aes128_encrypt(&ks.hp, out + pn_off + 4, mask);
    out[0] ^= mask[0] & 0x0f;
    for (int i = 0; i < pnlen; i++)
        out[pn_off + i] ^= mask[1 + i];
    return k;
}

/* the ClientHello of the RFC packet: CRYPTO frame at offset 0 of the decrypted payload */
static uint8_t hello[512];
static size_t hello_len;

static void get_hello(void)
{
    const char *hx =
        "010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c0000041301130201"
        "0000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504"
        "616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce1"
        "5d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001"
        "003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e5157"
        "0806048000ffff";
    hello_len = unhex(hx, hello);
}

static void built_packets(void)
{
    /* proves: F-QUIC-REASSEMBLY */
    uint8_t fr[4096], d[8192], d2[4096];
    size_t fl, n, n2;
    get_hello();
    CHECK_EQ(hello_len, 0xf1);

    for (int v = 0; v < 2; v++) {
        uint32_t ver = v ? QUIC_V2 : QUIC_V1;
        /* every packet number length */
        for (int pl = 1; pl <= 4; pl++) {
            fl = crypto_frame(fr, 0, hello, hello_len);
            n = build(d, ver, NULL, 0, 0, pl, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_OK);
            CHECK_STR(h.sni, "example.com");
        }
        /* split over two datagrams, second half first */
        size_t half = 100;
        fl = crypto_frame(fr, half, hello + half, hello_len - half);
        n = build(d, ver, NULL, 0, 1, 2, fr, fl);
        fl = crypto_frame(fr, 0, hello, half);
        n2 = build(d2, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        CHECK_EQ(feed(&st, d, n), QUIC_IGNORED);               /* duplicate: packet number used before */
        CHECK_EQ(feed(&st, d2, n2), QUIC_OK);
        CHECK_STR(h.sni, "example.com");
        /* what a server discards is not read (RFC 9000 sections 14.1, 12.3): a whole hello in a
         * datagram below 1200 bytes, the rest of a hello under a packet number used before,
         * packet numbers from 64 on */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK(n < QUIC_MIN_DGRAM);
        CHECK_EQ(raw_feed(&st, d, n), QUIC_IGNORED);           /* not NOT_QUIC: the flow waits */
        CHECK_EQ(st.version, 0);
        CHECK_EQ(st.dcid_len, 0);                              /* no connection ID before one authenticates */
        CHECK_EQ(feed(&st, d, n), QUIC_OK);                    /* the same packet, padded */
        CHECK_EQ(st.dcid_len, sizeof DCID);
        memcpy(d2, d, n);
        d2[n - 1] ^= 1;                                        /* does not authenticate */
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d2, n), QUIC_NOT_QUIC);
        CHECK_EQ(st.dcid_len, 0);
        fl = crypto_frame(fr, 0, hello, half);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        fl = crypto_frame(fr, half, hello + half, hello_len - half);
        n2 = build(d2, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        CHECK_EQ(feed(&st, d2, n2), QUIC_IGNORED);             /* packet number 0 again */
        n2 = build(d2, ver, NULL, 0, 63, 2, fr, fl);
        CHECK_EQ(feed(&st, d2, n2), QUIC_OK);                  /* 63 is new */
        CHECK_STR(h.sni, "example.com");
        /* packet number 64 and above: a server reads it, titer cannot track it, so the hello is
         * refused, never skipped (skipped, a hello behind it could differ from the one read) */
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        n2 = build(d2, ver, NULL, 0, 64, 2, fr, fl);
        CHECK_EQ(feed(&st, d2, n2), QUIC_MALFORMED);
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 100, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);             /* alone in the first datagram */
        CHECK_EQ(st.version, ver);                             /* authenticated: QUIC, refused */
        n2 = build(d + n, ver, NULL, 0, 0, 2, fr, fl);         /* a valid one behind it */
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n + n2), QUIC_MALFORMED);
        /* the fixed bit 0, or a reserved bit set (under header protection): a server drops the
         * packet or closes the connection, so the hello is refused, never read; below 1200
         * bytes it is not read either */
        static const uint8_t flips[] = { 0x40, 0x08, 0x04, 0x0c };
        for (size_t i = 0; i < sizeof flips; i++) {
            first_flip = flips[i];
            n = build(d, ver, NULL, 0, 0, 2, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(raw_feed(&st, d, n), QUIC_IGNORED);
            CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
            CHECK_EQ(st.version, ver);                         /* authenticated: QUIC, refused */
        }
        first_flip = 0;
        fl = crypto_frame(fr, 0, hello, half);                 /* the rest of the hello in such an Initial */
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        fl = crypto_frame(fr, half, hello + half, hello_len - half);
        first_flip = 0x40;
        n2 = build(d2, ver, NULL, 0, 1, 2, fr, fl);
        first_flip = 0;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        CHECK_EQ(feed(&st, d2, n2), QUIC_MALFORMED);
        /* the 4-byte handshake header alone, then the rest */
        fl = crypto_frame(fr, 0, hello, 2);
        n = build(d, ver, NULL, 0, 0, 1, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        fl = crypto_frame(fr, 2, hello + 2, 2);
        n = build(d, ver, NULL, 0, 1, 1, fr, fl);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        CHECK_EQ(st.need, 4 + 0xed);
        fl = crypto_frame(fr, 4, hello + 4, hello_len - 5);
        n = build(d, ver, NULL, 0, 2, 1, fr, fl);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);                  /* last byte missing */
        fl = crypto_frame(fr, hello_len - 1, hello + hello_len - 1, 1);
        n = build(d, ver, NULL, 0, 3, 1, fr, fl);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);

        /* many small out-of-order, overlapping CRYPTO frames with PING and PADDING between
         * them, as browsers send them */
        fl = 0;
        for (size_t o = hello_len; o > 0;) {
            size_t len = o >= 7 ? 7 : o;
            o -= len;
            size_t extra = o + len + 3 <= hello_len ? 3 : 0;   /* overlap the next piece */
            fl += crypto_frame(fr + fl, o, hello + o, len + extra);
            fr[fl++] = 0x01;
            fr[fl++] = 0x00;
        }
        n = build(d, ver, NULL, 0, 0, 4, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        CHECK_STR(h.sni, "example.com");

        /* overlapping bytes that disagree: the server could see another name */
        fl = crypto_frame(fr, 0, hello, 60);
        uint8_t alt[60];
        memcpy(alt, hello + 40, 20);
        alt[5] ^= 1;
        fl += crypto_frame(fr + fl, 40, alt, 20);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        /* the same in two datagrams */
        fl = crypto_frame(fr, 0, hello, 60);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        fl = crypto_frame(fr, 40, alt, 20);
        n2 = build(d2, ver, NULL, 0, 1, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        CHECK_EQ(feed(&st, d2, n2), QUIC_MALFORMED);

        /* two Initials coalesced in one datagram */
        fl = crypto_frame(fr, 0, hello, 50);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        fl = crypto_frame(fr, 50, hello + 50, hello_len - 50);
        n += build(d + n, ver, NULL, 0, 1, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        /* a packet of another type in front (0-RTT: type 1 in v1, 2 in v2) is skipped */
        size_t z = 0;
        d2[z++] = (uint8_t)(0xc0 | (v ? 2 : 1) << 4);
        d2[z++] = (uint8_t)(ver >> 24); d2[z++] = (uint8_t)(ver >> 16);
        d2[z++] = (uint8_t)(ver >> 8); d2[z++] = (uint8_t)ver;
        d2[z++] = sizeof DCID; memcpy(d2 + z, DCID, sizeof DCID); z += sizeof DCID;
        d2[z++] = 0;
        d2[z++] = 30;
        memset(d2 + z, 0x5a, 30);
        z += 30;
        size_t zr = z;
        fl = crypto_frame(fr, 0, hello, hello_len);
        z += build(d2 + z, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d2, z), QUIC_OK);
        /* the Initial first and 0-RTT after it */
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        memcpy(d + n, d2, zr);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n + zr), QUIC_OK);
        /* an Initial behind a packet of another connection ID: servers that follow RFC 9000
         * section 12.2 ignore it, others read it; either reading could be the server's, so the
         * datagram is refused */
        {
            static const uint8_t junk_dcid[8] = { 7, 7, 7, 7, 7, 7, 7, 7 };
            fl = crypto_frame(fr, 0, hello, 4);
            n = build(d, ver, junk_dcid, sizeof junk_dcid, 0, 2, fr, fl);
            d[n - 1] ^= 1;                                     /* does not authenticate */
            fl = crypto_frame(fr, 0, hello, hello_len);
            n += build(d + n, ver, NULL, 0, 0, 2, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
            /* the same behind a valid Initial of the flow, in a later datagram */
            fl = crypto_frame(fr, 0, hello, 50);
            n = build(d, ver, NULL, 0, 0, 2, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_MORE);
            fl = crypto_frame(fr, 0, hello, 4);
            n = build(d, ver, junk_dcid, sizeof junk_dcid, 0, 2, fr, fl);
            fl = crypto_frame(fr, 50, hello + 50, hello_len - 50);
            n += build(d + n, ver, NULL, 0, 1, 2, fr, fl);
            CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        }

        /* a later datagram for another DCID is ignored; the first DCID's keys stay */
        uint8_t other[8] = { 9, 9, 9, 9, 9, 9, 9, 9 };
        fl = crypto_frame(fr, 0, hello, 50);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        fl = crypto_frame(fr, 50, hello + 50, hello_len - 50);
        n = build(d, ver, other, 8, 1, 2, fr, fl);
        CHECK_EQ(feed(&st, d, n), QUIC_IGNORED);
        n = build(d, v ? QUIC_V1 : QUIC_V2, NULL, 0, 1, 2, fr, fl);   /* other version */
        CHECK_EQ(feed(&st, d, n), QUIC_IGNORED);
        CHECK_EQ(feed(&st, d, 3), QUIC_IGNORED);                     /* garbage */
        n = build(d, ver, NULL, 0, 1, 2, fr, fl);
        d[n - 1] ^= 1;
        CHECK_EQ(feed(&st, d, n), QUIC_IGNORED);                     /* tag fails */
        d[n - 1] ^= 1;
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        /* in one datagram: the first packet sets the DCID, the second (another DCID) is skipped */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, other, 8, 0, 2, fr, fl);
        n += build(d + n, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        CHECK(st.dcid_len == 8 && st.dcid[0] == 9);                   /* first one authenticated */

        /* DCID lengths: below 8 is not a client's first Initial; 20 is the most */
        uint8_t cid[21];
        memset(cid, 7, sizeof cid);
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, cid, 7, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_NOT_QUIC);
        n = build(d, ver, cid, 8, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        n = build(d, ver, cid, 20, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        n = build(d, ver, cid, 21, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_NOT_QUIC);

        /* frames: ACK with ranges, ACK_ECN, CONNECTION_CLOSE are read past */
        fl = 0;
        uint8_t ack[] = { 0x02, 5, 0, 2, 1, 0, 0, 0, 0 };
        memcpy(fr, ack, sizeof ack); fl += sizeof ack;
        uint8_t ecn[] = { 0x03, 0, 0, 0, 0, 1, 2, 3 };
        memcpy(fr + fl, ecn, sizeof ecn); fl += sizeof ecn;
        uint8_t cc[] = { 0x1c, 0, 0, 3, 'b', 'y', 'e' };
        memcpy(fr + fl, cc, sizeof cc); fl += sizeof cc;
        fr[fl++] = 0x40; fr[fl++] = 0x01;                  /* PING in a 2-byte varint */
        fl += crypto_frame(fr + fl, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        /* frames a client Initial must not carry, and truncated frames */
        const uint8_t badf[][8] = {
            { 0x08, 0, 0 },                        /* STREAM */
            { 0x1d, 0, 0 },                        /* CONNECTION_CLOSE of the application */
            { 0x04, 0, 0, 0 },                     /* RESET_STREAM */
            { 0x02, 5, 0, 3, 0, 0, 0 },            /* ACK: 3 ranges announced, 1 present */
            { 0x06, 0, 0x50, 0 },                  /* CRYPTO longer than the packet */
            { 0x1c, 0, 0, 0x40, 0x70 },            /* reason longer than the packet */
        };
        const size_t badn[] = { 3, 3, 4, 7, 4, 5 };
        for (size_t i = 0; i < sizeof badn / sizeof badn[0]; i++) {
            fl = crypto_frame(fr, 0, hello, 20);
            memcpy(fr + fl, badf[i], badn[i]);
            fl += badn[i];
            /* no padding after a truncated frame: put it last in a packet of >= 20 bytes */
            n = build(d, ver, NULL, 0, 0, 2, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        }

        /* frames ending exactly at the payload end */
        const uint8_t endf[][8] = {
            { 0x02, 5, 0, 0, 0 },                  /* ACK, no ranges */
            { 0x02, 5, 0, 1, 0, 1, 0 },            /* ACK, one range */
            { 0x03, 5, 0, 0, 0, 1, 2, 3 },         /* ACK_ECN */
            { 0x1c, 0, 0, 2, 'o', 'k' },           /* CONNECTION_CLOSE, reason to the end */
        };
        const size_t endn[] = { 5, 7, 8, 6 };
        for (size_t i = 0; i < sizeof endn / sizeof endn[0]; i++) {
            fl = crypto_frame(fr, 0, hello, hello_len);
            memcpy(fr + fl, endf[i], endn[i]);
            n = build(d, ver, NULL, 0, 0, 2, fr, fl + endn[i]);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_OK);
            /* and each one a byte short */
            fl = crypto_frame(fr, 0, hello, 20);
            memcpy(fr + fl, endf[i], endn[i] - 1);
            n = build(d, ver, NULL, 0, 0, 2, fr, fl + endn[i] - 1);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        }
        /* ACK whose range has a gap but no length */
        fl = crypto_frame(fr, 0, hello, 20);
        uint8_t gap[] = { 0x02, 5, 0, 1, 0, 1 };
        memcpy(fr + fl, gap, sizeof gap);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl + sizeof gap);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        /* the shortest packet: 4-byte packet number, no frames, the tag */
        min_frames = 0;
        n = build(d, ver, NULL, 0, 0, 4, fr, 0);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        n = build(d, ver, NULL, 0, 0, 3, fr, 0);           /* one byte less: no sample */
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_NOT_QUIC);
        min_frames = 20;
        /* SCID lengths 0 and 20 */
        for (size_t sl = 0; sl <= 20; sl += 20) {
            scid_len = sl;
            fl = crypto_frame(fr, 0, hello, hello_len);
            n = build(d, ver, NULL, 0, 0, 2, fr, fl);
            quic_hello_init(&st);
            CHECK_EQ(feed(&st, d, n), QUIC_OK);
        }
        scid_len = 3;
        /* a short-header byte in front: nothing after it is read */
        fl = crypto_frame(fr, 0, hello, hello_len);
        d[0] = 0x40;
        n = 1 + build(d + 1, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_NOT_QUIC);
        /* an unknown version after the first datagram, or after an Initial, is no verdict */
        fl = crypto_frame(fr, 0, hello, 50);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        uint8_t unk[] = { 0xc0, 0xff, 0x00, 0x00, 0x1d, 8, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 1, 0 };
        CHECK_EQ(feed(&st, unk, sizeof unk), QUIC_IGNORED);
        memcpy(d + n, unk, sizeof unk);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n + sizeof unk), QUIC_MORE);
        /* a later datagram for a DCID of the same length but other bytes is ignored */
        uint8_t same_len[sizeof DCID];
        memcpy(same_len, DCID, sizeof DCID);
        same_len[9] ^= 1;
        fl = crypto_frame(fr, 50, hello + 50, hello_len - 50);
        n = build(d, ver, same_len, sizeof same_len, 1, 2, fr, fl);
        quic_hello_init(&st);
        n2 = build(d2, ver, NULL, 0, 0, 2, fr, crypto_frame(fr, 0, hello, 50));
        CHECK_EQ(feed(&st, d2, n2), QUIC_MORE);
        CHECK_EQ(feed(&st, d, n), QUIC_IGNORED);
        /* after QUIC_OK nothing is read any more, not even data that would conflict */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        uint8_t conflict[sizeof hello];
        memcpy(conflict, hello, hello_len);
        conflict[60] ^= 1;
        fl = crypto_frame(fr, 0, conflict, hello_len);
        n = build(d, ver, NULL, 0, 1, 2, fr, fl);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);

        /* sizes: the most CRYPTO bytes kept and one beyond */
        static uint8_t zeros[QUIC_HELLO_MAX];
        fl = crypto_frame(fr, QUIC_HELLO_MAX - 10, zeros, 10);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        fl = crypto_frame(fr, QUIC_HELLO_MAX - 10, zeros, 11);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_TOO_BIG);
        size_t k = 0;
        fr[k++] = 0x06;
        k += put_varint(fr + k, (uint64_t)1 << 61, 8);       /* huge offset */
        k += put_varint(fr + k, 1, 1);
        fr[k++] = 0;
        n = build(d, ver, NULL, 0, 0, 2, fr, k);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_TOO_BIG);
        /* a handshake header announcing more than is kept */
        uint8_t hh[4] = { 1, 0, (QUIC_HELLO_MAX - 3) >> 8, (QUIC_HELLO_MAX - 3) & 0xff };
        fl = crypto_frame(fr, 0, hh, 4);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_TOO_BIG);
        hh[2] = (QUIC_HELLO_MAX - 4) >> 8; hh[3] = (QUIC_HELLO_MAX - 4) & 0xff;
        fl = crypto_frame(fr, 0, hh, 4);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        /* not a ClientHello */
        uint8_t sh[sizeof hello];
        memcpy(sh, hello, hello_len);
        sh[0] = 2;
        fl = crypto_frame(fr, 0, sh, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        /* a broken ClientHello inside a valid Initial */
        memcpy(sh, hello, hello_len);
        sh[4 + 2 + 32] = 33;                                 /* session id longer than 32 */
        fl = crypto_frame(fr, 0, sh, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        /* only padding: authenticated but no CRYPTO data */
        n = build(d, ver, NULL, 0, 0, 2, fr, 0);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
    }
    /* two states do not share anything */
    fl = crypto_frame(fr, 0, hello, 50);
    n = build(d, QUIC_V1, NULL, 0, 0, 2, fr, fl);
    quic_hello_init(&st);
    quic_hello_init(&st2);
    CHECK_EQ(feed(&st, d, n), QUIC_MORE);
    fl = crypto_frame(fr, 50, hello + 50, hello_len - 50);
    n = build(d, QUIC_V1, NULL, 0, 1, 2, fr, fl);
    CHECK_EQ(feed(&st2, d, n), QUIC_MORE);
    CHECK_EQ(feed(&st, d, n), QUIC_OK);
    CHECK_STR(quic_strerror(QUIC_TOO_BIG), "QUIC ClientHello too big");
    CHECK_STR(quic_strerror(99), "unknown status");
}

/* The Retry examples of RFC 9001 A.4 (version 1) and RFC 9369 A.4 (version 2). */
static void retries(void)
{
    /* proves: F-QUIC-RELAY */
    uint8_t d[64], scid[QUIC_CID_MAX];
    size_t n = unhex("ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba", d);
    CHECK_EQ(quic_retry_scid(d, n, scid), 8);
    CHECK(same_hex(scid, 8, "f067a5502a4262b5"));
    CHECK_EQ(quic_retry_scid(d, 7 + 8 + 16, scid), 8);     /* an empty token and the integrity tag */
    CHECK_EQ(quic_retry_scid(d, 7 + 8 + 15, scid), 0);     /* no room for the tag */
    d[0] = 0xc0;                                           /* type Initial */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    d[0] = 0xbf;                                           /* fixed bit clear */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    d[0] = 0x7f;                                           /* short header */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    n = unhex("cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6", d);
    memset(scid, 0, sizeof scid);
    CHECK_EQ(quic_retry_scid(d, n, scid), 8);              /* version 2: type 0 is the Retry */
    CHECK(same_hex(scid, 8, "f067a5502a4262b5"));
    d[0] = 0xff;                                           /* type 3 is not a Retry in version 2 */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    d[0] = 0xcf;
    d[6] = 0;                                              /* no Source Connection ID */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    d[6] = 21;                                             /* longer than any */
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    d[1] = 0;                                              /* another version */
    d[6] = 8;
    CHECK_EQ(quic_retry_scid(d, n, scid), 0);
    /* connection IDs of 20 bytes, the largest; 21 refused also with bytes enough for one */
    static const uint8_t v1[5] = { 0xf0, 0, 0, 0, 1 };
    uint8_t b[128];
    memset(b, 0xab, sizeof b);
    memcpy(b, v1, 5);
    b[5] = 20;                                             /* DCID 20 bytes, SCID 20 bytes, the tag */
    b[26] = 20;
    memset(scid, 0, sizeof scid);
    CHECK(quic_retry_scid(b, 7 + 20 + 20 + 16, scid) == 20 && scid[0] == 0xab && scid[19] == 0xab);
    b[5] = 21;                                             /* DCID 21 bytes, SCID 8 */
    b[27] = 8;
    CHECK_EQ(quic_retry_scid(b, 7 + 21 + 8 + 16, scid), 0);
    b[5] = 8;                                              /* DCID 8, SCID 21 */
    b[14] = 21;
    CHECK_EQ(quic_retry_scid(b, 7 + 8 + 21 + 16, scid), 0);
}

/* an empty CRYPTO frame at the end of what is kept (offset QUIC_HELLO_MAX): nothing to keep */
static void crypto_edges(void)
{
    /* proves: F-QUIC-REASSEMBLY */
    uint8_t fr[1024], d[4096];
    size_t fl = crypto_frame(fr, QUIC_HELLO_MAX, hello, 0);
    fl += crypto_frame(fr + fl, 0, hello, hello_len);
    size_t n = build(d, QUIC_V1, NULL, 0, 0, 1, fr, fl);
    quic_hello_init(&st);
    CHECK_EQ(feed(&st, d, n), QUIC_OK);
}

/* a packet of the type in b0 (long header, version ver) with body bytes behind it, not protected */
static size_t header(uint8_t *o, uint8_t b0, uint32_t ver, const uint8_t *dcid, size_t dlen, size_t body)
{
    size_t k = 0;
    o[k++] = b0;
    for (int i = 3; i >= 0; i--)
        o[k++] = (uint8_t)(ver >> (8 * i));
    o[k++] = (uint8_t)dlen;
    memcpy(o + k, dcid, dlen);
    k += dlen;
    o[k++] = 0;                                            /* no SCID */
    k += put_varint(o + k, body, 2);
    memset(o + k, 0x5a, body);
    return k + body;
}

/* The client's datagrams after the hello was read: whether they could give the server another one (what follows it is
 * for the second hello, here one of its own per datagram). d has the room of the datagram alone, so that a read behind
 * it is seen (ASan). */
static quic_hello_state st3;
static bool again(const uint8_t *d, size_t n)
{
    uint8_t *x = malloc(n ? n : 1);
    CHECK(x != NULL);
    memcpy(x, d, n);
    quic_hello_init(&st3);
    int rc = quic_hello_again(&st2, NULL, x, n, scratch, &h);
    if (rc == QUIC_MORE)
        rc = quic_hello_again(&st2, &st3, x, n, scratch, &h);
    bool ok = rc >= 0;
    free(x);
    return ok;
}

static void after_the_hello(void)
{
    /* proves: F-QUIC-RELAY */
    uint8_t fr[4096], d[8192], other[512];
    size_t fl, n, name = 0;
    get_hello();
    while (memcmp(hello + name, "example.com", 11))
        name++;
    memcpy(other, hello, hello_len);
    memcpy(other + name, "badsite.com", 11);
    for (int v = 0; v < 2; v++) {
        uint32_t ver = v ? QUIC_V2 : QUIC_V1, ver2 = v ? QUIC_V1 : QUIC_V2;
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        memset(&st2, 0xa5, sizeof st2);                    /* whatever it held before */
        quic_hello_whole(&st2, st.version, st.dcid, st.dcid_len, st.buf, st.need);
        CHECK(again(d, n));                                /* sent again */
        n = build(d, ver, NULL, 0, 70, 2, fr, fl);
        CHECK(again(d, n));                                /* as a new packet, whatever its number */
        /* cut in other places, the last piece a short one; one byte changed anywhere */
        for (size_t at = 0; at < hello_len; at += 13) {
            size_t len = hello_len - at < 40 ? hello_len - at : 40;
            fl = crypto_frame(fr, at, hello + at, len);
            n = build(d, ver, NULL, 0, 3, 2, fr, fl);
            CHECK(again(d, n));
            for (size_t i = 0; i < len; i++) {
                fr[7 + i] ^= 1;
                n = build(d, ver, NULL, 0, 3, 2, fr, fl);
                CHECK(!again(d, n));
                fr[7 + i] ^= 1;
            }
        }
        /* another hello; the one read stays for the next datagram */
        fl = crypto_frame(fr, 0, other, hello_len);
        n = build(d, ver, NULL, 0, 1, 2, fr, fl);
        CHECK(!again(d, n));
        CHECK(memcmp(st2.buf, hello, hello_len) == 0);
        /* the hello decided on in the other version, or coalesced behind it: not of this connection */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver2, NULL, 0, 1, 2, fr, fl);
        CHECK(!again(d, n));
        n = build(d, ver, NULL, 0, 1, 2, fr, fl);
        CHECK(!again(d, n + build(d + n, ver2, NULL, 0, 2, 2, fr, fl)));
        /* two of the connection; the second one with another hello */
        CHECK(again(d, n + build(d + n, ver, NULL, 0, 2, 2, fr, fl)));
        fl = crypto_frame(fr, 0, other, hello_len);
        CHECK(!again(d, n + build(d + n, ver, NULL, 0, 2, 2, fr, fl)));
        /* what follows the hello is the second one of a HelloRetryRequest: collected, also from one frame with the
         * hello's last bytes; refused beyond what is kept */
        fl = crypto_frame(fr, hello_len - 5, hello + hello_len - 5, 5);
        memcpy(fr + fl, other, 50);
        fr[5] = 0x40, fr[6] = 55;
        n = build(d, ver, NULL, 0, 4, 2, fr, fl + 50);
        CHECK(again(d, n));
        fr[7 + 4] ^= 1;                                    /* the hello's last byte */
        n = build(d, ver, NULL, 0, 4, 2, fr, fl + 50);
        CHECK(!again(d, n));
        fl = crypto_frame(fr, hello_len, other, 50);
        n = build(d, ver, NULL, 0, 5, 2, fr, fl);
        CHECK(again(d, n));
        CHECK(st3.result == QUIC_MORE && !memcmp(st3.buf, other, 50) && st3.need == hello_len);
        CHECK_EQ(quic_hello_again(&st2, NULL, d, n, scratch, &h), QUIC_MORE);
        fl = crypto_frame(fr, hello_len + QUIC_HELLO_MAX, other, 1);
        n = build(d, ver, NULL, 0, 5, 2, fr, fl);
        CHECK(!again(d, n));
        fl = crypto_frame(fr, hello_len + QUIC_HELLO_MAX - 1, other, 1);
        n = build(d, ver, NULL, 0, 5, 2, fr, fl);
        CHECK(again(d, n));
        /* whole: read, then compared; nothing follows it */
        fl = crypto_frame(fr, hello_len, other, hello_len);
        n = build(d, ver, NULL, 0, 5, 2, fr, fl);
        quic_hello_init(&st3);
        CHECK(quic_hello_again(&st2, &st3, d, n, scratch, &h) == QUIC_OK && !strcmp(h.sni, "badsite.com"));
        CHECK_EQ(quic_hello_again(&st2, &st3, d, n, scratch, &h), QUIC_IGNORED);
        n = build(d, ver, NULL, 0, 5, 2, fr, crypto_frame(fr, hello_len, hello, hello_len));
        CHECK_EQ(quic_hello_again(&st2, &st3, d, n, scratch, &h), QUIC_MALFORMED);
        n = build(d, ver, NULL, 0, 5, 2, fr, crypto_frame(fr, 2 * hello_len, hello, 1));
        CHECK_EQ(quic_hello_again(&st2, &st3, d, n, scratch, &h), QUIC_MALFORMED);
        fl = crypto_frame(fr, hello_len, other, hello_len);
        n = build(d, ver, NULL, 0, 5, 2, fr, fl);
        st3.result = QUIC_MALFORMED;                       /* refused by the caller: from then on */
        CHECK_EQ(quic_hello_again(&st2, &st3, d, n, scratch, &h), QUIC_MALFORMED);
        /* an acknowledgement alone; a frame an Initial may not carry */
        fr[0] = 2, fr[1] = 0, fr[2] = 0, fr[3] = 0, fr[4] = 0;
        n = build(d, ver, NULL, 0, 6, 2, fr, 5);
        CHECK(again(d, n));
        fr[0] = 0x1e;
        n = build(d, ver, NULL, 0, 6, 2, fr, 5);
        CHECK(!again(d, n));
        /* an Initial that nothing opens, also behind one that opens; one of another connection ID */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        d[n - 1] ^= 1;
        CHECK(!again(d, n));
        d[n - 1] ^= 1;
        memcpy(d + n, d, n);
        CHECK(again(d, 2 * n));
        d[2 * n - 1] ^= 1;
        CHECK(!again(d, 2 * n));
        n = build(d, ver, (const uint8_t *)"another1", 8, 0, 2, fr, fl);
        CHECK(!again(d, n));
        /* no Initial: Handshake and 0-RTT packets, a short header; then an Initial behind them */
        n = header(d, v ? 0xf0 : 0xe0, ver, DCID, sizeof DCID, 50);
        CHECK(again(d, n));
        n += header(d + n, v ? 0xe0 : 0xd0, ver, DCID, sizeof DCID, 30);
        CHECK(again(d, n));
        size_t n2 = build(d + n, ver, NULL, 0, 0, 2, fr, fl);
        CHECK(again(d, n + n2));
        d[n + n2 - 1] ^= 1;
        CHECK(!again(d, n + n2));
        CHECK(!again(d, n + header(d + n, 0xe0, 0xff00001d, DCID, sizeof DCID, 30)));
        d[n] = 0x40;
        CHECK(again(d, n + 30));
        /* the hello behind a packet of another connection ID, of the same length: refused by the reader of the first */
        n = header(d, v ? 0xf0 : 0xe0, ver, (const uint8_t *)"another-10", 10, 50);
        n += build(d + n, ver, NULL, 0, 0, 2, fr, fl);
        memset(d + n, 0, 1200);
        n += 1200;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MALFORMED);
        /* a header cut behind the version, or a Length beyond the datagram: refused, a server could read what there is */
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        for (size_t i = 0; i < n; i++) {
            CHECK_EQ(again(d, i), i < 5);
            CHECK_EQ(quic_has_initial(d, i), i >= 5);
        }
    }
}

/* an Initial in a datagram, by the headers alone */
static void has_initial(void)
{
    /* proves: F-QUIC-RELAY */
    uint8_t d[4096], fr[8] = { 1 };
    for (int v = 0; v < 2; v++) {
        uint32_t ver = v ? QUIC_V2 : QUIC_V1;
        size_t n = build(d, ver, NULL, 0, 0, 1, fr, 1);
        CHECK(quic_has_initial(d, n) && !quic_has_initial(d, 0) && !quic_has_initial(d, 4));
        memset(d + n, 0, 20);
        CHECK(quic_has_initial(d, n + 20));
        d[1] ^= 0x80;                                      /* another version */
        CHECK(!quic_has_initial(d, n));
        size_t h1 = header(d, v ? 0xf0 : 0xe0, ver, DCID, sizeof DCID, 50);     /* Handshake, 0-RTT */
        h1 += header(d + h1, v ? 0xe0 : 0xd0, ver, DCID, sizeof DCID, 30);
        CHECK(!quic_has_initial(d, h1));
        n = build(d + h1, ver, (const uint8_t *)"another1", 8, 0, 1, fr, 1);
        CHECK(quic_has_initial(d, h1 + n));
        h1 = header(d, v ? 0xc0 : 0xf0, ver, DCID, sizeof DCID, 50);            /* a Retry: nothing behind it */
        build(d + h1, ver, NULL, 0, 0, 1, fr, 1);
        CHECK(!quic_has_initial(d, h1 + n));
    }
}

/* an Initial under a connection ID that a server chose: of any length, read when the caller says so */
static void short_id(void)
{
    /* proves: F-QUIC-RELAY */
    uint8_t fr[512], d[4096];
    get_hello();
    size_t fl = crypto_frame(fr, 0, hello, hello_len);
    for (size_t len = 0; len <= 8; len++) {
        size_t n = build(d, QUIC_V1, DCID, len, 0, 2, fr, fl);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), len < 8 ? QUIC_NOT_QUIC : QUIC_OK);
        quic_hello_init(&st);
        st.any_dcid = true;
        CHECK(feed(&st, d, n) == QUIC_OK && st.dcid_len == len && !strcmp(h.sni, "example.com"));
        quic_hello_init(&st);                              /* not kept for the next flow */
        CHECK_EQ(feed(&st, d, n), len < 8 ? QUIC_NOT_QUIC : QUIC_OK);
    }
}

/* a connection ID of more than 20 bytes: a server has to discard the packet (RFC 9000 section 17.2), one that does not reads
 * on where titer cannot, so the datagram is refused */
static void long_id(void)
{
    /* proves: F-QUIC-RELAY */
    static const uint8_t id[21] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    uint8_t fr[512], d[4096], other[512];
    get_hello();
    memcpy(other, hello, hello_len);
    other[hello_len - 1] ^= 1;
    for (int v = 0; v < 2; v++) {
        uint32_t ver = v ? QUIC_V2 : QUIC_V1;
        uint8_t hs = v ? 0xf0 : 0xe0;
        size_t fl = crypto_frame(fr, 0, hello, hello_len), n = build(d, ver, NULL, 0, 0, 2, fr, fl), h1;
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_OK);
        quic_hello_whole(&st2, st.version, st.dcid, st.dcid_len, st.buf, st.need);
        /* the source connection ID, on the Initial itself */
        for (scid_len = 20; scid_len <= 21; scid_len++) {
            n = build(d, ver, NULL, 0, 1, 2, fr, fl);
            CHECK_EQ(again(d, n), scid_len == 20);
            CHECK(quic_has_initial(d, n));
            quic_hello_init(&st);                          /* a flow's first datagram: decided as plain UDP */
            CHECK_EQ(feed(&st, d, n), scid_len == 20 ? QUIC_OK : QUIC_NOT_QUIC);
        }
        scid_len = 3;
        /* the destination connection ID, on a packet before an Initial with another hello */
        for (size_t len = 20; len <= 21; len++) {
            h1 = header(d, hs, ver, id, len, 50);
            CHECK_EQ(again(d, h1), len == 20);
            CHECK_EQ(quic_has_initial(d, h1), len == 21);
            n = build(d + h1, ver, NULL, 0, 1, 2, fr, crypto_frame(fr, 0, other, hello_len));
            CHECK(!again(d, h1 + n));
            CHECK(quic_has_initial(d, h1 + n));
        }
        /* behind the Initial that is read first, and in a later datagram before the hello is whole */
        fl = crypto_frame(fr, 0, hello, hello_len);
        n = build(d, ver, NULL, 0, 0, 2, fr, fl);
        h1 = header(d + n, hs, ver, id, 21, 1200);
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n + h1), QUIC_MALFORMED);
        n = build(d, ver, NULL, 0, 0, 2, fr, crypto_frame(fr, 0, hello, 100));
        quic_hello_init(&st);
        CHECK_EQ(feed(&st, d, n), QUIC_MORE);
        h1 = header(d, hs, ver, id, 21, 1200);
        CHECK_EQ(feed(&st, d, h1), QUIC_MALFORMED);
        /* another version: its IDs may be longer */
        d[1] ^= 0x80;
        CHECK(!quic_has_initial(d, h1));
    }
}

int main(void)
{
    crypto_vectors();
    keys();
    rfc_packets();
    built_packets();
    retries();
    crypto_edges();
    after_the_hello();
    has_initial();
    short_id();
    long_id();
    return T_DONE();
}
