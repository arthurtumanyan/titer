/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * How the records name a client (clientaddr.c): SipHash-2-4 against the reference vectors,
 * full addresses with and without the port, prefixes kept by truncate (IPv4, IPv6, IPv4-mapped,
 * prefixes not on a byte boundary), keyed hashes, and the key file: read, refused, or random.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include "t.h"
#include "clientaddr.h"

static struct sockaddr_storage v4(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in *a = (struct sockaddr_in *)&ss;
    a->sin_family = AF_INET;
    a->sin_port = htons(port);
    inet_pton(AF_INET, ip, &a->sin_addr);
    return ss;
}

static struct sockaddr_storage v6(const char *ip, uint16_t port)
{
    struct sockaddr_storage ss = { 0 };
    struct sockaddr_in6 *a = (struct sockaddr_in6 *)&ss;
    a->sin6_family = AF_INET6;
    a->sin6_port = htons(port);
    inet_pton(AF_INET6, ip, &a->sin6_addr);
    return ss;
}

static char out[CLIENTADDR_LEN];

static const char *text(struct sockaddr_storage ss, bool port)
{
    clientaddr_text(&ss, port, out, sizeof out);
    return out;
}

static void sip(void)
{
    /* the vectors of the reference implementation: key 00..0f, messages 00, 00 01, ... */
    uint8_t key[16], msg[64];
    for (int i = 0; i < 16; i++)
        key[i] = (uint8_t)i;
    for (int i = 0; i < 64; i++)
        msg[i] = (uint8_t)i;
    CHECK(siphash24(key, msg, 0) == 0x726fdb47dd0e0e31ULL);
    CHECK(siphash24(key, msg, 1) == 0x74f839c593dc67fdULL);
    CHECK(siphash24(key, msg, 7) == 0xab0200f58b01d137ULL);
    CHECK(siphash24(key, msg, 8) == 0x93f5f5799a932462ULL);
    CHECK(siphash24(key, msg, 15) == 0xa129ca6149be45e5ULL);
    CHECK(siphash24(key, msg, 16) == 0x3f2acc7f57c29bdbULL);
    CHECK(siphash24(key, msg, 63) == 0x958a324ceb064572ULL);
}

static void modes(void)
{
    /* proves: F-PRIV-CLIENT */
    clientaddr_set(CA_FULL, 24, 48, NULL);
    CHECK_STR(text(v4("192.0.2.77", 5555), true), "192.0.2.77:5555");
    CHECK_STR(text(v4("192.0.2.77", 5555), false), "192.0.2.77");
    CHECK_STR(text(v6("2001:db8:1:2::9", 443), true), "[2001:db8:1:2::9]:443");
    CHECK_STR(text(v6("2001:db8:1:2::9", 443), false), "2001:db8:1:2::9");
    struct sockaddr_storage none = { 0 };
    CHECK_STR(text(none, true), "-");

    clientaddr_set(CA_TRUNCATE, 24, 48, NULL);
    CHECK_STR(text(v4("192.0.2.77", 5555), true), "192.0.2.0/24");       /* no port */
    CHECK_STR(text(v4("192.0.2.77", 5555), false), "192.0.2.0/24");
    CHECK_STR(text(v6("2001:db8:1:2::9", 443), true), "2001:db8:1::/48");
    CHECK_STR(text(v6("::ffff:192.0.2.77", 1), true), "192.0.2.0/24");   /* mapped: an IPv4 client */
    CHECK_STR(text(none, true), "-");
    clientaddr_set(CA_TRUNCATE, 20, 61, NULL);                           /* not on a byte boundary */
    CHECK_STR(text(v4("192.0.255.255", 1), true), "192.0.240.0/20");
    CHECK_STR(text(v6("2001:db8:ffff:ffff:ffff::1", 1), true), "2001:db8:ffff:fff8::/61");
    clientaddr_set(CA_TRUNCATE, 32, 128, NULL);
    CHECK_STR(text(v4("192.0.2.77", 5555), true), "192.0.2.77/32");
    CHECK_STR(text(v6("2001:db8::9", 1), true), "2001:db8::9/128");
    clientaddr_set(CA_TRUNCATE, 1, 1, NULL);
    CHECK_STR(text(v4("192.0.2.77", 1), true), "128.0.0.0/1");
    CHECK_STR(text(v6("2001:db8::9", 1), true), "::/1");

    uint8_t key[16];
    for (int i = 0; i < 16; i++)
        key[i] = (uint8_t)i;
    clientaddr_set(CA_HASH, 24, 48, key);
    uint8_t m4[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 77 }, a6[16];
    inet_pton(AF_INET6, "2001:db8:1:2::9", a6);
    char want[32];
    snprintf(want, sizeof want, "h:%016llx", (unsigned long long)siphash24(key, m4, 16));
    CHECK_STR(text(v4("192.0.2.77", 5555), true), want);                 /* the 16-byte form, no port */
    CHECK_STR(text(v4("192.0.2.77", 6), false), want);
    CHECK_STR(text(v6("::ffff:192.0.2.77", 1), true), want);
    snprintf(want, sizeof want, "h:%016llx", (unsigned long long)siphash24(key, a6, 16));
    CHECK_STR(text(v6("2001:db8:1:2::9", 443), true), want);
    CHECK_EQ(strlen(want), 18);
    char before[CLIENTADDR_LEN];
    snprintf(before, sizeof before, "%s", text(v4("192.0.2.77", 1), true));
    CHECK(strcmp(text(v4("192.0.2.78", 1), true), before) != 0);        /* another client, another name */
    key[15] ^= 1;                                                        /* another key, another name */
    clientaddr_set(CA_HASH, 24, 48, key);
    CHECK(strcmp(text(v4("192.0.2.77", 1), true), before) != 0);
    clientaddr_set(CA_FULL, 24, 48, NULL);
}

static char dir[] = "/tmp/titer-ca-XXXXXX", path[64];

static bool init_mode(const char *content, mode_t mode, char *err, size_t errlen)
{
    config c = { .client_address = CA_HASH, .client_v4_bits = 24, .client_v6_bits = 48 };
    snprintf(c.client_key, sizeof c.client_key, "%s", path);
    if (content) {
        FILE *f = fopen(path, "w");
        fputs(content, f);
        fclose(f);
        chmod(path, mode);
    } else {
        unlink(path);
    }
    return clientaddr_init(&c, err, errlen);
}

static bool init_with(const char *content, char *err, size_t errlen) { return init_mode(content, 0600, err, errlen); }

static void keyfile(void)
{
    /* proves: F-PRIV-CLIENT */
    char err[300] = "", want[32];
    uint8_t key[16], m4[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 1, 0, 2 };
    for (int i = 0; i < 16; i++)
        key[i] = (uint8_t)(0xa0 + i);
    snprintf(want, sizeof want, "h:%016llx", (unsigned long long)siphash24(key, m4, 16));
    CHECK(mkdtemp(dir) != NULL);
    snprintf(path, sizeof path, "%s/key", dir);
    CHECK(init_with("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\n", err, sizeof err));
    CHECK_STR(text(v4("10.1.0.2", 4000), true), want);
    CHECK(init_with("  A0A1A2A3A4A5A6A7A8A9AAABACADAEAF", err, sizeof err));       /* upper case, spaces */
    CHECK_STR(text(v4("10.1.0.2", 4000), true), want);
    CHECK(!init_with("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf00\n", err, sizeof err));      /* 17 bytes */
    CHECK(strstr(err, "client_address hash: ") && strstr(err, "/key: expected 32 hex digits (16 random bytes)"));
    CHECK(!init_with("a0a1a2a3a4a5a6a7a8a9aaabacadae\n", err, sizeof err));          /* 15 bytes */
    CHECK(strstr(err, "expected 32 hex digits"));
    CHECK(!init_with("a0a1a2a3a4a5a6a7a8a9aaabacadaeag\n", err, sizeof err));
    CHECK(strstr(err, "expected 32 hex digits"));
    CHECK(!init_with("a0a1a2a3a4a5a6a7 a8a9aaabacadaeaf\n", err, sizeof err));
    CHECK(strstr(err, "expected 32 hex digits"));
    CHECK(!init_with("", err, sizeof err));
    CHECK(strstr(err, "expected 32 hex digits"));
    CHECK(!init_with(NULL, err, sizeof err));
    CHECK(strstr(err, "client_address hash: ") && strstr(err, "/key: No such file or directory"));
    /* the key is a secret: refused when its group or others may read or write it, the reason named (not the key) */
    static const mode_t open_modes[] = { 0644, 0640, 0604, 0620 };
    for (size_t i = 0; i < sizeof open_modes / sizeof open_modes[0]; i++) {
        err[0] = '\0';
        CHECK(!init_mode("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\n", open_modes[i], err, sizeof err));
        CHECK(strstr(err, "client_address hash: key file ") && strstr(err, "/key: readable or writable by others"));
        CHECK(!strstr(err, "a0a1a2a3"));
    }
    CHECK(init_mode("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\n", 0400, err, sizeof err));     /* owner only: taken */
    CHECK_STR(text(v4("10.1.0.2", 4000), true), want);
    char link[80];
    snprintf(link, sizeof link, "%s/link", dir);
    CHECK(symlink(path, link) == 0);                                    /* a link is not followed */
    config lc = { .client_address = CA_HASH, .client_v4_bits = 24, .client_v6_bits = 48 };
    snprintf(lc.client_key, sizeof lc.client_key, "%s", link);
    CHECK(!clientaddr_init(&lc, err, sizeof err));
    CHECK(strstr(err, "client_address hash: key file ") && strstr(err, "/link: "));
    unlink(link);

    config c = { .client_address = CA_HASH, .client_v4_bits = 24, .client_v6_bits = 48 };   /* no file: random */
    char a[CLIENTADDR_LEN], b[CLIENTADDR_LEN];
    CHECK(clientaddr_init(&c, err, sizeof err));
    snprintf(a, sizeof a, "%s", text(v4("10.1.0.2", 1), true));
    CHECK_STR(text(v4("10.1.0.2", 2), true), a);                                    /* the same within a run */
    CHECK(clientaddr_init(&c, err, sizeof err));
    snprintf(b, sizeof b, "%s", text(v4("10.1.0.2", 1), true));
    CHECK(strncmp(a, "h:", 2) == 0 && strlen(a) == 18 && strcmp(a, b) != 0 && strcmp(a, want) != 0);
    c.client_address = CA_TRUNCATE;
    c.client_v4_bits = 16;
    CHECK(clientaddr_init(&c, err, sizeof err));
    CHECK_STR(text(v4("10.1.0.2", 1), true), "10.1.0.0/16");
    unlink(path);
    rmdir(dir);
}

int main(void)
{
    sip();
    modes();
    keyfile();
    return T_DONE();
}
