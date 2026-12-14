/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * NIST FIPS 180-4 example vectors plus a split-update consistency check.
 */
#include <stdlib.h>
#include "t.h"
#include "vendor/sha256.h"

static void hex(const uint8_t *d, char *out)
{
    for (int i = 0; i < SHA256_DIGEST_LEN; i++)
        sprintf(out + 2 * i, "%02x", d[i]);
}

static const char *H(const char *s)
{
    static char out[65];
    uint8_t d[32];
    sha256(s, strlen(s), d);
    hex(d, out);
    return out;
}

int main(void)
{
    /* proves: F-SHA256 */
    CHECK_STR(H(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    CHECK_STR(H("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    CHECK_STR(H("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
              "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    /* one million 'a' fed in odd-sized pieces */
    sha256_ctx c;
    uint8_t d[32];
    char out[65], chunk[997];
    memset(chunk, 'a', sizeof chunk);
    sha256_init(&c);
    size_t left = 1000000;
    while (left) {
        size_t n = left < sizeof chunk ? left : sizeof chunk;
        sha256_update(&c, chunk, n);
        left -= n;
    }
    sha256_final(&c, d);
    hex(d, out);
    CHECK_STR(out, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    /* every length around the block boundaries, whole and split into 1/3/63/64/65-byte updates,
     * against Python hashlib (tests/golden/sha256.txt) */
    FILE *f = fopen("tests/golden/sha256.txt", "r");
    CHECK(f != NULL);
    char line[200], want[65];
    static uint8_t msg[5000];
    int vectors = 0;
    while (f && fgets(line, sizeof line, f)) {
        size_t n;
        if (line[0] == '#' || sscanf(line, "%zu %64s", &n, want) != 2)
            continue;
        for (size_t i = 0; i < n; i++)
            msg[i] = (uint8_t)((i * 7 + 3) & 255);
        sha256(msg, n, d);
        hex(d, out);
        CHECK_STR(out, want);
        static const size_t steps[] = { 1, 3, 63, 64, 65 };
        for (size_t s = 0; s < sizeof steps / sizeof steps[0]; s++) {
            sha256_init(&c);
            for (size_t p = 0; p < n; p += steps[s])
                sha256_update(&c, msg + p, n - p < steps[s] ? n - p : steps[s]);
            sha256_final(&c, d);
            hex(d, out);
            CHECK_STR(out, want);
        }
        vectors++;
    }
    if (f) fclose(f);
    CHECK_EQ(vectors, 207);
    /* no bytes from no buffer (an empty salt): nothing hashed, nothing read; under UBSan a memcpy from NULL
     * would stop here */
    sha256_init(&c);
    sha256_update(&c, "ab", 2);
    sha256_update(&c, NULL, 0);
    sha256_update(&c, "c", 1);
    sha256_final(&c, d);
    hex(d, out);
    CHECK_STR(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    sha256(NULL, 0, d);
    hex(d, out);
    CHECK_STR(out, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    return T_DONE();
}
