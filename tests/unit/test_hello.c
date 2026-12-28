/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * src/hello.c: what the first bytes of a connection are read as, for every prefix and at each kind of end.
 * proves: F-TLS-MORE, F-PROXY-TIMEOUTS
 */
#include <stdlib.h>

#include "hello.h"
#include "log.h"
#include "rules.h"
#include "t.h"

#define MAX 16704

/* a ClientHello of TLS 1.2 with the name a.example */
static const uint8_t HELLO[] = {
    0x16, 3, 1, 0, 65, 1, 0, 0, 61, 3, 3,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
    0, 0, 2, 0x13, 1, 1, 0, 0, 18, 0, 0, 0, 14, 0, 12, 0, 0, 9, 'a', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e' };

/* the bytes in a block of exactly their length, so that a read past the end is seen under ASan */
static enum hello_kind rd(const void *b, size_t n, bool done, bool eof, hello_info *h)
{
    uint8_t *p = malloc(n ? n : 1);
    memcpy(p, b, n);
    enum hello_kind k = hello_read_bytes(p, n, MAX, done, eof, h);
    free(p);
    return k;
}

#define S(t) (t), sizeof(t) - 1

int main(void)
{
    static hello_info h;
    log_set_level(LOG_ERROR);
    CHECK_EQ(rd(HELLO, sizeof HELLO, false, false, &h), HELLO_TLS);
    CHECK_EQ(h.proto, P_TLS);
    CHECK(h.th.sni_valid);
    CHECK_STR(h.th.sni, "a.example");
    for (size_t n = 1; n < sizeof HELLO; n++) {
        CHECK_EQ(rd(HELLO, n, false, false, &h), HELLO_MORE);
        CHECK_EQ(h.proto, 0);
        CHECK_EQ(rd(HELLO, n, true, false, &h), HELLO_REFUSED);         /* unfinished within hello_timeout */
        CHECK_STR(h.result, "bad-hello");
        CHECK_EQ(rd(HELLO, n, true, true, &h), HELLO_OTHER);            /* cut short by the client's end */
        CHECK_EQ(h.proto, P_TLS);
    }
    static const char REQ[] = "GET / HTTP/1.1\r\nHost: b.example\r\n\r\n";
    CHECK_EQ(rd(S(REQ), false, false, &h), HELLO_HTTP);
    CHECK_EQ(h.proto, P_HTTP);
    CHECK_STR(h.hr.host, "b.example");
    for (size_t n = 1; n < sizeof REQ - 1; n++) {
        CHECK_EQ(rd(REQ, n, false, false, &h), HELLO_MORE);
        CHECK_EQ(rd(REQ, n, true, false, &h), HELLO_REFUSED);
        CHECK_STR(h.result, "bad-hello");
        CHECK_EQ(rd(REQ, n, true, true, &h), HELLO_OTHER);
    }
    CHECK_EQ(rd(S("GET http://a.example/ HTTP/1.1\r\nHost: b.example\r\n\r\n"), false, false, &h), HELLO_REFUSED);
    CHECK_STR(h.result, "malformed-http");
    CHECK_EQ(h.proto, P_HTTP);
    CHECK_EQ(rd(S("\r\nGET / HTTP/1.1\r\nHost: b.example\r\n\r\n"), false, false, &h), HELLO_REFUSED);
    CHECK_STR(h.result, "malformed-http");
    static const uint8_t alert[] = { 0x15, 3, 1, 0, 2, 1, 0, 0x16, 3, 1 };
    CHECK_EQ(rd(alert, sizeof alert, false, false, &h), HELLO_REFUSED);
    CHECK_STR(h.result, "bad-hello");
    CHECK_EQ(rd(S("SSH-2.0-x\r\n"), false, false, &h), HELLO_OTHER);
    CHECK_EQ(h.proto, 0);
    CHECK_EQ(rd("", 0, false, false, &h), HELLO_MORE);
    CHECK_EQ(rd("", 0, true, false, &h), HELLO_OTHER);                  /* a protocol whose server speaks first */
    return T_DONE();
}
