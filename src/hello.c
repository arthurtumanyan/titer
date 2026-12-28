/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include "hello.h"
#include "log.h"
#include "rules.h"

static enum hello_kind refused(hello_info *h, const char *result)
{
    h->result = result;
    return HELLO_REFUSED;
}

enum hello_kind hello_read_bytes(const uint8_t *b, size_t len, size_t max, bool done, bool eof, hello_info *h)
{
    h->proto = 0;
    h->result = NULL;
    if (!len && !done)
        return HELLO_MORE;
    /* 0x15 and 0x14: an alert or change_cipher_spec record that some TLS stacks skip before
     * the ClientHello (refused by tls_hello_parse) */
    if (len && (b[0] == 0x16 || b[0] == 0x15 || b[0] == 0x14)) {
        int rc = tls_hello_parse(b, len, &h->th);
        if (rc == TLS_HELLO_MORE && !done)
            return HELLO_MORE;
        if (rc != TLS_HELLO_NOT_TLS || b[0] == 0x16)
            h->proto = P_TLS;
        if (rc == TLS_HELLO_OK)
            return HELLO_TLS;
        if (rc != TLS_HELLO_NOT_TLS && !(rc == TLS_HELLO_MORE && eof)) {
            /* a TLS handshake titer cannot read (too large, malformed, unfinished within
             * hello_timeout) may still be read by the server: deciding it without its name would
             * let a crafted hello pass rules on names, ALPN or JA4. One cut short by the client's
             * end of stream cannot be completed for the server either: it is passed on. */
            log_info("refusing a TLS ClientHello titer cannot read: %s", tls_hello_strerror(rc));
            return refused(h, "bad-hello");
        }
        log_debug("TLS hello not usable: %s", tls_hello_strerror(rc));
    } else if (len && b[0] >= 'A' && b[0] <= 'Z') {
        int rc = http_host_parse(b, len, max, &h->hr);
        if (rc == HTTP_HOST_MORE && !done)
            return HELLO_MORE;
        if (rc == HTTP_HOST_OK || rc == HTTP_HOST_MALFORMED) {
            h->proto = P_HTTP;
            /* a target naming one host and a Host naming another: the rules would see the
             * target, a backend routing by Host the other name */
            if (rc == HTTP_HOST_MALFORMED || h->hr.host_differs) {
                /* do not guess the host of an ambiguous request */
                log_info("refusing malformed HTTP request (possible request smuggling)");
                return refused(h, "malformed-http");
            }
            return HELLO_HTTP;
        }
        if (rc == HTTP_HOST_MORE && eof)
            return HELLO_OTHER;         /* An incomplete request followed by FIN cannot be completed at the server. */
        if (rc == HTTP_HOST_MORE || rc == HTTP_HOST_TOO_BIG) {
            h->proto = P_HTTP;
            log_info("refusing an HTTP request head titer cannot read: %s",
                     rc == HTTP_HOST_TOO_BIG ? "longer than hello_max" : "unfinished within hello_timeout");
            return refused(h, "bad-hello");
        }
    }
    int like = http_request_like(b, len);
    if (like == HTTP_LIKE_MAYBE && !done)
        return HELLO_MORE;
    if (like == HTTP_LIKE_YES || (like == HTTP_LIKE_MAYBE && !eof)) {
        h->proto = P_HTTP;
        log_info("refusing an unreadable HTTP request line");
        return refused(h, like == HTTP_LIKE_YES ? "malformed-http" : "bad-hello");
    }
    /* neither TLS nor HTTP, or nothing within hello_timeout (server-first protocols):
     * decide without a hostname */
    return HELLO_OTHER;
}
