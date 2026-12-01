/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>

#include "classify.h"
#include "util.h"

int classify_answer(const uint8_t *b, size_t n, bool eof, struct sockaddr_storage *addr, bool *has)
{
    const uint8_t *p = b, *end = b + n;
    *has = false;
    if (n >= 5 && !memcmp(b, "HTTP/", 5)) {
        const uint8_t *body = NULL;
        for (const uint8_t *q = b; q + 3 < end; q++)
            if (q[0] == '\r' && q[1] == '\n' && q[2] == '\r' && q[3] == '\n') {
                body = q + 4;
                break;
            }
        if (!body)
            return eof ? -1 : 0;                /* a head that never ended: no answer */
        p = body;
    }
    if (p == end)
        return eof ? -1 : 0;                    /* nothing (after the head) */
    const uint8_t *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl && !eof)
        return 0;
    const uint8_t *le = nl ? nl : end;
    if (le > p && le[-1] == '\r')
        le--;
    const uint8_t *t = memchr(p, '\t', (size_t)(le - p));
    if (t) {
        const uint8_t *f = t + 1, *fe = memchr(f, '\t', (size_t)(le - f));
        if (!fe)
            fe = le;
        char ip[INET6_ADDRSTRLEN];
        socklen_t sl;
        if ((size_t)(fe - f) < sizeof ip) {
            memcpy(ip, f, (size_t)(fe - f));
            ip[fe - f] = '\0';
            if (parse_ip(ip, addr, &sl) && strcmp(ip, "0.0.0.0") && strcmp(ip, "::"))
                *has = true;
        }
    }
    return 1;
}
