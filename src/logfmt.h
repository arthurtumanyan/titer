/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The fields of titer's connection records and the formats that choose them (titer.conf(5)
 * access_log_format, events_format): which fields a record has, in which order, as a text line or a
 * JSON object. Values that identify people (the client address, the proxy login) are passed in as
 * the record's privacy settings made them (client_address, log_user); a field left out of a format
 * is never written.
 */
#ifndef TITER_LOGFMT_H
#define TITER_LOGFMT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    LF_TIME, LF_CONN, LF_LISTENER, LF_CLIENT, LF_CLIENT_IP, LF_CLIENT_PORT, LF_DST, LF_HOST, LF_PROTO, LF_RULE,
    LF_RESULT, LF_UP, LF_DOWN, LF_MS, LF_USER, LF_ALPN, LF_JA4, LF_TLS, LF_ECH, LF_SOCKS, LF_N
};

typedef struct {
    uint8_t f[LF_N];            /* LF_* in order */
    uint8_t n;
} logfmt;

int logfmt_lookup(const char *name);           /* LF_*, -1 for none */
/* the access log's default: the line titer always wrote, the login after the duration */
void logfmt_access_default(logfmt *f);
/* deny events: every field */
void logfmt_all(logfmt *f);
/* the words of a format directive; false with a reason (an unknown or repeated field, none). The single word
 * "squid" (access_log_format only: squid_ok) names Squid's native line. */
bool logfmt_parse(char *const *words, size_t n, logfmt *out, char *err, size_t errlen);
/* the format as titer.conf writes it ("time listener ...") */
size_t logfmt_text(const logfmt *f, char *out, size_t cap);

typedef struct {
    const char *time, *listener, *client, *client_ip, *dst, *host, *proto, *result;
    const char *user, *alpn, *ja4, *tls;   /* NULL or "": none */
    const char *socks;                     /* the SOCKS version ("4", "4a", "5"); NULL: none */
    int      ech;                          /* -1: not TLS, 0, 1 */
    unsigned client_port;                  /* 0: none */
    unsigned rule;
    uint64_t conn, up, down, ms;
} logrec;

/* The record as a text line (with a newline) or a JSON object (with a newline when nl). Its length, 0
 * when it does not fit in cap. */
size_t logfmt_render(const logfmt *f, const logrec *r, bool json, bool nl, char *out, size_t cap);

#endif
