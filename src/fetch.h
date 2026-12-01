/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Rules and host lists from the network: Redis (RESP2, a string key with GET or a set with
 * SMEMBERS, optional AUTH and SELECT) and Riak (one HTTP GET of an object, with its ETag so
 * that an unchanged object costs a 304). Blocking sockets with time limits; used by
 * sources.c only, never on the data path.
 *
 * The parsers are pure functions over byte buffers, for tests and fuzzing.
 */
#ifndef TITER_FETCH_H
#define TITER_FETCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "config.h"

enum src_kind { SRC_FILE, SRC_REDIS, SRC_RIAK, SRC_HTTP };

typedef struct {
    uint8_t  kind;                  /* enum src_kind */
    char     host[256];             /* IP address or host name (resolved when fetching) */
    uint16_t port;
    char     user[64], pass[128];   /* Redis AUTH; empty = none */
    uint32_t db;                    /* Redis SELECT */
    char     key[512];              /* Redis key; Riak: the object's path, from "/types/" or "/buckets/" */
    size_t   limit;                 /* with FETCH_LOGINS: the largest text (0: FETCH_LOGINS_MAX) */
} src_url;

/* "redis://[[USER]:PASSWORD@]HOST[:PORT][/DB]/KEY" (port 6379), or
 * "riak://HOST[:PORT]/BUCKET/KEY", "riak://HOST[:PORT]/types/TYPE/buckets/BUCKET/keys/KEY" (port 8098).
 * Anything not starting with redis:// or riak:// is a file path (kind SRC_FILE). Returns false
 * with a message only for a malformed URL. HOST: an IPv4 address, [IPv6] or a name. */
bool src_url_parse(const char *s, src_url *u, char *err, size_t errlen);

/* "http://HOST[:PORT]/PATH" (port 80; kind SRC_HTTP, key = "/PATH"), for webhooks. PATH:
 * letters, digits and / . _ - ~ ? = & % + : , only. False with a message when malformed. */
bool http_url_parse(const char *s, src_url *u, char *err, size_t errlen);

/* A whole fetch_text (connecting, the request, the whole answer) ends within this many times
 * timeout_ms, also when the server sends a byte now and then (each read within timeout_ms). */
#define FETCH_DEADLINE_STEPS 10u

/* Send all of b, waiting at most timeout_ms for each progress and, when deadline is not 0, not
 * past deadline (CLOCK_MONOTONIC, ms). */
bool send_all(int fd, const char *b, size_t n, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen);

/* ---- RESP (Redis protocol version 2) ---- */
/* A command as an array of bulk strings. Returns its length, 0 if cap is too small. */
size_t resp_command(char *out, size_t cap, int argc, const char *const *argv);

enum { RESP_MORE = 0, RESP_BAD = -1 };
typedef enum { RT_SIMPLE, RT_ERROR, RT_INT, RT_BULK, RT_NIL, RT_ARRAY } resp_type;

/* The length of the complete reply at the start of b[0..n): > 0, RESP_MORE if it is not all
 * there yet, RESP_BAD if malformed. Arrays may nest up to 4 levels; a bulk string or an array
 * may be at most max_bulk bytes / elements. */
long resp_reply_len(const uint8_t *b, size_t n, size_t max_bulk);

/* The same over a reply that arrives in pieces, without reading it again from the start: s starts
 * zeroed for each reply, and every call gives the same reply with what has arrived so far
 * (b may move, n only grows). It returns what resp_reply_len(b, n, max_bulk) would. */
typedef struct {
    size_t    off;                  /* the complete elements and array headers before it */
    int       depth;                /* the arrays open at off */
    long long left[4];              /* the elements each of them still needs */
} resp_scan;
long resp_scan_feed(resp_scan *s, const uint8_t *b, size_t n, size_t max_bulk);

/* For a complete reply: its type, and for simple/error/bulk strings the text (not NUL
 * terminated) and length, for integers the value, for arrays the element count. */
typedef struct {
    resp_type type;
    const uint8_t *str;
    size_t len;
    long long num;
} resp_val;
bool resp_parse(const uint8_t *b, size_t n, resp_val *v);

/* The text of an error reply for a message: at most 200 bytes of it, every byte outside
 * 0x20-0x7e as \xHH (the server's text goes into titer's log). Always NUL-terminated. */
void resp_error_text(const resp_val *v, char *out, size_t cap);

/* The members of an array reply of bulk strings, one per line, as a NUL-terminated text
 * (malloc). NULL if the reply is not such an array or a member contains a line break. */
char *resp_array_lines(const uint8_t *b, size_t n);

/* Pub/sub: the next reply at b[0..n) on a SUBSCRIBE connection. Returns its length (> 0)
 * and *kind, RESP_MORE, RESP_BAD (malformed or longer than max), or PUBSUB_ERROR for an
 * error reply (AUTH or SUBSCRIBE refused). */
enum { PUBSUB_ERROR = -2 };
enum { PSK_OTHER, PSK_SUBSCRIBED, PSK_MESSAGE };
long resp_pubsub_next(const uint8_t *b, size_t n, size_t max, int *kind);

/* ---- HTTP/1.1 responses (Riak) ---- */
typedef struct {
    int    status;
    size_t head_len;                /* bytes up to and including the blank line */
    long long content_length;       /* -1 if absent */
    bool   chunked;
    char   etag[128];               /* "" if absent */
    bool   close;                   /* the server ends the connection after it (RFC 9112 9.3: Connection:
                                       close, or HTTP/1.0 without keep-alive) */
} http_resp;
/* A complete response head at the start of b[0..n): 1, 0 if more is needed, -1 if malformed. */
int http_resp_head(const uint8_t *b, size_t n, http_resp *r);

/* ---- fetching ---- */
/* Connect to u's host and port (a name is resolved), within timeout_ms and, when deadline is not
 * 0, by deadline (CLOCK_MONOTONIC, ms). A connected non-blocking socket, or -1 with a message. */
int fetch_dial(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen);

/* A descriptor (an eventfd) that, once readable, ends every wait of a fetch in the calling thread at
 * once ("titer is stopping"); -1: none. Per thread: the sources thread's stop does not cut what other
 * threads still send (events, accounting). */
void fetch_cancel_fd(int fd);

/* The URL without credentials, for logs and messages: "redis://host:port/db/key". */
void src_url_name(const src_url *u, char *out, size_t cap);

/* Fetch a source's text (malloc, NUL-terminated). Redis: GET for rules (FETCH_STRING),
 * SMEMBERS for lists (FETCH_SET, a member per line), HGETALL for proxy_users and
 * proxy_user_features (FETCH_HASH, "field:value" per line in byte order of the fields; a field with
 * ':' or starting with '#' fails, as does a reply of an odd count; a missing key is an empty hash). Riak: GET with If-None-Match: etag; *unchanged is set on 304 (and the
 * result is NULL without an error); a new ETag is copied to etag. NULL with a message on any
 * failure. timeout_ms bounds connecting and each read and write, FETCH_DEADLINE_STEPS times
 * timeout_ms the whole fetch. */
enum { FETCH_STRING = 0, FETCH_SET = 1, FETCH_HASH = 2,
       FETCH_LOGINS = 4 };          /* or'ed in: a source of logins (proxy_users, proxy_user_features): a text
                                       of at most u->limit bytes (as the file's), every buffer that held it wiped */
#define FETCH_LOGINS_MAX (1u << 20)     /* the limit when u->limit is 0 */
char *fetch_text(const src_url *u, int what, char etag[128], bool *unchanged, uint64_t timeout_ms,
                 char *err, size_t errlen);

#endif
