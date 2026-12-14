/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature netsrc not built: redis:// and riak:// sources are refused when read; everything
 * else is a file. */
#include <stdio.h>
#include <string.h>
#include "feature.h"
#include "fetch.h"

bool src_url_parse(const char *s, src_url *u, char *err, size_t errlen)
{
    memset(u, 0, sizeof *u);
    /* redis://, riak:// and their TLS forms ending in s:// */
    size_t l = !strncmp(s, "redis", 5) ? 5 : !strncmp(s, "riak", 4) ? 4 : 0;
    if (l && (!strncmp(s + l, "://", 3) || !strncmp(s + l, "s://", 4))) {
        snprintf(err, errlen, "%s", FEAT_MISSING("netsrc"));
        return false;
    }
    u->kind = SRC_FILE;
    return true;
}
bool http_url_parse(const char *s, src_url *u, char *err, size_t errlen)
{
    (void)s;
    memset(u, 0, sizeof *u);
    snprintf(err, errlen, "%s", FEAT_MISSING("netsrc"));
    return false;
}
bool src_url_pwfile(const char *url, char *out) { (void)url; (void)out; return false; }    /* redis:// is refused */
void fetch_resolver_plan(const config *c, bool from_disk) { (void)c; (void)from_disk; }
void fetch_resolver_files(const char *resolv, const char *hosts) { (void)resolv; (void)hosts; }
int src_url_pwkey(const char *url, char *out, unsigned *flags) { (void)url; out[0] = '\0'; *flags = 0; return 0; }
bool fetch_pwfiles_load(const char (*paths)[CFG_PATH_MAX], uint32_t n, uid_t owner, char *err, size_t errlen)
{
    (void)paths; (void)owner;
    if (n)
        snprintf(err, errlen, "%s", FEAT_MISSING("netsrc"));
    return n == 0;
}
size_t resp_auth(char *out, size_t cap, const src_url *u) { (void)out; (void)cap; (void)u; return 0; }
size_t riak_auth(char *out, size_t cap, const src_url *u) { (void)u; if (cap) out[0] = '\0'; return 0; }
void src_url_name(const src_url *u, char *out, size_t cap) { snprintf(out, cap, "%s", u->key); }
size_t resp_command(char *out, size_t cap, int argc, const char *const *argv)
{
    (void)out; (void)cap; (void)argc; (void)argv;
    return 0;
}
long resp_pubsub_next(const uint8_t *b, size_t n, size_t max, int *kind)
{
    (void)b; (void)n; (void)max;
    *kind = PSK_OTHER;
    return RESP_BAD;
}
int fetch_dial(const src_url *u, uint64_t timeout_ms, uint64_t deadline, char *err, size_t errlen)
{
    (void)u; (void)timeout_ms; (void)deadline;
    snprintf(err, errlen, "%s", FEAT_MISSING("netsrc"));
    return -1;
}
void fetch_cancel_fd(int fd) { (void)fd; }
char *fetch_text(const src_url *u, int want_set, char etag[128], bool *unchanged, uint64_t timeout_ms,
                 char *err, size_t errlen)
{
    (void)u; (void)want_set; (void)etag; (void)timeout_ms;
    *unchanged = false;
    snprintf(err, errlen, "%s", FEAT_MISSING("netsrc"));
    return NULL;
}
long resp_reply_len(const uint8_t *b, size_t n, size_t max_bulk)
{
    (void)b; (void)n; (void)max_bulk;
    return RESP_BAD;
}
bool resp_parse(const uint8_t *b, size_t n, resp_val *v)
{
    (void)b; (void)n;
    memset(v, 0, sizeof *v);
    return false;
}
void resp_error_text(const resp_val *v, char *out, size_t cap)
{
    (void)v;
    snprintf(out, cap, "%s", FEAT_MISSING("netsrc"));
}
int http_resp_head(const uint8_t *b, size_t n, http_resp *r)
{
    (void)b; (void)n;
    memset(r, 0, sizeof *r);
    return -1;
}
