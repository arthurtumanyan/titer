/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature headers not built: the rule words "header" and "response" are refused when read, so
 * no rule holds a policy; proxy.c leaves out the rewriting (FEAT_headers). */
#include <stdlib.h>

#include "headers.h"

bool hdr_policy_add(hdr_policy **p, bool response, const char *sub, const char *arg, char *err, size_t errlen)
{
    (void)p; (void)response; (void)sub; (void)arg; (void)err; (void)errlen;
    return false;
}
void hdr_policy_free(hdr_policy *p) { (void)p; }
void hdr_policy_describe(const hdr_policy *p, char *out, size_t outlen) { (void)p; (void)out; (void)outlen; }
int hdr_request(const uint8_t *b, size_t hl, const hdr_policy *p, const char *via, bool elite, uint8_t *out, size_t cap,
                size_t *outlen, hdr_body *body, bool *upgrade)
{
    (void)b; (void)hl; (void)p; (void)via; (void)elite; (void)out; (void)cap; (void)outlen; (void)body; (void)upgrade;
    return HDR_BAD;
}
int hdr_response(const uint8_t *b, size_t n, size_t max, const hdr_policy *p, bool upgrade, uint8_t *out,
                 size_t cap, size_t *used, size_t *outlen, uint8_t *kind)
{
    (void)b; (void)n; (void)max; (void)p; (void)upgrade; (void)out; (void)cap; (void)used; (void)outlen; (void)kind;
    return HDR_BAD;
}
ssize_t hdr_body_feed(hdr_body *s, const uint8_t *d, size_t n) { (void)s; (void)d; (void)n; return -1; }
