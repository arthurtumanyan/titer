/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature httpproxy not built: "listen ... proxy" and "proxy_users" are refused when read. */
#include "httpproxy.h"

int px_parse(const uint8_t *b, size_t n, size_t max, px_req *q) { (void)b; (void)n; (void)max; (void)q; return PX_BAD; }
size_t px_rewrite(const uint8_t *b, const px_req *q, const char *via, bool elite, uint8_t *out, size_t cap) { (void)b; (void)q; (void)via; (void)elite; (void)out; (void)cap; return 0; }
