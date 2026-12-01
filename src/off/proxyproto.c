/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature proxyproto not built: "proxy_protocol" is refused when read. */
#include "proxyproto.h"

int pp_parse(const uint8_t *data, size_t len, pp_info *out) { (void)data; (void)len; (void)out; return -1; }
size_t pp_build(int version, const struct sockaddr_storage *src, const struct sockaddr_storage *dst,
                uint8_t *out, size_t cap)
{
    (void)version; (void)src; (void)dst; (void)out; (void)cap;
    return 0;
}
