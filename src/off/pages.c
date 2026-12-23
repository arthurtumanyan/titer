/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature pages not built: pages_host is refused when read, so no request reaches these. */
#include <string.h>

#include "pages.h"

const char *const PAGES_NAME[PG_N] = {
    "index", "denied", "sign-in",
    "not-found", "method", "misdirected"
};

void pages_head(sbuf *out, const char *status, const char *type, size_t len, const char *etag, const char *extra)
{
    (void)etag, (void)extra, (void)type;
    sbuf_printf(out, "HTTP/1.1 %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", status, len);
}

bool pages_request_line(const uint8_t *req, size_t len, char *method, size_t mcap, char path[PAGES_PATH_MAX + 1])
{
    (void)req, (void)len, (void)method, (void)mcap, (void)path;
    return false;
}

int pages_answer(const pages_ctx *x, const uint8_t *req, size_t len, sbuf *out)
{
    (void)x, (void)req, (void)len;
    pages_head(out, "404 Not Found", "text/plain", 0, NULL, NULL);
    return PG_NOTFOUND;
}
