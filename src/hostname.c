/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include "hostname.h"

int hostname_normalize(const uint8_t *in, size_t len, char out[TITER_HOST_MAX + 1])
{
    if (len > 0 && in[len - 1] == '.')
        len--;
    if (len == 0 || len > TITER_HOST_MAX)
        return -1;
    size_t label = 0;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = in[i];
        if (c == '.') {
            if (label == 0)
                return -1;          /* empty label: leading dot or ".." */
            label = 0;
        } else {
            if (c >= 'A' && c <= 'Z')
                c = (uint8_t)(c + ('a' - 'A'));
            else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
                return -1;
            if (++label > 63)
                return -1;
        }
        out[i] = (char)c;
    }
    if (label == 0)
        return -1;                  /* "a.." : empty last label after the trailing dot */
    out[len] = '\0';
    return (int)len;
}
