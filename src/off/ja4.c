/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature ja4 not built: no fingerprint (rules with "ja4" are refused when read). */
#include "tls_hello.h"

void ja4_compute(const tls_hello *h, char out[JA4_LEN + 1])
{
    (void)h;
    out[0] = '\0';
}
