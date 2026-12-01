/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature classifier not built: "classifier" and "bind classifier" are refused when read. */
#include "classify.h"

int classify_answer(const uint8_t *b, size_t n, bool eof, struct sockaddr_storage *addr, bool *has)
{
    (void)b; (void)n; (void)eof; (void)addr;
    *has = false;
    return -1;
}
