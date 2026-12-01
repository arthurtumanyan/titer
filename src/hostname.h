/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#ifndef TITER_HOSTNAME_H
#define TITER_HOSTNAME_H

#include <stddef.h>
#include <stdint.h>

#define TITER_HOST_MAX 253   /* longest DNS name in presentation form, no trailing dot */

/* Normalize a hostname announced by a client (SNI, HTTP Host, DNS question):
 * lower-case, one trailing dot removed. Accepted bytes are A-Z a-z 0-9 '-' '_' '.';
 * labels must be 1..63 bytes. Writes a NUL-terminated name into out and returns its
 * length, or -1 if the input is not an acceptable hostname. */
int hostname_normalize(const uint8_t *in, size_t len, char out[TITER_HOST_MAX + 1]);

#endif
