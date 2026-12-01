/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The answer of a classifier ('bind classifier', titer.conf(5) classifier): a pure parser
 * over the bytes read so far, for tests and fuzzing. Feature "classifier".
 */
#ifndef TITER_CLASSIFY_H
#define TITER_CLASSIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The classifier's answer in b[0..n) ('bind classifier'), complete when eof: 1 when answered
 * (*has says whether *addr holds an address; 0.0.0.0 and :: are no address), 0 to wait for
 * more, -1 when the connection ended without an answer (nothing, or an HTTP head and no
 * body). The answer is its first line, after an HTTP head if it starts with one; the address
 * is its second tab-separated field. */
struct sockaddr_storage;
int classify_answer(const uint8_t *b, size_t n, bool eof, struct sockaddr_storage *addr, bool *has);

#endif
