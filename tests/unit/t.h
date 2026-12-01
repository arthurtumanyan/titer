/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Minimal unit-test harness: CHECK* macros count failures, T_DONE() reports.
 */
#ifndef TITER_T_H
#define TITER_T_H

#include <stdio.h>
#include <string.h>

static int t_fail, t_total;

#define CHECK(c) do { t_total++; if (!(c)) { t_fail++; \
    fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_EQ(a, b) do { long long t_a = (long long)(a), t_b = (long long)(b); t_total++; \
    if (t_a != t_b) { t_fail++; fprintf(stderr, "%s:%d: %s == %lld, expected %s == %lld\n", \
    __FILE__, __LINE__, #a, t_a, #b, t_b); } } while (0)
#define CHECK_STR(a, b) do { const char *t_a = (a), *t_b = (b); t_total++; \
    if (!t_a || !t_b || strcmp(t_a, t_b) != 0) { t_fail++; fprintf(stderr, \
    "%s:%d: %s == \"%s\", expected \"%s\"\n", __FILE__, __LINE__, #a, \
    t_a ? t_a : "(null)", t_b ? t_b : "(null)"); } } while (0)
#define T_DONE() (fprintf(stderr, "%s: %d/%d checks passed\n", __FILE__, \
    t_total - t_fail, t_total), t_fail ? 1 : 0)

#endif
