/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature lists not built: "list" and "hostlist" are refused when read, so no list exists. */
#include <stddef.h>
#include "hostset.h"

hostset *hostset_new(void) { return NULL; }
void hostset_free(hostset *s) { (void)s; }
bool hostset_match(const hostset *s, const char *host) { (void)s; (void)host; return false; }
bool hostset_finish(hostset *s) { (void)s; return true; }
size_t hostset_count(const hostset *s) { (void)s; return 0; }
size_t hostset_exceptions(const hostset *s) { (void)s; return 0; }
uint64_t hostset_digest(const hostset *s) { (void)s; return 0; }
size_t hostset_longest_run(const hostset *s) { (void)s; return 0; }
void hostset_set_key(const uint8_t key[16]) { (void)key; }
bool hostset_add_text(hostset *s, const char *text, enum hs_format fmt, hs_stats *st)
{
    (void)s; (void)text; (void)fmt; (void)st;
    return false;
}
bool hostset_parse_format(const char *name, enum hs_format *fmt) { (void)name; (void)fmt; return false; }
