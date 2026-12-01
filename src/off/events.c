/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature events not built: "events" and "account_redis" are refused when read. */
#include "events.h"

bool events_start(const config *c, char *err, size_t errlen) { (void)c; (void)err; (void)errlen; return true; }
void events_stop(void) {}
bool events_enabled(void) { return false; }
void events_push(const char *json, size_t len) { (void)json; (void)len; }
void events_stats(events_stats_t *s) { *s = (events_stats_t){ 0 }; }
