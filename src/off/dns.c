/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature dns not built: "listen ... dns" and dns_upstream are refused when read, so there is
 * never a dns listener to serve. */
#include "dns.h"

bool dns_open(const config *c, char *err, size_t errlen) { (void)c; (void)err; (void)errlen; return true; }
bool dns_start(char *err, size_t errlen) { (void)err; (void)errlen; return true; }
void dns_stop(void) {}
void dns_drain(uint64_t deadline_ms) { (void)deadline_ms; }
void dns_halt(void) {}
void dns_lock(bool on) { (void)on; }
size_t dns_fds(int *out, size_t max) { (void)out; (void)max; return 0; }
void dns_stats_each(dns_stat_fn fn, void *arg) { (void)fn; (void)arg; }
uint64_t dns_forward_failures(void) { return 0; }
bool dns_serving(void) { return false; }
