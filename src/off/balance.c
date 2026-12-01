/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature balance not built: rules with more than one upstream and the health_* lines are
 * refused when read; a single upstream has no state. */
#include <stddef.h>
#include "health.h"
#include "lb.h"

void lb_init(const lb_params *p) { (void)p; }
backend *lb_backend(const struct sockaddr_storage *addr) { (void)addr; return NULL; }
bool lb_report_ok(backend *b, bool check) { (void)b; (void)check; return false; }
bool lb_report_fail(backend *b, uint64_t now_ms) { (void)b; (void)now_ms; return false; }
int lb_choose(const rule_t *r, backend *const *be, uint32_t tried, const uint8_t client[16], uint64_t seq,
              uint64_t now_ms)
{
    (void)r; (void)be; (void)client; (void)seq; (void)now_ms;
    return tried & 1 ? -1 : 0;
}
bool health_start(const config *c) { (void)c; return true; }
void health_stop(void) {}
void lb_each(void (*cb)(const backend *b, void *arg), void *arg) { (void)cb; (void)arg; }
