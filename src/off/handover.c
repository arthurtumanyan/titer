/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature handover not built (or not on this system): the listen option handover is refused when read. */
#include "handover.h"

const char *const handover_result_name[HR_COUNT] = { "ok", "client-closed", "denied", "bad-hello", "malformed-http",
    "internal-page", "refused", "connect-timeout", "idle-timeout", "hello-stalled", "rules-changed", "killed", "drained", "stopped" };

bool handover_open(const config *c, char *err, size_t errlen) { (void)c; (void)err; (void)errlen; return true; }
bool handover_start(char *err, size_t errlen) { (void)err; (void)errlen; return true; }
void handover_drain(uint64_t deadline_ms) { (void)deadline_ms; }
void handover_halt(void) {}
void handover_stop(void) {}
size_t handover_upgrade_fds(int out[2]) { (void)out; return 0; }
void handover_give(void) {}
bool handover_conns(sbuf *out) { (void)out; return true; }
bool handover_kill(uint64_t id) { (void)id; return false; }
void handover_get_stats(handover_stats *s) { *s = (handover_stats){ .on = false }; }
