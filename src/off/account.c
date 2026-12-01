/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature account not built: account_max is 0 and the account_* lines are refused when read. */
#include "account.h"

bool account_init(uint32_t max, bool clients) { (void)max; (void)clients; return true; }
void account_free(void) {}
bool account_enabled(void) { return false; }
bool account_clients_enabled(void) { return false; }
void account_add(const char *host, const char *client, uint64_t up, uint64_t down, bool denied)
{
    (void)host; (void)client; (void)up; (void)down; (void)denied;
}
void account_bytes(const char *host, const char *client, uint64_t up, uint64_t down)
{
    (void)host; (void)client; (void)up; (void)down;
}
void account_delta(enum acc_table t, void (*cb)(const acc_row *d, void *arg), void *arg)
{
    (void)t; (void)cb; (void)arg;
}
