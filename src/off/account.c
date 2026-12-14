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

void account_key(const struct sockaddr_storage *client, const struct sockaddr_storage *dst, uint16_t *ref, char *out,
                 size_t cap)
{
    (void)client; (void)dst; (void)ref;
    if (cap)
        out[0] = 0;
}

void account_name_put(const struct sockaddr_storage *client, const uint8_t addr[16], const char *name, uint32_t ttl)
{
    (void)client; (void)addr; (void)name; (void)ttl;
}

void account_tcp_seen(const struct sockaddr_storage *peer)
{
    (void)peer;
}

bool account_tcp_proven(const struct sockaddr_storage *peer)
{
    (void)peer;
    return false;
}
