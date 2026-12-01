/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature via not built: rules with "via" are refused when read. */
#include "chain.h"

size_t chain_socks5_greeting(uint8_t out[3]) { (void)out; return 0; }
int chain_socks5_method(const uint8_t *b, size_t n) { (void)b; (void)n; return CHAIN_BAD; }
size_t chain_socks5_request(const chain_target *t, uint8_t *out, size_t cap) { (void)t; (void)out; (void)cap; return 0; }
int chain_socks5_reply_len(const uint8_t *b, size_t n) { (void)b; (void)n; return CHAIN_BAD; }
int chain_socks5_reply(const uint8_t *b, size_t n, int *code) { (void)b; (void)n; *code = 0; return CHAIN_BAD; }
size_t chain_http_request(const chain_target *t, const char *prior, const char *via, uint8_t *out, size_t cap) { (void)t; (void)prior; (void)via; (void)out; (void)cap; return 0; }
size_t chain_http_head_end(const uint8_t *b, size_t n) { (void)b; (void)n; return 0; }
int chain_http_reply(const uint8_t *b, size_t n, int *status) { (void)b; (void)n; *status = 0; return CHAIN_BAD; }
