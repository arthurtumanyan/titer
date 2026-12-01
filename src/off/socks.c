/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature socks not built: "listen ... socks" is refused when read. */
#include "socks.h"

int sk_greeting(const uint8_t *b, size_t n, bool want_login, uint8_t *method) { (void)b; (void)n; (void)want_login; (void)method; return SK_BAD; }
int sk_login(const uint8_t *b, size_t n, char user[PX_USER_MAX], char pass[PX_PASS_MAX]) { (void)b; (void)n; (void)user; (void)pass; return SK_BAD; }
int sk_request(const uint8_t *b, size_t n, sk_req *q) { (void)b; (void)n; q->reply = SK_FAIL; return SK_BAD; }
void sk_reply(uint8_t out[10], uint8_t rep) { (void)out; (void)rep; }
size_t sk_reply_addr(uint8_t out[22], uint8_t rep, const struct sockaddr_storage *a) { (void)out; (void)rep; (void)a; return 0; }
int sk_udp_header(const uint8_t *b, size_t n, sk_req *q) { (void)b; (void)n; q->reply = SK_FAIL; return SK_BAD; }
size_t sk_udp_prefix(uint8_t out[22], const struct sockaddr_storage *a) { (void)out; (void)a; return 0; }
