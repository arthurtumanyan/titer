/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* Feature quic not built: no QUIC Initial is read, no quic listener (refused when read). */
#include "quic.h"

void quic_hello_init(quic_hello_state *s)
{
    s->result = QUIC_NOT_QUIC;
}

void quic_initial_keys(quic_hello_state *s, uint32_t version, const uint8_t *dcid, size_t dcid_len)
{
    (void)s; (void)version; (void)dcid; (void)dcid_len;
}

int quic_hello_feed(quic_hello_state *s, const uint8_t *dgram, size_t len, uint8_t *scratch, tls_hello *h)
{
    (void)s; (void)dgram; (void)len; (void)scratch; (void)h;
    return QUIC_NOT_QUIC;
}

unsigned quic_packets(const uint8_t *dgram, size_t len)
{
    (void)dgram; (void)len;
    return 0;
}

bool quic_hello_again(quic_hello_state *s, const uint8_t *dgram, size_t len, uint8_t *scratch)
{
    (void)s; (void)dgram; (void)len; (void)scratch;
    return false;
}

uint32_t quic_peek_version(const uint8_t *dgram, size_t len)
{
    (void)dgram; (void)len;
    return 0;
}

size_t quic_retry_scid(const uint8_t *dgram, size_t len, uint8_t scid[QUIC_CID_MAX])
{
    (void)dgram; (void)len; (void)scid;
    return 0;
}

const char *quic_strerror(int status)
{
    (void)status;
    return "built without quic";
}

#include "quicrelay.h"

bool quic_open(const config *c, char *err, size_t errlen) { (void)c; (void)err; (void)errlen; return true; }
bool quic_start(char *err, size_t errlen) { (void)err; (void)errlen; return true; }
void quic_drain(uint64_t deadline_ms) { (void)deadline_ms; }
void quic_halt(void) {}
void quic_stop(void) {}
void quic_lock(bool on) { (void)on; }
size_t quic_fds(int *out, size_t max) { (void)out; (void)max; return 0; }
bool quic_conns(sbuf *out, bool web) { (void)out; (void)web; return true; }
bool quic_kill(uint64_t id) { (void)id; return false; }
const char *const quic_result_name[QR_COUNT] = { "closed", "denied", "refused", "loop", "no-destination", "bad-hello",
                                                 "hello-timeout", "resolve-failed", "resolve-timeout", "drained", "stopped", "killed" };
size_t quic_stats(quic_listener_stats *out, size_t max) { (void)out; (void)max; return 0; }
void quic_bytes(uint64_t up[2], uint64_t down[2]) { up[0] = up[1] = down[0] = down[1] = 0; }
