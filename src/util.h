/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Strict parsers for configuration values. All return false on any trailing or
 * out-of-range input; none of them accept partial matches.
 */
#ifndef TITER_UTIL_H
#define TITER_UTIL_H

#include <netinet/in.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

/* n bytes from the kernel's random source (getrandom(2) on Linux, arc4random_buf(3) on OpenBSD and the
 * other BSDs); false when none could be had. */
bool random_bytes(void *p, size_t n);

/* strcpy(3) for a destination already known to hold s and its NUL; returns d. (OpenBSD's linker warns at
 * every program that calls strcpy.) */
static inline char *str_copy(char *d, const char *s)
{
    size_t n = strlen(s) + 1;
    return memcpy(d, s, n);
}

/* Unsigned decimal or 0x-hex integer in [0, max]. */
bool parse_uint(const char *s, uint64_t max, uint64_t *out);

/* Duration: "250ms", "5s", "2m", "1h", "1d"; a bare number means seconds. Result in ms, at most 30 days. */
bool parse_duration_ms(const char *s, uint64_t *ms);

/* Size: "512", "16k", "4m", "1g" (powers of 1024). At most 2^40. */
bool parse_size(const char *s, uint64_t *bytes);

/* Rate per second: "800kbit", "10mbit", "1gbit" (powers of 1000, bits), "64KB", "2MB" (powers of 1024, bytes),
 * bare number = bytes. Result in bytes per second, 1 .. 2^40. */
bool parse_rate(const char *s, uint64_t *bytes_per_s);

typedef struct {
    int      family;        /* AF_INET or AF_INET6 */
    uint8_t  addr[16];      /* network byte order; v4 uses the first 4 bytes */
    uint8_t  prefix;        /* 0..32 or 0..128 */
} cidr_t;

/* "10.0.0.0/8", "2001:db8::/32", or a single address (full-length prefix). Host bits must be zero. */
bool parse_cidr(const char *s, cidr_t *c);

/* Does addr (AF_INET: 4 bytes, AF_INET6: 16 bytes) fall inside c? IPv4-mapped IPv6 addresses
 * (::ffff:a.b.c.d) match IPv4 networks. */
bool cidr_contains(const cidr_t *c, int family, const uint8_t *addr);

/* "1.2.3.4:80", "[::1]:443", "*:8443" (IPv6 any, dual-stack). Port 1..65535 required. */
bool parse_sockaddr(const char *s, struct sockaddr_storage *ss, socklen_t *len);

/* Plain IP address without port. */
/* inet_pton(3) that refuses a dotted part with a leading zero on every system (OpenBSD takes it as decimal) */
int ip_pton(int af, const char *s, void *dst);
bool parse_ip(const char *s, struct sockaddr_storage *ss, socklen_t *len);

/* Address as 16 bytes: IPv6 as is, IPv4 as IPv4-mapped IPv6 (::ffff:a.b.c.d). */
void sockaddr_to16(const struct sockaddr_storage *ss, uint8_t out[16]);

/* Same address (IPv4 and its IPv4-mapped IPv6 form are the same) and same port. */
bool sockaddr_same(const struct sockaddr_storage *a, const struct sockaddr_storage *b);

/* Is addr one of this machine's addresses? A plain bind() to it succeeds only then; with
 * ip_nonlocal_bind on (every bind succeeds) the route to it decides: it is reached from itself. */
bool addr_is_local(const struct sockaddr_storage *addr);
/* The tail of a refusal of a file owned by file_uid when titer trusts only root's files (run as root, no
 * 'user': trusted 0 or -1): how the configuration of a service that runs as that file's user is checked
 * (runuser -u NAME -- titer -t). "" otherwise. One buffer per thread. */
const char *owner_hint(uid_t file_uid, uid_t trusted);
/* A file holding secrets (tokens, logins, a key, a password), on one descriptor: a regular file (not a link, not a FIFO), neither
 * readable nor writable by its group or others, owned by root, owner or the user titer runs as, of at most max bytes,
 * without a NUL. The text (malloc; wiped by the caller), or NULL with a message (what: the directive). */
char *secret_file_read(const char *path, const char *what, uid_t owner, size_t max, char *err, size_t errlen);

/* Loopback, private (RFC 1918, fc00::/7) or link-local: reachable only from inside. The
 * wildcard addresses are not. */
bool addr_is_private(const struct sockaddr_storage *addr);

/* "1.2.3.4:80", "[::1]:443", or "-" for anything else. */
void sockaddr_format(const struct sockaddr_storage *ss, char *out, size_t n);

/* The address alone (no port): "10.0.0.1", "fd00::1"; n >= INET6_ADDRSTRLEN. */
void sockaddr_ip(const struct sockaddr_storage *ss, char *out, size_t n);

/* strdup through malloc, so that allocation failures can be injected in tests. */
char *xstrdup(const char *s);

/* At the start of every thread but the main one: blocks the signals sent to the process, so that
 * the main thread takes them, but not SIGSYS, so that a call the seccomp filter refuses is reported
 * by its handler (a blocked SIGSYS kills at once, without it). */
void thread_signals(void);

/* Network interface name: 1..15 bytes of [A-Za-z0-9_.:-]. */
bool valid_ifname(const char *s);

/* accept() failed for want of descriptors or memory (EMFILE, ENFILE, ENOBUFS, ENOMEM): the client stays in the
 * backlog and the listening socket stays readable, so its poller stops watching it for ACCEPT_PAUSE_MS rather than
 * waking again at once. */
#define ACCEPT_PAUSE_MS 100
bool accept_exhausted(int err);

/* errno of open(2) with O_NOFOLLOW on a symbolic link, or of a lookup with O_NOFOLLOW on one: ELOOP on Linux and
 * OpenBSD, EMLINK on FreeBSD (open(2) there) */
static inline bool errno_is_link(int e)
{
#ifdef __FreeBSD__
    if (e == EMLINK)
        return true;
#endif
    return e == ELOOP;
}

#endif
