/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The router's own hosts (titer.conf(5) pages_host): names titer answers itself, before any rule, on every listener.
 * A request, a ClientHello, a CONNECT or SOCKS target, a QUIC Initial or a DNS question naming one of them is
 * never relayed, resolved or decided by the rules (src/proxy.c, src/quicrelay.c, src/dns.c).
 */
#ifndef TITER_INTHOST_H
#define TITER_INTHOST_H

#include <stdbool.h>
#include <sys/socket.h>

#include "config.h"

/* the kinds of an internal host (a bit set: one name may be both) */
enum {
    IH_PAGES = 1,
};

/* The internal hosts c names name (any case, with or without its trailing dot): IH_* bits, 0 for none. */
unsigned inthost_kind(const config *c, const char *name);
/* name lies under an internal host of c (x.NAME, at any depth): a DNS question for it gets NXDOMAIN unless a rule
 * of the listener names it. */
bool inthost_under(const config *c, const char *name);
/* the directive(s) of the kind k, for messages */
const char *inthost_label(unsigned k);
/* The owner's rule of names for the router's own hosts (22 December 2026), for a normalised name: 0 refused, 1
 * accepted (under home.arpa or internal, reserved for local names), 2 accepted with a warning (under lan, home, corp,
 * intranet or localdomain, reserved by nothing, or test, reserved for testing); refused as well: every other suffix (local, private, a public
 * one), a name with a label localhost anywhere, and a suffix alone (at least one label before it). */
int inthost_name_class(const char *name);
/* The warning of a name of class 2 (its suffix), written into out; false for another class. */
bool inthost_name_warning(const char *directive, const char *name, char *out, size_t outlen);
/* a may be the address of a DNS answer for an internal host: neither loopback (127.0.0.0/8, ::1) nor link-local
 * (169.254.0.0/16, fe80::/10), which would lead a client to its own machine; v4-mapped IPv6 judged as IPv4. */
bool inthost_addr_ok(const struct sockaddr_storage *a);

#endif
