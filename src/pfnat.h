/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
/* pf rdr-to of FreeBSD: the original destination of a redirected connection (pfnat.c) */
#ifndef TITER_PFNAT_H
#define TITER_PFNAT_H
#ifdef __FreeBSD__
#include <stdbool.h>
#include <sys/socket.h>

void pfnat_open(void);                          /* /dev/pf, read-only, at the start as root; kept open */
const char *pfnat_why(void);                    /* why there is no /dev/pf descriptor, NULL when there is one */
bool pfnat_lookup(int fd, struct sockaddr_storage *dst); /* the destination the client of fd asked for */
/* the destination a datagram (proto IPPROTO_UDP) or connection from peer, redirected to me, was sent to; false with
 * errno ENOENT when pf has no such state (it was sent to me itself) */
bool pfnat_lookup_addr(int proto, const struct sockaddr_storage *peer, const struct sockaddr_storage *me,
                       struct sockaddr_storage *dst);
#endif
#endif
