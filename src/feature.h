/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Build-time features (make FEATURES=..., see docs/DEVELOPER.md). Each FEAT_x is 1 when the
 * feature is built and 0 when it is not; code tests them with a plain if, so every build
 * compiles all the code and the compiler drops what an absent feature would need. An absent
 * feature's module is replaced by src/off/x.c. Without the Makefile (single-file builds,
 * fuzzers compiled by hand) everything counts as built.
 */
#ifndef TITER_FEATURE_H
#define TITER_FEATURE_H

#ifndef FEAT_ja4
#define FEAT_ja4 1
#define FEAT_lists 1
#define FEAT_netsrc 1
#define FEAT_classifier 1
#define FEAT_balance 1
#define FEAT_via 1
#define FEAT_ratelimit 1
#define FEAT_proxyproto 1
#define FEAT_account 1
#define FEAT_admin 1
#define FEAT_events 1
#define FEAT_httpproxy 1
#define FEAT_socks 1
#define FEAT_headers 1
#define FEAT_upgrade 1
#define FEAT_dns 1
#define FEAT_quic 1
#define FEAT_firewall 1
#define FEAT_pages 1
#define TITER_FEATURES "ja4 lists netsrc classifier balance via ratelimit proxyproto account admin events httpproxy socks headers upgrade dns quic firewall pages"
#endif

/* an explicit proxy of either kind: targets named by the client, resolver, logins */
#define FEAT_explicit (FEAT_httpproxy || FEAT_socks)

/* "built without NAME": the error for a configuration or rule word of an absent feature */
#define FEAT_MISSING(name) "this titer was built without " name " (make FEATURES=...)"

#endif
