/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Host lists ('list' directive, 'hostlist' rule condition): large sets of host names, as
 * blocklists publish them, kept compactly (one table slot and the name's bytes per entry)
 * and looked up by the name and each of its parent domains.
 *
 * Each entry says what it covers: the name itself (HS_EXACT), names below it (HS_SUB), or
 * both (HS_DOMAIN). Adding a name twice joins what the entries cover.
 */
#ifndef TITER_HOSTSET_H
#define TITER_HOSTSET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum hs_kind { HS_EXACT = 1, HS_SUB = 2, HS_DOMAIN = 3 };
enum hs_format { HSF_AUTO, HSF_HOSTS, HSF_PLAIN, HSF_ADBLOCK };

typedef struct hostset hostset;

hostset *hostset_new(void);
void hostset_free(hostset *s);

/* name: already normalized (hostname_normalize). False only when out of memory. */
bool hostset_add(hostset *s, const char *name, uint8_t kind);

/* Does host (normalized) fall under an entry? */
bool hostset_match(const hostset *s, const char *host);

/* Nothing more will be added: give back the arena's growth slack. False when out of memory. */
bool hostset_finish(hostset *s);

size_t hostset_count(const hostset *s);     /* distinct names */
size_t hostset_bytes(const hostset *s);     /* memory it holds */

/* What reading a text did. Lines that cannot be used are skipped and counted: lists
 * from third parties contain all sorts of lines, and one of them must not cost the rest. */
typedef struct {
    uint64_t lines, added, skipped;
    uint32_t first_bad_line;                /* 0 = none */
    char     first_bad_reason[64];
} hs_stats;

/* Add every entry of a list text in the given format. Formats, by line:
 *   hosts    "IP NAME [NAME...]": each NAME exactly (as a hosts file resolves it)
 *   plain    "NAME" exactly, "*.NAME" names below it, ".NAME" both (titer's host patterns)
 *   adblock  "||NAME^" NAME and the names below it; other adblock syntax is skipped
 *   auto     each line by its look: "||" adblock, an IP address first hosts, else plain
 * '#' starts a comment (also after an entry); in adblock lists '!' and '[' lines are
 * comments. Statistics are added to *st. False only when out of memory. */
bool hostset_add_text(hostset *s, const char *text, enum hs_format fmt, hs_stats *st);

/* "auto", "hosts", "plain", "adblock" -> format; false if unknown. */
bool hostset_parse_format(const char *name, enum hs_format *fmt);

#endif
