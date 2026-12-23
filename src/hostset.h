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
enum hs_format { HSF_AUTO, HSF_HOSTS, HSF_PLAIN, HSF_FILTER,
};

typedef struct hostset hostset;

hostset *hostset_new(void);
void hostset_free(hostset *s);

/* name: already normalized (hostname_normalize). False only when out of memory. */
bool hostset_add(hostset *s, const char *name, uint8_t kind);

/* Does host (normalized) fall under an entry? */
bool hostset_match(const hostset *s, const char *host);

/* Nothing more will be added: give back the arena's growth slack. False when out of memory. */
bool hostset_finish(hostset *s);

size_t hostset_count(const hostset *s);     /* distinct names (of each text with exceptions apart) */
size_t hostset_exceptions(const hostset *s); /* exception rules (@@) kept */
size_t hostset_bytes(const hostset *s);     /* memory it holds */
/* the longest run of occupied slots in the tables of s (tests: the placement of chosen names) */
size_t hostset_longest_run(const hostset *s);
/* tests: the key of the table's hash and of hostset_digest made known (src/hostset.c draws it at the first
 * hostset_new); only while no set is in use */
void hostset_set_key(const uint8_t key[16]);

/* What the set holds, as one number: the same for two sets that match the same names the same way (their entries,
 * kinds and exceptions, whatever the order they were added in), and different otherwise but by a chance of 2^-64.
 * Keyed with the key of the table's hash, drawn at the start of each process (SipHash-2-4), so that a list text cannot
 * be made to give the number of another. Reads every entry: computed when a rule set is built (src/rules.c rules_finish), not per lookup. */
uint64_t hostset_digest(const hostset *s);

/* What reading a text did. Lines that cannot be used are skipped and counted: lists
 * from third parties contain all sorts of lines, and one of them must not cost the rest. */
typedef struct {
    uint64_t lines, added, skipped;
    uint64_t exceptions;                    /* exception rules (@@) taken */
    uint64_t disabled;                      /* rules a $badfilter rule of the same text turned off */
    uint32_t first_bad_line;                /* 0 = none */
    char     first_bad_reason[64];
} hs_stats;

/* Add every entry of a list text in the given format. Formats, by line:
 *   hosts    "IP NAME [NAME...]": each NAME exactly (as a hosts file resolves it)
 *   plain    "NAME" exactly, "*.NAME" names below it, ".NAME" both (titer's host patterns)
 *   filter   "||NAME^" NAME and the names below it, "|NAME^" NAME only (each may end in
 *            "|" and carry $important or $badfilter); "@@" before either makes it an
 *            exception; other filter rule syntax and other options are skipped
 *   auto     each line by its look: "|", "@@", "!" or "[" filter, an IP address first
 *            hosts, else plain
 * '#' starts a comment (also after an entry); in filter lists '!' and '[' lines are
 * comments. One call reads one text (a file or a source): its exceptions apply to its own
 * names only, and win over them unless a rule carries $important (the order:
 * important, then exception, then block). A $badfilter rule turns off the rule of the same
 * text that equals it without that option. Statistics are added to *st. False only when
 * out of memory. */
bool hostset_add_text(hostset *s, const char *text, enum hs_format fmt, hs_stats *st);

/* "auto", "hosts", "plain", "filter" (or its former name "adblock") -> format; false if unknown. */
bool hostset_parse_format(const char *name, enum hs_format *fmt);

#endif
