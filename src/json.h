/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * A strict JSON parser (RFC 8259) over a byte buffer, for the journal of the system changes (feature firewall).
 * The whole document is checked: UTF-8 (no overlong forms, no encoded surrogates, nothing above
 * U+10FFFF), escapes (a \u surrogate escape without its pair decodes as U+FFFD), numbers without
 * leading zeros, no trailing commas, nesting up to JSON_DEPTH; a leading byte order mark is skipped.
 * Values become tokens in a caller-supplied array, in document order; nothing is allocated. An
 * object's tokens are key, value, key, value...; tok[i].next is the index after the value's subtree,
 * so siblings are walked without recursion. Duplicate keys are kept; json_member finds the last one,
 * as most JSON implementations do.
 */
#ifndef TITER_JSON_H
#define TITER_JSON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define JSON_DEPTH 512        /* levels of nesting (an iterative parser: 4 bytes a level) */

enum { JSON_OBJ = 1, JSON_ARR, JSON_STR, JSON_NUM, JSON_TRUE, JSON_FALSE, JSON_NULL };

enum {
    JSON_OK = 0,
    JSON_E_SYNTAX = -1,     /* not JSON, or input ended early */
    JSON_E_DEPTH = -2,      /* nested deeper than JSON_DEPTH */
    JSON_E_TOKENS = -3,     /* more values than the token array holds */
    JSON_E_UTF8 = -4,       /* invalid UTF-8 or a lone surrogate escape */
    JSON_E_SIZE = -5,       /* input of 4 GiB or more */
};

typedef struct {
    uint32_t start, len;    /* the value's bytes in the input (a string with its quotes) */
    uint32_t next;          /* index of the token after this value's subtree */
    uint32_t size;          /* object: members, array: elements */
    uint8_t  type;          /* JSON_OBJ ... JSON_NULL */
    uint8_t  esc;           /* string: it has escapes (decoding differs from the raw bytes) */
} json_tok;

typedef struct {
    const uint8_t *buf;
    size_t         len;
    json_tok      *tok;
    unsigned       ntok, cap;
    size_t         err_off; /* where parsing stopped, after an error */
} json_doc;

/* JSON_OK with the root value at tok[0], or a JSON_E_* code */
int json_parse(json_doc *d, const uint8_t *buf, size_t len, json_tok *tok, unsigned cap);
const char *json_strerror(int rc);

/* the value of key in object obj (the last one if repeated), or -1 */
int json_member(const json_doc *d, int obj, const char *key);
/* element i of array arr, or -1 */
int json_elem(const json_doc *d, int arr, unsigned i);

bool json_is(const json_doc *d, int tok, int type);
/* a string equal to s (after decoding) */
bool json_str_eq(const json_doc *d, int tok, const char *s);
/* decodes string tok into out (NUL-terminated, cut to cap-1 bytes at a UTF-8 boundary); returns the
 * full decoded length, or -1 when tok is not a string. A decoded U+0000 is written as is. */
long json_str(const json_doc *d, int tok, char *out, size_t cap);
/* an integer number (no fraction or exponent) that fits in int64_t */
bool json_int(const json_doc *d, int tok, int64_t *v);

#endif
