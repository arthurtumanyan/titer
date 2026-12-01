/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * Strict JSON parser (RFC 8259) into a token array; see json.h.
 */
#include <string.h>
#include "json.h"

enum { S_VALUE, S_ARR0, S_OBJ0, S_KEY, S_AFTER };

static size_t skip_ws(const uint8_t *b, size_t i, size_t n)
{
    while (i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\n' || b[i] == '\r'))
        i++;
    return i;
}

static int hexval(uint8_t c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* four hex digits at b[i..i+3] as a code unit, or -1 */
static long hex4(const uint8_t *b, size_t i, size_t n)
{
    if (n < 4 || i > n - 4)
        return -1;
    long v = 0;
    for (size_t k = 0; k < 4; k++) {
        int h = hexval(b[i + k]);
        if (h < 0)
            return -1;
        v = v << 4 | h;
    }
    return v;
}

/* the length of the valid UTF-8 sequence at b[i] (lead byte >= 0x80), or 0 */
static size_t utf8_len(const uint8_t *b, size_t i, size_t n)
{
    uint8_t c = b[i], lo = 0x80, hi = 0xbf;
    size_t len;
    if (c >= 0xc2 && c <= 0xdf) len = 2;
    else if (c >= 0xe0 && c <= 0xef) {
        len = 3;
        if (c == 0xe0) lo = 0xa0;
        else if (c == 0xed) hi = 0x9f;          /* U+D800..DFFF are not characters */
    } else if (c >= 0xf0 && c <= 0xf4) {
        len = 4;
        if (c == 0xf0) lo = 0x90;
        else if (c == 0xf4) hi = 0x8f;          /* nothing above U+10FFFF */
    } else
        return 0;
    if (n - i < len)
        return 0;
    if (b[i + 1] < lo || b[i + 1] > hi)
        return 0;
    for (size_t k = 2; k < len; k++)
        if ((b[i + k] & 0xc0) != 0x80)
            return 0;
    return len;
}

/* the string starting at b[i] == '"': the index after its closing quote, or a JSON_E_* code */
static long scan_str(const uint8_t *b, size_t i, size_t n, bool *esc)
{
    *esc = false;
    for (i++; i < n;) {
        uint8_t c = b[i];
        if (c == '"')
            return (long)(i + 1);
        if (c < 0x20)
            return JSON_E_SYNTAX;
        if (c == '\\') {
            *esc = true;
            if (++i >= n)
                return JSON_E_SYNTAX;
            c = b[i];
            if (c == 'u') {
                long u = hex4(b, i + 1, n);
                if (u < 0)
                    return JSON_E_SYNTAX;
                i += 5;
                /* a surrogate pair is one character; a surrogate escape alone decodes as U+FFFD
                 * (as the servers that accept it read it), never as a refusal of the document */
                if (u >= 0xd800 && u <= 0xdbff && i + 1 < n && b[i] == '\\' && b[i + 1] == 'u') {
                    long lo = hex4(b, i + 2, n);
                    if (lo < 0)
                        return JSON_E_SYNTAX;
                    if (lo >= 0xdc00 && lo <= 0xdfff)
                        i += 6;
                }
                continue;
            }
            if (!strchr("\"\\/bfnrt", c) || c == 0)
                return JSON_E_SYNTAX;
            i++;
            continue;
        }
        if (c >= 0x80) {
            size_t l = utf8_len(b, i, n);
            if (!l)
                return JSON_E_UTF8;
            i += l;
            continue;
        }
        i++;
    }
    return JSON_E_SYNTAX;
}

static size_t scan_digits(const uint8_t *b, size_t i, size_t n)
{
    while (i < n && b[i] >= '0' && b[i] <= '9')
        i++;
    return i;
}

/* the number at b[i]: the index after it, or JSON_E_SYNTAX */
static long scan_num(const uint8_t *b, size_t i, size_t n)
{
    if (i < n && b[i] == '-')
        i++;
    if (i >= n)
        return JSON_E_SYNTAX;
    if (b[i] == '0')
        i++;                                    /* no leading zeros: "01" fails at the next token */
    else if (b[i] >= '1' && b[i] <= '9')
        i = scan_digits(b, i, n);
    else
        return JSON_E_SYNTAX;
    if (i < n && b[i] == '.') {
        size_t j = scan_digits(b, i + 1, n);
        if (j == i + 1)
            return JSON_E_SYNTAX;
        i = j;
    }
    if (i < n && (b[i] == 'e' || b[i] == 'E')) {
        i++;
        if (i < n && (b[i] == '+' || b[i] == '-'))
            i++;
        size_t j = scan_digits(b, i, n);
        if (j == i)
            return JSON_E_SYNTAX;
        i = j;
    }
    return (long)i;
}

static int add_tok(json_doc *d, uint8_t type, size_t start, size_t len)
{
    if (d->ntok >= d->cap)
        return JSON_E_TOKENS;
    json_tok *t = &d->tok[d->ntok];
    t->start = (uint32_t)start;
    t->len = (uint32_t)len;
    t->type = type;
    t->size = 0;
    t->esc = 0;
    t->next = ++d->ntok;
    return (int)(d->ntok - 1);
}

int json_parse(json_doc *d, const uint8_t *b, size_t n, json_tok *tok, unsigned cap)
{
    uint32_t stack[JSON_DEPTH];
    int depth = 0, st = S_VALUE;
    long r;
    memset(d, 0, sizeof *d);
    d->buf = b;
    d->len = n;
    d->tok = tok;
    d->cap = cap;
    if (n >= UINT32_MAX)
        return JSON_E_SIZE;
    /* a byte order mark is skipped (RFC 8259 8.1 lets a parser ignore it, and servers do) */
    size_t i = skip_ws(b, n >= 3 && b[0] == 0xef && b[1] == 0xbb && b[2] == 0xbf ? 3 : 0, n);
    for (;;) {
        if (st != S_AFTER && i >= n) {
            r = JSON_E_SYNTAX;
            goto fail;
        }
        switch (st) {
        case S_ARR0:
            if (b[i] == ']')
                goto close;
            st = S_VALUE;
            continue;
        case S_VALUE: {
            uint8_t c = b[i];
            int t;
            if (depth > 0 && tok[stack[depth - 1]].type == JSON_ARR)
                tok[stack[depth - 1]].size++;
            if (c == '{' || c == '[') {
                if (depth == JSON_DEPTH) {
                    r = JSON_E_DEPTH;
                    goto fail;
                }
                if ((t = add_tok(d, c == '{' ? JSON_OBJ : JSON_ARR, i, 1)) < 0) {
                    r = t;
                    goto fail;
                }
                stack[depth++] = (uint32_t)t;
                i = skip_ws(b, i + 1, n);
                st = c == '{' ? S_OBJ0 : S_ARR0;
                continue;
            }
            size_t s = i;
            uint8_t type;
            bool esc = false;
            if (c == '"') {
                type = JSON_STR;
                r = scan_str(b, i, n, &esc);
            } else if (c == '-' || (c >= '0' && c <= '9')) {
                type = JSON_NUM;
                r = scan_num(b, i, n);
            } else {
                static const struct { const char *w; uint8_t len, type; } lit[] = {
                    { "true", 4, JSON_TRUE }, { "false", 5, JSON_FALSE }, { "null", 4, JSON_NULL } };
                r = JSON_E_SYNTAX;
                type = 0;
                for (size_t k = 0; k < sizeof lit / sizeof lit[0]; k++)
                    if (n - i >= lit[k].len && !memcmp(b + i, lit[k].w, lit[k].len)) {
                        r = (long)(i + lit[k].len);
                        type = lit[k].type;
                    }
            }
            if (r < 0)
                goto fail;
            if ((t = add_tok(d, type, s, (size_t)r - s)) < 0) {
                r = t;
                goto fail;
            }
            tok[t].esc = esc;
            i = skip_ws(b, (size_t)r, n);
            st = S_AFTER;
            continue;
        }
        case S_OBJ0:
            if (b[i] == '}')
                goto close;
            st = S_KEY;
            continue;
        case S_KEY: {
            bool esc;
            int t;
            if (b[i] != '"') {
                r = JSON_E_SYNTAX;
                goto fail;
            }
            if ((r = scan_str(b, i, n, &esc)) < 0)
                goto fail;
            if ((t = add_tok(d, JSON_STR, i, (size_t)r - i)) < 0) {
                r = t;
                goto fail;
            }
            tok[t].esc = esc;
            tok[stack[depth - 1]].size++;
            i = skip_ws(b, (size_t)r, n);
            if (i >= n || b[i] != ':') {
                r = JSON_E_SYNTAX;
                goto fail;
            }
            i = skip_ws(b, i + 1, n);
            st = S_VALUE;
            continue;
        }
        case S_AFTER:
            if (depth == 0) {
                if (i != n) {
                    r = JSON_E_SYNTAX;
                    goto fail;
                }
                return JSON_OK;
            }
            if (i >= n) {
                r = JSON_E_SYNTAX;
                goto fail;
            }
            if (b[i] == ',') {
                i = skip_ws(b, i + 1, n);
                st = tok[stack[depth - 1]].type == JSON_OBJ ? S_KEY : S_VALUE;
                continue;
            }
            if (b[i] == (tok[stack[depth - 1]].type == JSON_OBJ ? '}' : ']'))
                goto close;
            r = JSON_E_SYNTAX;
            goto fail;
        }
    close: {
            json_tok *t = &tok[stack[--depth]];
            t->len = (uint32_t)(i + 1 - t->start);
            t->next = d->ntok;
            i = skip_ws(b, i + 1, n);
            st = S_AFTER;
        }
    }
fail:
    d->err_off = i;
    d->ntok = 0;
    return (int)r;
}

const char *json_strerror(int rc)
{
    switch (rc) {
    case JSON_OK:       return "ok";
    case JSON_E_SYNTAX: return "not valid JSON";
    case JSON_E_DEPTH:  return "nested too deeply";
    case JSON_E_TOKENS: return "too many values";
    case JSON_E_UTF8:   return "invalid UTF-8";
    case JSON_E_SIZE:   return "too large";
    }
    return "?";
}

/* the next decoded character of a string's raw bytes (b[*i] inside the quotes): its UTF-8
 * bytes in out, their count returned; the input was checked by json_parse */
static int next_char(const uint8_t *b, size_t *i, uint8_t out[4])
{
    uint8_t c = b[*i];
    if (c != '\\') {
        int l = c < 0x80 ? 1 : c < 0xe0 ? 2 : c < 0xf0 ? 3 : 4;
        memcpy(out, b + *i, (size_t)l);
        *i += (size_t)l;
        return l;
    }
    c = b[*i + 1];
    *i += 2;
    if (c != 'u') {
        static const char from[] = "\"\\/bfnrt", to[] = "\"\\/\b\f\n\r\t";
        out[0] = (uint8_t)to[strchr(from, c) - from];
        return 1;
    }
    unsigned long cp = (unsigned long)hex4(b, *i, *i + 4);
    *i += 4;
    long lo = cp >= 0xd800 && cp <= 0xdbff && b[*i] == '\\' && b[*i + 1] == 'u' ? hex4(b, *i + 2, *i + 6) : -1;
    if (lo >= 0xdc00 && lo <= 0xdfff) {
        cp = 0x10000 + ((cp - 0xd800) << 10) + ((unsigned long)lo - 0xdc00);
        *i += 6;
    } else if (cp >= 0xd800 && cp <= 0xdfff) {
        cp = 0xfffd;                            /* a surrogate alone */
    }
    if (cp < 0x80) {
        out[0] = (uint8_t)cp;
        return 1;
    }
    if (cp < 0x800) {
        out[0] = (uint8_t)(0xc0 | cp >> 6);
        out[1] = (uint8_t)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (uint8_t)(0xe0 | cp >> 12);
        out[1] = (uint8_t)(0x80 | (cp >> 6 & 0x3f));
        out[2] = (uint8_t)(0x80 | (cp & 0x3f));
        return 3;
    }
    out[0] = (uint8_t)(0xf0 | cp >> 18);
    out[1] = (uint8_t)(0x80 | (cp >> 12 & 0x3f));
    out[2] = (uint8_t)(0x80 | (cp >> 6 & 0x3f));
    out[3] = (uint8_t)(0x80 | (cp & 0x3f));
    return 4;
}

bool json_is(const json_doc *d, int tok, int type)
{
    return tok >= 0 && (unsigned)tok < d->ntok && d->tok[tok].type == type;
}

bool json_str_eq(const json_doc *d, int tok, const char *s)
{
    if (!json_is(d, tok, JSON_STR))
        return false;
    const json_tok *t = &d->tok[tok];
    size_t sl = strlen(s);
    if (!t->esc)
        return t->len - 2 == sl && !memcmp(d->buf + t->start + 1, s, sl);
    size_t i = t->start + 1, end = t->start + t->len - 1, k = 0;
    uint8_t ch[4];
    while (i < end) {
        int l = next_char(d->buf, &i, ch);
        if (sl - k < (size_t)l || memcmp(s + k, ch, (size_t)l))
            return false;
        k += (size_t)l;
    }
    return k == sl;
}

long json_str(const json_doc *d, int tok, char *out, size_t cap)
{
    if (!json_is(d, tok, JSON_STR))
        return -1;
    const json_tok *t = &d->tok[tok];
    size_t i = t->start + 1, end = t->start + t->len - 1, total = 0, w = 0;
    bool full = cap == 0;
    uint8_t ch[4];
    while (i < end) {
        int l = next_char(d->buf, &i, ch);
        if (!full && w + (size_t)l < cap) {
            memcpy(out + w, ch, (size_t)l);
            w += (size_t)l;
        } else
            full = true;
        total += (size_t)l;
    }
    if (cap)
        out[w] = 0;
    return (long)total;
}

bool json_int(const json_doc *d, int tok, int64_t *v)
{
    if (!json_is(d, tok, JSON_NUM))
        return false;
    const uint8_t *p = d->buf + d->tok[tok].start, *e = p + d->tok[tok].len;
    bool neg = *p == '-';
    uint64_t x = 0, lim = neg ? (uint64_t)INT64_MAX + 1 : (uint64_t)INT64_MAX;
    for (p += neg; p < e; p++) {
        if (*p < '0' || *p > '9')
            return false;
        unsigned dg = (unsigned)(*p - '0');
        if (x > (lim - dg) / 10)
            return false;
        x = x * 10 + dg;
    }
    *v = neg ? (int64_t)(0 - x) : (int64_t)x;
    return true;
}

int json_member(const json_doc *d, int obj, const char *key)
{
    if (!json_is(d, obj, JSON_OBJ))
        return -1;
    int found = -1;
    unsigned k = (unsigned)obj + 1;
    for (uint32_t m = 0; m < d->tok[obj].size; m++) {
        if (json_str_eq(d, (int)k, key))
            found = (int)k + 1;
        k = d->tok[k + 1].next;
    }
    return found;
}

int json_elem(const json_doc *d, int arr, unsigned i)
{
    if (!json_is(d, arr, JSON_ARR) || i >= d->tok[arr].size)
        return -1;
    unsigned e = (unsigned)arr + 1;
    while (i--)
        e = d->tok[e].next;
    return (int)e;
}

