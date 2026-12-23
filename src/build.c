/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan */
#include <stdio.h>
#include <string.h>

#include "titer.h"

/* The identity of this build beside TITER_VERSION, set by the Makefile (BUILD_COMMIT, BUILD_PACKAGE): the commit it
 * was built from, -dirty when tracked files had changes not committed, and the version of the package it ships in
 * (1.0.0-54, 1.0.0p4). Empty when unknown. Only this object is built again when they change. */
#ifndef TITER_BUILD_COMMIT
#define TITER_BUILD_COMMIT ""
#endif
#ifndef TITER_BUILD_PACKAGE
#define TITER_BUILD_PACKAGE ""
#endif

const char titer_build_commit[] = TITER_BUILD_COMMIT;
const char titer_build_package[] = TITER_BUILD_PACKAGE;

/* The release revision N of the package version, the same on every system: TITER_VERSION followed by -N (deb, rpm,
 * apk), -rN (OpenWrt) or pN (OpenBSD), N of 1 to 4 digits; 0 when the package version is unknown or another form. */
int titer_build_revision(void)
{
    const char *p = titer_build_package;
    size_t v = strlen(TITER_VERSION);
    if (strncmp(p, TITER_VERSION, v))
        return 0;
    p += v;
    if (*p == 'p' || *p == '_')                 /* OpenBSD 1.0.0pN, FreeBSD 1.0.0_N (PORTREVISION) */
        p++;
    else if (*p == '-') {
        p++;
        if (*p == 'r')
            p++;
    } else
        return 0;
    int n = 0, digits = 0;
    for (; *p >= '0' && *p <= '9' && digits < 4; p++, digits++)
        n = n * 10 + (*p - '0');
    return digits && !*p && n > 0 ? n : 0;
}

/* "1.0.0-N, commit C": the version and the release revision in one form on every system (1.0.0pN of OpenBSD written
 * 1.0.0-N), else the package version as it is; either part left out when unknown, "" when both are (one if each: clang
 * warns of && and || on the strings, constants of this object) */
const char *titer_build_note(void)
{
    static char note[128];
    if (note[0])
        return note;
    int n = 0, rev = titer_build_revision();
    if (rev)
        n = snprintf(note, sizeof note, "%s-%d", TITER_VERSION, rev);
    else if (titer_build_package[0])
        n = snprintf(note, sizeof note, "%s", titer_build_package);
    if (titer_build_commit[0] && n >= 0 && (size_t)n < sizeof note)
        snprintf(note + n, sizeof note - (size_t)n, "%scommit %s", n ? ", " : "", titer_build_commit);
    return note;
}
