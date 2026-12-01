/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 Arthur Tumanyan
 * The licence texts built into the binary (titer --licences): titer's licence (LICENSE) and the third-party
 * notices (THIRD-PARTY-NOTICES), so that a binary on its own still carries them. src/licences.c is written
 * from the two files by tools/licences.py.
 */
#ifndef TITER_LICENCES_H
#define TITER_LICENCES_H

#include <stdio.h>

/* LICENSE, an empty line, THIRD-PARTY-NOTICES, to f; 0, or -1 when a write failed */
int licences_print(FILE *f);

#endif
