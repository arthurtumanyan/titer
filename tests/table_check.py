#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Every row of a Markdown table has as many cells as the table's header (every *.md outside build outputs and
src/vendor).

A table is a header row followed by its delimiter row (|---|---|); its rows go on to the first blank line or line
without a pipe. The cells of a row are split at every pipe that is not escaped (\\|), inside a code span too, as
GitHub splits them: a row with a cell too many loses its text there, a row with one too few is short of a cell.
One leading and one trailing pipe delimit the row. A row that follows no header (a blank line or another block above
it ended the table) is a problem too: it is shown as text. Fenced blocks are not read.
check() gives the problems (tests/doccheck.py runs it).
usage: tests/table_check.py [FILE...]           exit status 1 with problems, one per line
"""
import os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".git", "build", "graphify-out", "node_modules", "__pycache__", "vendor"}
# working notes, not documents: plans, stage specifications and decision records
SKIP_PATHS = {os.path.join("docs", "plans")}
FENCE = re.compile(r"^ *(`{3,}|~{3,})")
DELIM = re.compile(r"^ *\|? *:?-+:? *(?:\| *:?-+:? *)*\|? *$")


def cells(line):
    """the number of cells of a table row"""
    s = line.strip()
    n = len(re.findall(r"(?<!\\)\|", s)) + 1
    if s.startswith("|"):
        n -= 1
    if s.endswith("|") and not s.endswith("\\|") and len(s) > 1:
        n -= 1
    return n


def problems(text, name):
    lines = text.split("\n")
    rows = []                           # (index, line) of the lines that are read
    fence = None
    for i, l in enumerate(lines):
        if fence:
            m = FENCE.match(l)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and l.strip() == m.group(1):
                fence = None
            continue
        m = FENCE.match(l)
        if m:
            fence = m.group(1)
            continue
        rows.append((i, l))
    out = []
    head = None                         # the cell count of the open table
    for k, (i, l) in enumerate(rows):
        nxt = rows[k + 1][1] if k + 1 < len(rows) else ""
        if "|" in l and not DELIM.match(l) and DELIM.match(nxt) and "|" in nxt:
            head = cells(l)
            if cells(nxt) != head:
                out.append(f"{name}:{rows[k + 1][0] + 1}: the delimiter row has {cells(nxt)} cells, the header {head}")
            continue
        if head is None:
            if l.lstrip().startswith("|") and not DELIM.match(l):
                out.append(f"{name}:{i + 1}: a table row without a header (a blank line or another block above it "
                           "ended the table)")
                head = -1               # one problem for the rows that follow
            continue
        if head < 0:
            if not l.strip() or "|" not in l:
                head = None
            continue
        if not l.strip() or "|" not in l:
            head = None
            continue
        if DELIM.match(l):
            continue
        n = cells(l)
        if n != head:
            out.append(f"{name}:{i + 1}: the table row has {n} cells, its header {head} (a pipe inside a cell is "
                       "written \\|)")
    return out


def documents(root=ROOT):
    found = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS and os.path.relpath(os.path.join(d, x), root) not in SKIP_PATHS)
        found += [os.path.join(d, f) for f in sorted(files) if f.endswith(".md")]
    return found


def check(files=None, root=ROOT):
    errs = []
    for f in documents(root) if files is None else files:
        with open(f, encoding="utf-8") as fd:
            errs += problems(fd.read(), os.path.relpath(f, root))
    return errs


if __name__ == "__main__":
    found = check(sys.argv[1:] or None)
    for e in found:
        print("table_check: " + e)
    sys.exit(1 if found else 0)
