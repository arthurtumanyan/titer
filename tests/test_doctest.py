#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""tests/doctest.py itself, on documents made for the test.

A copy of tests/doctest.py runs in a scratch tree whose README.md and docs/handbook/01-x.md hold the blocks of each
case, and its verdict is read: a chapter of docs/handbook is checked like the other documents (a wrong rules block
there fails).
usage: tests/test_doctest.py [path/to/titer]
proves: F-EXAMPLES F-HANDBOOK
"""
import os, re, shutil, subprocess, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
titer = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(root, "titer"))
fails = 0


def check(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


def run(chapter, readme="", env=None):
    """the output and exit code of a copy of tests/doctest.py on a tree with these two documents"""
    with tempfile.TemporaryDirectory(prefix="titer-doctest-") as t:
        os.makedirs(os.path.join(t, "tests"))
        os.makedirs(os.path.join(t, "docs", "handbook"))
        shutil.copy(os.path.join(root, "tests", "doctest.py"), os.path.join(t, "tests", "doctest.py"))
        shutil.copy(os.path.join(root, "Makefile"), os.path.join(t, "Makefile"))
        open(os.path.join(t, "README.md"), "w").write(readme)
        open(os.path.join(t, "docs", "handbook", "01-x.md"), "w").write(chapter)
        r = subprocess.run([sys.executable, os.path.join(t, "tests", "doctest.py"), titer], capture_output=True,
                           text=True, timeout=120, env=env)
        return r.stdout + r.stderr, r.returncode


def counts(out):
    m = re.search(r"(\d+)/(\d+) documentation examples passed(?:, (\d+) skipped)?", out)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0)) if m else None


out, rc = run("```titer-rules\nhost a.example -> allow\n```\n")
check(rc == 0 and counts(out) == (1, 1, 0), f"a rules block of a handbook chapter is run ({out.strip()})")
out, rc = run("```titer-rules\nhost a.example -> alow\n```\n")
check(rc == 1 and "FAIL docs/handbook/01-x.md:1" in out, f"a wrong rules block of a handbook chapter fails ({out.strip()})")

# a needs=systemd-analyze block where systemd-analyze is installed but cannot run (a package build root whose
# build user cannot create /run/systemd) is skipped; where it runs, the block is run
SD = "```sh doctest needs=systemd-analyze\nsystemd-analyze verify --man=no x.service\n```\n"
with tempfile.TemporaryDirectory(prefix="titer-fakebin-") as fb:
    fake = os.path.join(fb, "systemd-analyze")
    open(fake, "w").write("#!/bin/sh\necho \"Failed to create directory '/run/systemd/': Permission denied\" >&2\nexit 1\n")
    os.chmod(fake, 0o755)
    env = dict(os.environ, PATH=fb + os.pathsep + os.environ["PATH"])
    out, rc = run(SD, env=env)
    check(rc == 0 and counts(out) == (0, 0, 1) and "cannot run here" in out,
          f"a systemd-analyze block is skipped where systemd-analyze cannot run ({out.strip()})")
    open(fake, "w").write("#!/bin/sh\nexit 0\n")
    out, rc = run(SD, env=env)
    check(rc == 0 and counts(out) == (1, 1, 0), f"a systemd-analyze block is run where systemd-analyze runs ({out.strip()})")

print(f"test_doctest: {'all passed' if not fails else f'{fails} failed'}")
sys.exit(1 if fails else 0)
