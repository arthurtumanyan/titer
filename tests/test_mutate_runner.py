#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The mutation runner's own safeguards: the output of a judged run is read with a bound (a mutant
that makes a test print without end writes gigabytes, which read whole take all of the memory), and the
journal of judged mutants is resumed only for the same mutants and tree, a line cut short by a crash
left out. usage: tests/test_mutate_runner.py"""
import os, resource, shutil, sys, tempfile

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(root, "tests"))
sys.path.insert(0, os.path.join(root, "tests", "integ"))
import netlab  # noqa: E402
import mutate  # noqa: E402

fails = 0


def check(cond, what):
    global fails
    print(("ok   " if cond else "FAIL ") + what)
    fails += not cond


d = tempfile.mkdtemp(prefix="titer-runner-")
try:
    # read_bounded: short output whole, long output as its two ends around a marker
    p = os.path.join(d, "short")
    open(p, "w").write("FAIL a\nlast\n")
    check(netlab.read_bounded(p, keep=100) == "FAIL a\nlast\n", "short output read whole")
    p = os.path.join(d, "long")
    open(p, "w").write("HEAD" + "x" * 10000 + "TAIL")
    t = netlab.read_bounded(p, keep=100)
    check(t.startswith("HEAD") and t.endswith("TAIL") and "bytes left out" in t and len(t) < 300,
          f"long output kept as its ends ({len(t)} chars of 10008)")

    # run_bounded on a command that prints 256 MiB: the text returned and the memory taken stay bounded
    tree = os.path.join(d, "titer-tree")
    os.makedirs(tree)
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss          # KiB
    rc, out, err = netlab.run_bounded(["sh", "-c", "head -c 268435456 /dev/zero | tr '\\0' y; echo FAIL end"],
                                      tree, 120, tree=tree)
    grown = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss - before
    check(rc == 0 and out.endswith("FAIL end\n") and len(out) <= 2 * netlab.OUTPUT_KEEP + 100,
          f"256 MiB of output returned as {len(out)} chars, the last line kept")
    check(grown < 64 * 1024, f"reading it grew the runner by {grown // 1024} MiB (bound 64)")

    # the journal: resumed for its own signature only; a damaged last line is judged again
    j = os.path.join(d, "r.journal")
    open(j, "w").write("sig AAA\nk1\tkilled\tfailed\t3.0\tFAIL x\nk2\tsurvived\tpassed\t2.5\t\nk3\tkil")
    got = mutate.load_journal(j, "AAA")
    check(got == {"k1": (True, "failed", 3.0, "FAIL x"), "k2": (False, "passed", 2.5, "")},
          "journal of the same signature resumed, the line cut short left out")
    check(mutate.load_journal(j, "BBB") == {}, "journal of another signature not resumed")
    check(mutate.load_journal(os.path.join(d, "none"), "AAA") == {}, "no journal: nothing resumed")
    check(mutate.journal_sig(["a", "b"]) != mutate.journal_sig(["a", "c"]), "signature covers the mutants")
    # a tree that is no git checkout (a source tarball): a signature all the same, of the files
    os.environ["GIT_DIR"] = os.path.join(d, "no-repository")
    try:
        nogit = [mutate.journal_sig(["a", "b"]), mutate.journal_sig(["a", "b"]), mutate.journal_sig(["a", "c"])]
        check(nogit[0] == nogit[1] != nogit[2], "without git: a signature, the same for the same tree, covering the mutants")
    except Exception as e:      # a signature that could not be made is a failed check
        check(False, f"without git: no signature ({type(e).__name__})")
    finally:
        del os.environ["GIT_DIR"]
finally:
    shutil.rmtree(d, ignore_errors=True)
print(f"test_mutate_runner: {'FAILED ' + str(fails) if fails else 'all passed'}")
sys.exit(1 if fails else 0)
