#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""Mutation testing: prove the unit tests catch bugs.

Each mutant is one small change to one line of src/ (flipped comparison,
off-by-one, negated condition, dropped check). The unit tests are built and run
on a private copy of the tree, together with the CLI and
documentation tests (`make check`); mutants of src/proxy.c are judged by the quick
integration tests instead (`make integ-quick`), which reach the event loop. A mutant is "killed" when the tests fail (or the
build fails), "survived" when they still pass. Survivors are listed with file,
line and change, so each one can be judged: a weak test (strengthen the test),
or an equivalent mutant (the change does not alter behaviour; listed in
tests/mutate-equivalent.txt with a reason).

usage: tests/mutate.py [--files src/a.c,...] [--only file:line:op,...] [--out build/mutate/result.txt] [--jobs N]
       tests/mutate.py --reclassify RESULT [--rechecked LIST]   (re-judge survivors against the current
           equivalence list; LIST: survivors judged again after the run, one "key | killed: test" or
           "key | equivalent: entry" per line, for tests added and lines moved since)
"""
import argparse, atexit, concurrent.futures as cf, hashlib, os, re, shutil, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# the Makefile is GNU make's: on the BSDs make(1) is BSD make and GNU make is gmake
MAKE = "make" if sys.platform.startswith("linux") else "gmake"


def copy_ignore(*names):
    """for shutil.copytree of the repository: names left out anywhere, and the built ./titer at the top only
    (ignore_patterns("titer") also dropped packaging/openwrt/net/titer, the OpenWrt package)"""
    def ign(d, entries):
        top = os.path.abspath(d) == os.path.abspath(ROOT)
        return [e for e in entries if e in names or (top and e == "titer")]
    return ign
sys.path.insert(0, os.path.join(ROOT, "tests", "integ"))
import netlab  # noqa: E402  (run_bounded: no process of a mutant outlives it)

# (name, regex, replacement). Applied to one occurrence at a time.
OPS = [
    ("lt->le",   r"(?<![<>=!])<(?![<=])",  "<="),
    ("le->lt",   r"<=",                    "<"),
    ("gt->ge",   r"(?<![<>=!-])>(?![>=])", ">="),
    ("ge->gt",   r">=",                    ">"),
    ("eq->ne",   r"==",                    "!="),
    ("ne->eq",   r"!=",                    "=="),
    ("and->or",  r"&&",                    "||"),
    ("or->and",  r"\|\|",                  "&&"),
    ("+1->+0",   r"\+ 1\b",                "+ 0"),
    ("-1->-0",   r"- 1\b",                 "- 0"),
    ("true->false", r"\btrue\b",           "false"),
    ("false->true", r"\bfalse\b",          "true"),
    ("not-drop", r"!(?=[a-zA-Z_(])",       ""),
    ("ret-drop", r"^(\s*)return (TLS_HELLO_MALFORMED|HTTP_HOST_MALFORMED|TLS_HELLO_TOO_BIG|HTTP_HOST_TOO_BIG|-1);", r"\1;"),
]

SKIP_LINE = re.compile(r"^\s*(#|/\*|\*|//)|static const|\bK\[64\]")

def mutants(path):
    lines = open(path).read().split("\n")
    for i, line in enumerate(lines):
        if SKIP_LINE.search(line) or '"' in line:
            continue
        for name, rx, rep in OPS:
            for m in re.finditer(rx, line, flags=re.M):
                new = line[:m.start()] + m.expand(rep) + line[m.end():] if "\\1" in rep else \
                      line[:m.start()] + rep + line[m.end():]
                if new != line:
                    yield i, name, line, new

FUNC_START = re.compile(r"^[A-Za-z_][\w \t\*]*?\b(\w+)\s*\(")

def anchors(lines):
    """For each line: (enclosing function, occurrence of the same text in that function).
    Equivalence entries are keyed on these instead of line numbers, so that edits
    elsewhere in the file do not invalidate them."""
    func, seen, res = "-", {}, []
    for line in lines:
        mm = FUNC_START.match(line)
        if mm and not line.rstrip().endswith(";"):
            func, seen = mm.group(1), {}
        t = line.strip()
        seen[t] = seen.get(t, 0) + 1
        res.append((func, seen[t]))
    return res

def mkey(path, lines, lineno, op, at=1):
    """The equivalence key of a mutant: 'file:function:operator[:n][@k] | code'
    (k: which match of the operator on that line, omitted for the first)."""
    func, n = anchors(lines)[lineno]
    return (f"{path}:{func}:{op}{'' if n == 1 else ':' + str(n)}{'' if at == 1 else '@' + str(at)}"
            f" | {lines[lineno].strip()}")

# Which make target judges a mutant of a given file. The unit tests do not reach the
# event loop, so src/proxy.c is judged by the (quick) integration tests.
TARGETS = {"src/proxy.c": "integ-quick", "src/log.c": "integ-quick", "src/egress.c": "integ-quick",
           "src/health.c": "integ-balance", "src/sources.c": "integ-sources",
           "src/fetch.c": "integ-sources", "src/admin.c": "integ-admin", "src/ctl.c": "integ-admin",
           "src/events.c": "integ-admin", "src/metrics.c": "integ-admin", "src/httpproxy.c": "integ-proxy",
           "src/socks.c": "integ-proxy", "src/resolve.c": "integ-proxy", "src/priv.c": "integ-hardening",
           "src/sysd.c": "integ-hardening", "src/upgrade.c": "integ-hardening", "src/live.c": "integ-sources",
           "src/main.c": "integ-main", "src/dns.c": "integ-dns", "src/quicrelay.c": "integ-quic"}
# A mutant these judges leave alive is judged once more: the failures of the timer heap can only be
# provoked in the fault-injection build (tests/integ/test_faults.py); titerctl reload while a network
# source is slow (the answer after 10 s) only by tests/integ/test_sources.py.
SECOND = {"src/proxy.c": "integ-faults", "src/admin.c": "integ-sources"}


SAN = "-g -O1 -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all"
# OpenBSD's clang has no AddressSanitizer and ships only the minimal runtime of UndefinedBehaviorSanitizer, which
# links only without execute-only text (in CFLAGS: every link rule takes them; unused when only compiling):
# the mutants there are judged under UBSan alone
if sys.platform.startswith("openbsd"):
    SAN = ("-g -O1 -fno-omit-frame-pointer -fsanitize=undefined -fsanitize-minimal-runtime -fno-sanitize-recover=all "
           "-Wl,--no-execute-only -Wno-unused-command-line-argument")
BASE = None                 # a tree with every object already built (see build_base)
# where the bases and the mutants' trees go: on disk, not /tmp (often a tmpfs in memory: a tree built with every
# feature is about 1 GB)
TMP = os.environ.get("TITER_MUTATE_TMP") or os.path.expanduser("~/.cache/titer/mutate")


class RunnerError(Exception):
    """the machine, not the mutant, made a judge fail (no space left): nothing may count as killed"""


# Unmutated under ASan on an idle machine, copy and full build included: check 43 s, integ-balance 65, integ-faults 34, integ-dns 95, integ-proxy 98,
# integ-admin 106, integ-sources 144, integ-quic 148, integ-hardening 183, integ-main 257,
# integ-quick ~475; 12 integ-quick runs at once next to 4 busy processes took 1.2-1.3 times as long.
# A mutant that runs longer than its limit counts as hung (killed), so the limits are about 2.5 times
# the idle time: a slow but correct run must never count as a kill.
TIMEOUT = {"check": 120, "integ-quick": 1200, "integ-balance": 180, "integ-sources": 360, "integ-admin": 270,
           "integ-proxy": 250, "integ-hardening": 460, "integ-main": 650,
           "integ-dns": 240, "integ-quic": 370, "integ-faults": 120}


def build_base():
    """Build all objects and test programs once. Each mutant gets a copy of build/, so make
    recompiles only the mutated file and relinks. Sources keep their modification times when
    copied and the mutated file is written later, so make sees exactly that one change; the
    canary of each file proves it (a canary that is not recompiled would survive)."""
    global BASE
    BASE = os.path.join(tempfile.mkdtemp(prefix="titer-mutbase-", dir=TMP), "t")
    shutil.copytree(ROOT, BASE, ignore=copy_ignore("build", ".git"))
    as_checkout(BASE)
    subprocess.run([MAKE, "-s", f"-j{os.cpu_count() or 4}", "CC=clang", "CFLAGS=" + SAN, "test-bins"],
                   cwd=BASE, check=True, stdout=subprocess.DEVNULL)


def judge(work, make_target, timeout, extra=()):
    """(detected, how, why): detected when build or tests fail, or they hang (how = "timeout");
    why: the first failing checks (kept for mutants listed as equivalent that were killed)."""
    tmp = os.path.join(os.path.dirname(work), "tmp")      # removed together with the mutant's tree
    os.makedirs(tmp, exist_ok=True)
    env = dict(os.environ, TITER_TEST_TMP=tmp, TMPDIR=tmp, TITER_FAIL_FAST="1")
    rc, out, err = netlab.run_bounded([MAKE, "-s", "CC=clang", "CFLAGS=" + SAN, *extra, make_target], work, timeout,
                                      tree=os.path.dirname(work), env=env)
    if rc != 0:                            # (a test writes to /dev/full on purpose: the free space decides)
        low = [d for d in (TMP, "/tmp") if shutil.disk_usage(d).free < (1 << 30)]
        if low:
            raise RunnerError(f"less than 1 GiB free in {', '.join(low)}: a failure there is the machine's")
    why = "; ".join([l.strip()[:160] for l in (out + err).splitlines()
                     if l.startswith("FAIL") or re.match(r"\S+\.c:\d+: ", l) or "error:" in l][:3])  # CHECK*: file.c:N: ...
    if rc is None:                         # a hang is a detected change: killed
        return True, "timeout", why
    return (True, "failed", why) if rc != 0 else (False, "passed", "")


def run(args):
    idx, path, lineno, name, old, new = args
    make_target = TARGETS.get(path, "check")
    work = os.path.join(tempfile.mkdtemp(prefix="titer-mutant-", dir=TMP), "t")
    try:
        shutil.copytree(ROOT, work, ignore=copy_ignore("build", ".git"))
        as_checkout(work)
        base = BASE
        if base:
            shutil.copytree(os.path.join(base, "build"), os.path.join(work, "build"))
        src = os.path.join(work, path)
        lines = open(src).read().split("\n")
        lines[lineno] = new
        time.sleep(0.01)                  # the mutated file must be strictly newer than the copied objects
        open(src, "w").write("\n".join(lines))
        os.utime(src)
        t = time.time()
        dead, how, why = judge(work, make_target, TIMEOUT[make_target])
        if not dead and path in SECOND:
            dead, how, why = judge(work, SECOND[path], TIMEOUT[SECOND[path]])
        return idx, dead, how, time.time() - t, why
    finally:
        shutil.rmtree(os.path.dirname(work))


def baseline(path):
    """The unmutated tree must pass its judge in exactly the environment the mutants get (the same
    copy, temporary directory and timeout): otherwise every mutant would count as killed."""
    first = open(os.path.join(ROOT, path)).read().split("\n")[0]
    _, dead, how, secs, why = run((0, path, 0, "baseline", first, first))   # the file rewritten unchanged
    return not dead, f"{how}: {why}" if why else how, secs


def canary(path):
    """A mutant that cannot compile must count as killed; otherwise the runner itself is
    broken (wrong target, wrong directory, ...) and every result would be meaningless."""
    _, dead, how, _, _ = run((0, path, 0, "canary", "", "#error mutation-testing canary"))
    return dead and how == "failed"


def reclassify(path, rechecked=None):
    """Re-judge the survivors of an existing result file against the current equivalence list
    (after entries were added or corrected), without running any mutant again. The mutants
    themselves are unchanged; only their classification is redone. Rewrites the summary line
    and the SURVIVED/EQUIV/STALE tags, and adds a line saying that this was done.
    rechecked: a file of survivors judged again since the run, "key | killed: TEST" (the test
    fails with that mutant planted in the current tree: KILLED-LATER, counted as killed) or
    "key | equivalent: KEY" (a line that moved: equivalent by the entry of its new key)."""
    equiv = load_equiv()
    later, moved, new_keys = {}, set(), set()
    for l in open(rechecked) if rechecked else []:
        if l.strip() and not l.startswith("#"):
            m = re.match(r"(.*?) \| ((?:killed|equivalent): .*)$", l.rstrip("\n"))
            k, how = m.groups() if m else ("", l.strip())
            if how.startswith("killed: "):
                later[k.strip()] = how[8:]
            elif how.startswith("equivalent: ") and how[12:].strip() in equiv:
                moved.add(k.strip())
                new_keys.add(how[12:].strip())          # not stale: its old key is the survivor
            else:
                raise SystemExit(f"{rechecked}: not 'killed: TEST' or 'equivalent: ' with a listed key: {l.strip()}")
    text = open(path).read()
    # an earlier --rechecked: those mutants are survivors of the run again, then judged anew (runs twice give one result)
    again = len(re.findall(r"(?m)^KILLED-LATER ", text))
    text = re.sub(r"(?m)^KILLED-LATER (\S+) \(by [^\n]*\)", r"SURVIVED \1", text)
    m0 = re.search(r"(?m)^mutants (\d+) killed (\d+) survived (\d+)", text)
    if m0 and again:
        text = text.replace(m0.group(0), f"mutants {m0.group(1)} killed {int(m0.group(2)) - again} "
                            f"survived {int(m0.group(3)) + again}", 1)
    blocks = re.split(r"(?m)^(?=(?:SURVIVED|EQUIV) )", text)
    head, items = blocks[0], blocks[1:]
    head = "\n".join(l for l in head.split("\n") if not l.startswith("STALE ") and not l.startswith("reclassified"))
    files = set(re.findall(r"(?m)^files changed since \S+: (.*)$", head)[0].split(", ")) if "files changed" in head else None
    fscope = (set(tuple(x.split(":")) for x in re.findall(r"(?m)^functions changed since \S+: (.*)$", head)[0].split(", "))
              if "functions changed" in head else None)
    keys, out, real, nlater = set(), [], 0, 0
    for b in items:
        key = re.search(r"(?m)^    key: (.*)$", b).group(1).strip()
        keys.add(key)
        if key in later:
            nlater += 1
            out.append(re.sub(r"^(SURVIVED|EQUIV) (\S+)", rf"KILLED-LATER \2 (by {later[key]})", b))
            continue
        eq = key in equiv or key in moved
        real += not eq
        out.append(re.sub(r"^(SURVIVED|EQUIV) ", "EQUIV " if eq else "SURVIVED ", b))
    items = [b for b in items if re.search(r"(?m)^    key: (.*)$", b).group(1).strip() not in later]
    stale = sorted(k for k in equiv if k not in keys and k not in new_keys and (files is None or k.split(":")[0] in files) and
                   (fscope is None or tuple(k.split(":")[:2]) in fscope))
    m = re.search(r"(?m)^mutants (\d+) killed (\d+) survived (\d+)", head)
    if m and nlater:
        total, killed = int(m.group(1)), int(m.group(2)) + nlater
        head = head.replace(m.group(0), f"mutants {total} killed {killed} survived {int(m.group(3)) - nlater}", 1)
        head = re.sub(r"(?m)^score [0-9.]+%", f"score {100.0 * killed / max(1, total):.1f}%", head)
    head = re.sub(r"\(equivalent \d+, unexplained \d+\)", f"(equivalent {len(items) - real}, unexplained {real})", head)
    head = head.rstrip("\n") + "\nreclassified against the current tests/mutate-equivalent.txt (no mutant was run again)" + \
        (f"; {nlater} survivors killed by tests added since, each shown with its mutant planted ({rechecked})"
         if nlater else "") + "\n"
    head += "".join(f"STALE {k} (listed as equivalent but not a survivor)\n" for k in stale)
    open(path, "w").write(head + "".join(out))
    print(open(path).read().split("SURVIVED")[0][:2000])
    return 1 if real or stale else 0


def load_equiv():
    equiv = set()
    eqf = os.path.join(ROOT, "tests", "mutate-equivalent.txt")
    if os.path.exists(eqf):
        for l in open(eqf):
            if l.strip() and not l.startswith("#"):
                equiv.add(l.rstrip("\n").rsplit(" | ", 1)[0].strip())
    return equiv


def journal_sig(keys):
    """What a journal's verdicts hold for: the mutants (their keys), the commit and every change of the
    working tree to it (sources, tests, Makefile: a changed test may judge a mutant differently). A tree that is
    no git checkout (a source tarball) holds for the content of every file of src, tests and the Makefile."""
    h = hashlib.sha256("\n".join(keys).encode())
    git = ["git", "-C", ROOT]
    if subprocess.run(git + ["rev-parse", "--is-inside-work-tree"], capture_output=True).returncode:
        h.update(b"\0no git\0")
        files = [os.path.join(ROOT, "Makefile")] + [os.path.join(dp, f) for top in ("src", "tests")
                                                    for dp, _, fs in os.walk(os.path.join(ROOT, top)) for f in fs]
        for f in sorted(p for p in files if "__pycache__" not in p and os.path.isfile(p)):
            h.update(os.path.relpath(f, ROOT).encode() + b"\0" + open(f, "rb").read())
        return h.hexdigest()
    h.update(subprocess.run(git + ["rev-parse", "HEAD"], capture_output=True, check=True).stdout)
    h.update(subprocess.run(git + ["diff", "HEAD", "--", "."],
                            capture_output=True, check=True).stdout)
    for f in sorted(subprocess.run(git + ["ls-files", "--others", "--exclude-standard", "src", "tests"],
                                   capture_output=True, text=True, check=True).stdout.split()):
        h.update(f.encode() + b"\0" + open(os.path.join(ROOT, f), "rb").read())
    return h.hexdigest()


def load_journal(path, sig):
    """key -> (killed, how, secs, why) of a journal written for sig; {} for none, another sig, or a
    damaged first line. A last line cut short by a crash is left out (that mutant is judged again)."""
    try:
        lines = open(path, errors="replace").read().split("\n")
    except FileNotFoundError:
        return {}
    if not lines or lines[0] != f"sig {sig}":
        if lines and lines[0]:
            print(f"journal {path} was written for other mutants or another tree: not resumed", flush=True)
        return {}
    got = {}
    for l in lines[1:]:
        p = l.split("\t")
        if len(p) == 5 and p[1] in ("killed", "survived"):
            got[p[0]] = (p[1] == "killed", p[2], float(p[3]), p[4])
    return got


def main():
    os.makedirs(TMP, exist_ok=True)
    atexit.register(lambda: [shutil.rmtree(os.path.dirname(b), ignore_errors=True) for b in (BASE,) if b])
    if len(sys.argv) in (3, 5) and sys.argv[1] == "--reclassify":
        if len(sys.argv) == 5 and sys.argv[3] != "--rechecked":
            sys.exit("usage: tests/mutate.py --reclassify RESULT [--rechecked LIST]")
        sys.exit(reclassify(sys.argv[2], sys.argv[4] if len(sys.argv) == 5 else None))
    ap = argparse.ArgumentParser()
    ap.add_argument("--files", default="")
    ap.add_argument("--out", default=os.path.join(ROOT, "build", "mutate", "result.txt"))
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--changed-since", default="",
                    help="only files of src/ that changed since this git revision (the new code of a release)")
    ap.add_argument("--lines-changed-since", default="",
                    help="only the lines of src/*.c added or changed since this git revision (a batch while developing)")
    ap.add_argument("--functions-changed-since", default="",
                    help="only the functions of src/*.c with a line added or changed since this git revision, "
                         "whole (and changed lines outside functions)")
    ap.add_argument("--root", default="",
                    help="git repository used for --changed-since (default: the tree being mutated)")
    ap.add_argument("--only", default="",
                    help="comma-separated file:line:operator ids: run only these mutants (re-checking survivors)")
    ap.add_argument("--timeout-unit", type=int, default=TIMEOUT["check"],
                    help="seconds before a mutant judged by the unit tests counts as hung (killed)")
    ap.add_argument("--timeout-integ", type=int, default=TIMEOUT["integ-quick"],
                    help="seconds before a mutant judged by the integration tests counts as hung (killed)")
    ap.add_argument("--resume", action="store_true",
                    help="take the verdicts of OUT.journal when it was written for the same mutants of the same tree")
    a = ap.parse_args()
    TIMEOUT["check"], TIMEOUT["integ-quick"] = a.timeout_unit, a.timeout_integ
    TIMEOUT["integ-balance"] = min(TIMEOUT["integ-balance"], a.timeout_integ)
    TIMEOUT["integ-sources"] = min(TIMEOUT["integ-sources"], a.timeout_integ)
    TIMEOUT["integ-admin"] = min(TIMEOUT["integ-admin"], a.timeout_integ)
    TIMEOUT["integ-proxy"] = min(TIMEOUT["integ-proxy"], a.timeout_integ)
    TIMEOUT["integ-hardening"] = min(TIMEOUT["integ-hardening"], a.timeout_integ)
    TIMEOUT["integ-dns"] = min(TIMEOUT["integ-dns"], a.timeout_integ)
    TIMEOUT["integ-faults"] = min(TIMEOUT["integ-faults"], a.timeout_integ)
    if a.changed_since:
        out = subprocess.run(["git", "-C", a.root or ROOT, "diff", "--name-only", a.changed_since, "--", "src"],
                             capture_output=True, text=True, check=True).stdout.split()
        new = subprocess.run(["git", "-C", a.root or ROOT, "ls-files", "--others", "--exclude-standard", "src"],
                             capture_output=True, text=True, check=True).stdout.split()
        a.files = ",".join(sorted(f for f in set(out + new) if f.endswith(".c") and not f.startswith("src/off/")))
        print(f"mutating files changed since {a.changed_since}: {a.files or '(none)'}")
        if not a.files:
            open(a.out, "w").write(f"mutants 0 killed 0 survived 0 (no source file changed since {a.changed_since})\n")
            sys.exit(0)
    changed = None                                  # file -> line numbers (1-based) to mutate
    scope = None                                    # with --functions-changed-since: (file, function) mutated
    if a.functions_changed_since:
        a.lines_changed_since = a.functions_changed_since
    if a.lines_changed_since:
        git = ["git", "-C", a.root or ROOT]
        names = subprocess.run(git + ["diff", "--name-only", a.lines_changed_since, "--", "src"],
                               capture_output=True, text=True, check=True).stdout.split()
        new = subprocess.run(git + ["ls-files", "--others", "--exclude-standard", "src"],
                             capture_output=True, text=True, check=True).stdout.split()
        changed = {}
        for f in sorted(set(names + new)):
            if not f.endswith(".c") or f.startswith("src/off/"):   # stubs
                continue
            if f in new:
                changed[f] = set(range(1, len(open(os.path.join(ROOT, f)).read().split("\n")) + 1))
                continue
            diff = subprocess.run(git + ["diff", "-U0", a.lines_changed_since, "--", f],
                                  capture_output=True, text=True, check=True).stdout
            lines = set()
            for m in re.finditer(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", diff, re.M):
                start, n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
                lines.update(range(start, start + n))
            if lines:
                changed[f] = lines
        if a.files:                                 # --files narrows it down
            changed = {f: v for f, v in changed.items() if f in a.files.split(",")}
        if a.functions_changed_since:               # every function with a changed line, whole
            scope = set()
            for f, lines in changed.items():
                anc = anchors(open(os.path.join(ROOT, f)).read().split("\n"))
                funcs = {anc[l - 1][0] for l in lines if l - 1 < len(anc) and anc[l - 1][0] != "-"}
                scope |= {(f, fn) for fn in funcs}
                changed[f] = lines | {i + 1 for i, (fn, _) in enumerate(anc) if fn in funcs}
        a.files = ",".join(sorted(changed))
        print(f"mutating {sum(len(v) for v in changed.values())} lines "
              f"{'of the functions ' if scope is not None else ''}changed since {a.lines_changed_since} "
              f"in {a.files or '(none)'}")
    files = a.files.split(",") if a.files else sorted(
        os.path.relpath(os.path.join(d, f), ROOT)
        for d, _, fs in os.walk(os.path.join(ROOT, "src")) for f in fs
        if f.endswith(".c") and f != "main.c" and os.path.basename(d) != "off")
    equiv = load_equiv()
    jobs, keys = [], []
    for f in files:
        src, at = open(os.path.join(ROOT, f)).read().split("\n"), {}
        for lineno, name, old, new in mutants(os.path.join(ROOT, f)):
            at[lineno, name] = at.get((lineno, name), 0) + 1
            if a.only and f"{f}:{lineno + 1}:{name}" not in a.only.split(","):
                continue
            if changed is not None and lineno + 1 not in changed.get(f, ()):
                continue
            jobs.append((len(jobs), f, lineno, name, old, new))
            keys.append(mkey(f, src, lineno, name, at[lineno, name]))
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    build_base()
    if {TARGETS.get(j[1], "check") for j in jobs} - {"check"}:   # integration judges start titers with rule-file watchers
        netlab.require_inotify(a.jobs)
    for f in sorted({j[1] for j in jobs}):
        if not canary(f):
            open(a.out, "w").write(f"RUNNER BROKEN: a mutant of {f} that cannot compile was not detected\n")
            print(f"mutation runner broken: canary for {f} survived", file=sys.stderr)
            sys.exit(2)
    targets = {}                                    # one file per judge: the unmutated tree must pass it
    for j in jobs:
        targets.setdefault(TARGETS.get(j[1], "check"), j[1])
    with cf.ThreadPoolExecutor(len(targets) or 1) as ex:
        for (target, f), (ok, how, secs) in zip(targets.items(), ex.map(baseline, targets.values())):
            print(f"baseline {target}: {'passed' if ok else how} ({secs:.0f} s)", flush=True)
            if not ok:
                open(a.out, "w").write(f"RUNNER BROKEN: the unmutated tree does not pass {target} under the runner "
                                       f"({how}); every mutant would count as killed\n")
                print(f"mutation runner broken: baseline {target} {how}", file=sys.stderr)
                sys.exit(2)
    killed, survived, timing = 0, [], []
    t0, done = time.time(), 0
    whys = {}                                       # job -> the checks that failed
    # The journal: one line per judged mutant, written and flushed at once, so a run cut short (a
    # reboot, the OOM killer) keeps what it judged and shows its survivors while it runs. --resume
    # takes the verdicts of a journal written for exactly these mutants of exactly this tree.
    jpath = a.out + ".journal"
    sig = journal_sig(keys)
    prev = load_journal(jpath, sig) if a.resume else {}
    at_key = {k: i for i, k in enumerate(keys)}
    for k, (dead, how, secs, why) in prev.items():
        idx = at_key[k]
        done += 1
        whys[idx] = why
        timing.append((secs, how, idx))
        if dead:
            killed += 1
        else:
            survived.append(jobs[idx])
    if prev:
        print(f"resumed: {len(prev)} mutants judged before taken from {jpath}", flush=True)
    jf = open(jpath, "a" if prev else "w")
    if not prev:
        jf.write(f"sig {sig}\n")
        jf.flush()
    pending = [j for j in jobs if keys[j[0]] not in prev]
    resumed = done
    with cf.ThreadPoolExecutor(a.jobs) as ex:
        for idx, dead, how, secs, why in ex.map(run, pending):
            done += 1
            whys[idx] = why
            timing.append((secs, how, idx))
            if dead:
                killed += 1
            else:
                survived.append(jobs[idx])
            jf.write("\t".join((keys[idx], "killed" if dead else "survived", how, f"{secs:.1f}",
                                why.replace("\t", " ").replace("\n", " "))) + "\n")
            jf.flush()
            os.fsync(jf.fileno())
            if done % 20 == 0 or done == len(jobs):
                el = time.time() - t0
                print(f"progress {done}/{len(jobs)} killed {killed} elapsed {el:.0f}s "
                      f"remaining ~{el / max(1, done - resumed) * (len(jobs) - done):.0f}s", flush=True)
    jf.close()
    survived.sort(key=lambda j: j[0])
    real = [j for j in survived if keys[j[0]] not in equiv]
    # An equivalence entry that no longer matches a survivor is stale (code moved or a
    # test now kills it): report it so the list cannot silently drift.
    surv_keys = {keys[j[0]] for j in survived}
    if a.only or (changed is not None and scope is None):
        stale = []
    elif scope is not None:                         # entries of the functions that were mutated
        stale = sorted(k for k in equiv if k not in surv_keys and tuple(k.split(":")[:2]) in scope)
    else:
        stale = sorted(k for k in equiv if k not in surv_keys and k.split(":")[0] in files)
    with open(a.out, "w") as o:
        if a.changed_since:
            o.write(f"files changed since {a.changed_since}: {', '.join(files)}\n")
        if scope is not None:
            o.write(f"functions changed since {a.functions_changed_since}: "
                    f"{', '.join(f'{f}:{fn}' for f, fn in sorted(scope))}\n")
        o.write(f"mutants {len(jobs)} killed {killed} survived {len(survived)} "
                f"(equivalent {len(survived) - len(real)}, unexplained {len(real)})\n")
        o.write(f"score {100.0 * killed / max(1, len(jobs)):.1f}%\n")
        # time per mutant: a hang costs the whole timeout, so they are counted and named
        hung = sorted((t for t in timing if t[1] == "timeout"), reverse=True)
        secs = sorted(t[0] for t in timing)
        if secs:
            o.write(f"time per mutant: median {secs[len(secs) // 2]:.1f}s, max {secs[-1]:.1f}s; "
                    f"killed by timeout (hung): {len(hung)}\n")
        for sec, _, idx in hung:
            j = jobs[idx]
            o.write(f"HUNG {j[1]}:{j[2]+1}:{j[3]} ({sec:.0f}s)\n")
        killed_by = {keys[i]: whys.get(i, "") for i in range(len(jobs))}
        for k in stale:                         # a kill of an equivalent: real, or a test failing by chance
            by = killed_by.get(k)
            o.write(f"STALE {k} (listed as equivalent but not a survivor)"
                    f"{'; killed by: ' + (by or 'no failing check printed') if by is not None else ''}\n")
        for j in survived:
            key = keys[j[0]]
            tag = "EQUIV" if key in equiv else "SURVIVED"
            o.write(f"{tag} {j[1]}:{j[2]+1}:{j[3]}\n    key: {key}\n    - {j[4].strip()}\n    + {j[5].strip()}\n")
    print(open(a.out).read())
    shutil.rmtree(os.path.dirname(BASE), ignore_errors=True)
    sys.exit(1 if real or stale else 0)

if __name__ == "__main__":
    main()
